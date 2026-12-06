//! RECON-A1 — Signal Ingestion & Normalization.
//!
//! Consumes CVE/NVD feeds, OSINT (Shodan, GreyNoise, AbuseIPDB), SIEM
//! webhooks, and honeypot events. Normalizes everything to the canonical
//! `ThreatSignal` schema, de-duplicates against a 30-day rolling window, and
//! emits one `feat(bus)` commit per accepted signal.
//!
//! v0.3: live intake queue (operator `POST /api/signals` → `IntakeItem`) and,
//! with the `live-feeds` feature, a periodic NVD API 2.0 poller
//! (`PIPEFISH_NVD_POLL_SECS`, default 1800s; `NVD_API_KEY` optional). Other
//! feeds (Shodan, GreyNoise, …) still need MCP tool servers.

use std::sync::Arc;

use anyhow::Result;
use tokio::sync::{mpsc, Mutex};
use tokio::time::{interval, Duration};
use tracing::{info, warn};

use crate::events::{BusEvent, CommitType, ContextId, ContextScope};
use crate::mcp::policy::ToolPolicy;
use crate::signals::dedup::DedupWindow;
use crate::signals::nvd::{self, FeedClient, FeedError};
use crate::signals::{normalize, IntakeItem, IntakeOutcome, ThreatSignal};

const HEARTBEAT_SECS: u64 = 60;

pub struct ReconA1 {
    bus_tx: mpsc::Sender<BusEvent>,
    intake_rx: Mutex<mpsc::Receiver<IntakeItem>>,
    policy: Arc<ToolPolicy>,
    dedup: Mutex<DedupWindow>,
    #[cfg(feature = "live-feeds")]
    nvd: Option<NvdPoller>,
    #[cfg(feature = "live-feeds")]
    last_poll: Mutex<Option<chrono::DateTime<chrono::Utc>>>,
}

#[cfg(feature = "live-feeds")]
struct NvdPoller {
    client: nvd::HttpFeedClient,
    interval: Duration,
}

impl ReconA1 {
    pub fn new(
        bus_tx: mpsc::Sender<BusEvent>,
        intake_rx: mpsc::Receiver<IntakeItem>,
        policy: Arc<ToolPolicy>,
    ) -> Self {
        #[cfg(feature = "live-feeds")]
        let nvd = match nvd::HttpFeedClient::from_env() {
            Ok(client) => Some(NvdPoller {
                client,
                interval: nvd::nvd_poll_interval(),
            }),
            Err(e) => {
                warn!("RECON-A1: NVD client init failed ({e}); live polling disabled");
                None
            }
        };
        Self {
            bus_tx,
            intake_rx: Mutex::new(intake_rx),
            policy,
            dedup: Mutex::new(DedupWindow::default()),
            #[cfg(feature = "live-feeds")]
            nvd,
            #[cfg(feature = "live-feeds")]
            last_poll: Mutex::new(None),
        }
    }

    /// Dedup-check and, if new, emit the canonical signal on the bus.
    /// Returns true when the signal was accepted (new and emitted).
    async fn accept_signal(&self, signal: &ThreatSignal) -> bool {
        if !self.dedup.lock().await.is_new(&signal.dedupe_key) {
            return false;
        }
        let cvss = signal
            .cvss
            .map(|v| format!("{v:.1}"))
            .unwrap_or_else(|| "n/a".to_string());
        let evt = BusEvent::new(
            ContextId::ReconA1,
            CommitType::Feat,
            ContextScope::Bus,
            format!(
                "ingested {} signal (cvss={}, source={})",
                signal.external_id,
                cvss,
                signal.source.as_str()
            ),
        )
        .with_payload(signal.payload());
        if self.bus_tx.send(evt).await.is_err() {
            warn!("bus closed; signal {} dropped", signal.external_id);
        }
        true
    }

    async fn handle_intake(&self, item: IntakeItem) {
        let IntakeItem { raw, ack } = item;
        let outcome = match normalize(raw) {
            Err(e) => IntakeOutcome::Rejected(e.to_string()),
            Ok(signal) => {
                if self.accept_signal(&signal).await {
                    IntakeOutcome::Accepted(signal)
                } else {
                    IntakeOutcome::Duplicate(signal.dedupe_key)
                }
            }
        };
        let _ = ack.send(outcome);
    }

    /// One NVD poll cycle: fetch the window since the last successful poll,
    /// parse, normalize, dedup, emit. Errors become `fix(bus)` commits.
    pub async fn poll_nvd_once<C: FeedClient>(
        &self,
        client: &C,
        start: chrono::DateTime<chrono::Utc>,
        end: chrono::DateTime<chrono::Utc>,
    ) {
        let url = nvd::nvd_recent_url(start, end);
        let body = match client.fetch(&url).await {
            Ok(body) => body,
            Err(e) => {
                self.emit_poll_error(format!("nvd poll fetch failed: {e}"))
                    .await;
                return;
            }
        };
        let raws = match nvd::parse_nvd_response(&body) {
            Ok(raws) => raws,
            Err(e) => {
                self.emit_poll_error(format!("nvd poll parse failed: {e}"))
                    .await;
                return;
            }
        };
        let mut accepted = 0usize;
        let mut duplicates = 0usize;
        let mut invalid = 0usize;
        for raw in raws {
            match normalize(raw) {
                Ok(signal) => {
                    if self.accept_signal(&signal).await {
                        accepted += 1;
                    } else {
                        duplicates += 1;
                    }
                }
                Err(_) => invalid += 1,
            }
        }
        let summary = BusEvent::new(
            ContextId::ReconA1,
            CommitType::Chore,
            ContextScope::Bus,
            format!("nvd poll complete: {accepted} new, {duplicates} dup, {invalid} invalid"),
        );
        let _ = self.bus_tx.send(summary).await;
    }

    async fn emit_poll_error(&self, description: String) {
        warn!("RECON-A1: {description}");
        let evt = BusEvent::new(
            ContextId::ReconA1,
            CommitType::Fix,
            ContextScope::Bus,
            description,
        );
        let _ = self.bus_tx.send(evt).await;
    }

    #[cfg(feature = "live-feeds")]
    async fn nvd_tick(&self) {
        let Some(poller) = &self.nvd else { return };
        if !self.policy.is_allowed("recon-a1", "nvd-feed") {
            warn!("RECON-A1: policy denied nvd-feed; skipping poll");
            return;
        }
        let (start, end) = {
            let mut last = self.last_poll.lock().await;
            let end = chrono::Utc::now();
            let start = last.unwrap_or_else(|| end - chrono::Duration::hours(24));
            *last = Some(end);
            (start, end)
        };
        self.poll_nvd_once(&poller.client, start, end).await;
    }

    #[cfg(not(feature = "live-feeds"))]
    async fn nvd_tick(&self) {}

    pub async fn run(&self) -> Result<()> {
        info!("RECON-A1 online");
        let nvd_status = if self.nvd_status() {
            "nvd poller armed"
        } else {
            "nvd poller off (enable feature live-feeds)"
        };
        let boot = BusEvent::new(
            ContextId::ReconA1,
            CommitType::Feat,
            ContextScope::Bus,
            format!("RECON-A1 online (signal ingestion; webhook intake armed; {nvd_status})"),
        );
        let _ = self.bus_tx.send(boot).await;

        let mut rx = self.intake_rx.lock().await;
        let mut heartbeat = interval(Duration::from_secs(HEARTBEAT_SECS));
        heartbeat.tick().await;
        let mut poll_tick = {
            #[cfg(feature = "live-feeds")]
            {
                Some(interval(
                    self.nvd
                        .as_ref()
                        .map(|p| p.interval)
                        .unwrap_or(Duration::from_secs(3600)),
                ))
            }
            #[cfg(not(feature = "live-feeds"))]
            {
                None::<tokio::time::Interval>
            }
        };

        loop {
            let poll = async {
                match poll_tick.as_mut() {
                    Some(t) => {
                        t.tick().await;
                    }
                    None => std::future::pending::<()>().await,
                }
            };
            tokio::select! {
                item = rx.recv() => {
                    match item {
                        Some(item) => self.handle_intake(item).await,
                        None => {
                            info!("RECON-A1: intake channel closed; exiting");
                            break;
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    let hb = BusEvent::new(
                        ContextId::ReconA1,
                        CommitType::Chore,
                        ContextScope::Bus,
                        "RECON-A1 heartbeat",
                    );
                    if self.bus_tx.send(hb).await.is_err() {
                        break;
                    }
                }
                _ = poll => {
                    self.nvd_tick().await;
                }
            }
        }
        Ok(())
    }

    fn nvd_status(&self) -> bool {
        #[cfg(feature = "live-feeds")]
        {
            self.nvd.is_some()
        }
        #[cfg(not(feature = "live-feeds"))]
        {
            false
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::RawSignal;
    use tokio::sync::oneshot;

    fn raw(external_id: &str) -> RawSignal {
        RawSignal {
            external_id: external_id.to_string(),
            source: Some("siem".to_string()),
            title: Some("test signal".to_string()),
            description: Some("test description".to_string()),
            cvss: Some(7.5),
            cvss_vector: None,
            weaknesses: vec![],
            affected: vec![],
            references: vec![],
            exploit_available: None,
            published: None,
        }
    }

    fn test_policy() -> Arc<ToolPolicy> {
        let mut policy = ToolPolicy::new();
        policy.allow("recon-a1", "siem-webhook");
        policy.allow("recon-a1", "nvd-feed");
        Arc::new(policy)
    }

    #[tokio::test]
    async fn recon_a1_boot_emits_event() {
        let (tx, mut rx) = mpsc::channel(16);
        let (_intake_tx, intake_rx) = mpsc::channel(8);
        let agent = ReconA1::new(tx, intake_rx, test_policy());
        let handle = tokio::spawn(async move { agent.run().await });
        let evt = rx.recv().await.expect("event received");
        assert_eq!(evt.source, ContextId::ReconA1);
        assert!(evt.description.contains("RECON-A1 online"));
        handle.abort();
    }

    #[tokio::test]
    async fn intake_accepts_normalizes_and_dedupes() {
        let (tx, mut rx) = mpsc::channel(32);
        let (intake_tx, intake_rx) = mpsc::channel(8);
        let agent = ReconA1::new(tx, intake_rx, test_policy());
        let handle = tokio::spawn(async move { agent.run().await });
        rx.recv().await.expect("boot event"); // drain boot

        // First signal: accepted, bus event emitted.
        let (ack_tx, ack_rx) = oneshot::channel();
        intake_tx
            .send(IntakeItem {
                raw: raw("CVE-2026-1337"),
                ack: ack_tx,
            })
            .await
            .expect("intake send");
        match ack_rx.await.expect("ack") {
            IntakeOutcome::Accepted(signal) => {
                assert_eq!(signal.external_id, "CVE-2026-1337");
                assert_eq!(signal.source.as_str(), "siem");
            }
            other => panic!("expected accepted, got {other:?}"),
        }
        let evt = rx.recv().await.expect("signal event");
        assert_eq!(
            evt.description,
            "ingested CVE-2026-1337 signal (cvss=7.5, source=siem)"
        );
        assert_eq!(evt.source, ContextId::ReconA1);
        assert!(ThreatSignal::from_payload(evt.payload.as_ref().expect("payload")).is_some());

        // Same external id: duplicate, no second bus event.
        let (ack_tx, ack_rx) = oneshot::channel();
        intake_tx
            .send(IntakeItem {
                raw: raw("CVE-2026-1337"),
                ack: ack_tx,
            })
            .await
            .expect("intake send");
        match ack_rx.await.expect("ack") {
            IntakeOutcome::Duplicate(key) => assert_eq!(key, "siem:cve-2026-1337"),
            other => panic!("expected duplicate, got {other:?}"),
        }

        // Invalid signal: rejected.
        let (ack_tx, ack_rx) = oneshot::channel();
        let mut bad = raw("  ");
        bad.title = None;
        intake_tx
            .send(IntakeItem {
                raw: bad,
                ack: ack_tx,
            })
            .await
            .expect("intake send");
        match ack_rx.await.expect("ack") {
            IntakeOutcome::Rejected(reason) => assert!(reason.contains("external_id")),
            other => panic!("expected rejected, got {other:?}"),
        }

        handle.abort();
    }

    struct FakeFeed;
    impl FeedClient for FakeFeed {
        async fn fetch(&self, _url: &str) -> Result<String, FeedError> {
            Ok(r#"{"vulnerabilities":[{"cve":{
                "id":"CVE-2026-4242",
                "published":"2026-11-28T00:00:00.000",
                "descriptions":[{"lang":"en","value":"Buffer overflow in the example parser."}],
                "metrics":{"cvssMetricV31":[{"cvssData":{"baseScore":7.8}}]}
            }}]}"#
                .to_string())
        }
    }

    struct FailingFeed;
    impl FeedClient for FailingFeed {
        async fn fetch(&self, _url: &str) -> Result<String, FeedError> {
            Err(FeedError::Status(503))
        }
    }

    #[tokio::test]
    async fn nvd_poll_emits_signal_and_summary() {
        let (tx, mut rx) = mpsc::channel(32);
        let (_intake_tx, intake_rx) = mpsc::channel(8);
        let agent = ReconA1::new(tx, intake_rx, test_policy());

        let end = chrono::Utc::now();
        agent
            .poll_nvd_once(&FakeFeed, end - chrono::Duration::hours(1), end)
            .await;

        let evt = rx.recv().await.expect("signal event");
        assert!(evt.description.contains("CVE-2026-4242"));
        assert!(evt.description.contains("cvss=7.8"));
        let summary = rx.recv().await.expect("summary event");
        assert_eq!(
            summary.description,
            "nvd poll complete: 1 new, 0 dup, 0 invalid"
        );
    }

    #[tokio::test]
    async fn nvd_poll_failure_emits_fix_event() {
        let (tx, mut rx) = mpsc::channel(32);
        let (_intake_tx, intake_rx) = mpsc::channel(8);
        let agent = ReconA1::new(tx, intake_rx, test_policy());

        let end = chrono::Utc::now();
        agent
            .poll_nvd_once(&FailingFeed, end - chrono::Duration::hours(1), end)
            .await;

        let evt = rx.recv().await.expect("fix event");
        assert_eq!(evt.commit_type, CommitType::Fix);
        assert!(evt.description.contains("nvd poll fetch failed"));
    }
}
