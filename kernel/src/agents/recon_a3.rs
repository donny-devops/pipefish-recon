//! RECON-A3 — Decision & Routing Hub.
//!
//! Pure deterministic logic engine — no LLM on the hot path. Subscribes to the
//! bus broadcast for A2 `ThreatContext` events, classifies severity via
//! [`crate::signals::classify`], applies POLICY.md §1 routing gates, and emits
//! one `feat(core)` commit per decision. The operator's exposure watchlist
//! (`PIPEFISH_EXPOSURE`, comma-separated product/CPE keywords) feeds the
//! exposure bump.

use std::sync::Arc;

use anyhow::Result;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio::time::{interval, Duration};
use tracing::{info, warn};

use crate::events::{BusEvent, CommitType, ContextId, ContextScope};
use crate::signals::classify::{classify, Route};
use crate::signals::{RoutingDecision, ThreatContext};

const HEARTBEAT_SECS: u64 = 60;

/// Parse `PIPEFISH_EXPOSURE` (comma-separated watchlist keywords).
pub fn exposure_from_env() -> Vec<String> {
    std::env::var("PIPEFISH_EXPOSURE")
        .ok()
        .map(|v| {
            v.split(',')
                .map(|s| s.trim().to_string())
                .filter(|s| !s.is_empty())
                .collect()
        })
        .unwrap_or_default()
}

pub struct ReconA3 {
    bus_tx: mpsc::Sender<BusEvent>,
    events: Mutex<broadcast::Receiver<BusEvent>>,
    exposure: Arc<Vec<String>>,
}

impl ReconA3 {
    pub fn new(bus_tx: mpsc::Sender<BusEvent>, events: broadcast::Receiver<BusEvent>) -> Self {
        Self::with_exposure(bus_tx, events, exposure_from_env())
    }

    pub fn with_exposure(
        bus_tx: mpsc::Sender<BusEvent>,
        events: broadcast::Receiver<BusEvent>,
        exposure: Vec<String>,
    ) -> Self {
        Self {
            bus_tx,
            events: Mutex::new(events),
            exposure: Arc::new(exposure),
        }
    }

    async fn handle_event(&self, evt: &BusEvent) {
        if evt.source != ContextId::ReconA2 {
            return;
        }
        let Some(ctx) = evt.payload.as_ref().and_then(ThreatContext::from_payload) else {
            return;
        };
        let decision = classify(&ctx.signal, &self.exposure);
        let record = RoutingDecision {
            signal_id: ctx.signal.id,
            external_id: ctx.signal.external_id.clone(),
            severity: decision.severity,
            route: decision.route,
            reasons: decision.reasons.clone(),
            techniques: ctx.techniques.clone(),
        };
        let route: Route = decision.route;
        let event = BusEvent::new(
            ContextId::ReconA3,
            CommitType::Feat,
            ContextScope::Core,
            format!(
                "routed signal sev={} to {} (id={}, reasons=[{}])",
                decision.severity.as_str().to_uppercase(),
                route.label(),
                record.external_id,
                record.reasons.join(", ")
            ),
        )
        .with_severity(decision.severity)
        .with_payload(record.payload());
        if self.bus_tx.send(event).await.is_err() {
            warn!("RECON-A3: bus closed; dropping routing decision");
        }
    }

    pub async fn run(&self) -> Result<()> {
        info!(exposure_rules = self.exposure.len(), "RECON-A3 online");
        let boot = BusEvent::new(
            ContextId::ReconA3,
            CommitType::Feat,
            ContextScope::Core,
            format!(
                "RECON-A3 online (decision/routing; deterministic severity router; exposure-rules={})",
                self.exposure.len()
            ),
        );
        let _ = self.bus_tx.send(boot).await;

        let mut events = self.events.lock().await;
        let mut heartbeat = interval(Duration::from_secs(HEARTBEAT_SECS));
        heartbeat.tick().await;
        loop {
            tokio::select! {
                evt = events.recv() => {
                    match evt {
                        Ok(evt) => self.handle_event(&evt).await,
                        Err(broadcast::error::RecvError::Lagged(n)) => {
                            warn!("RECON-A3: lagged {n} bus events; continuing");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            info!("RECON-A3: bus closed; exiting");
                            break;
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    let hb = BusEvent::new(
                        ContextId::ReconA3,
                        CommitType::Chore,
                        ContextScope::Core,
                        "RECON-A3 heartbeat",
                    );
                    if self.bus_tx.send(hb).await.is_err() {
                        break;
                    }
                }
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Severity;
    use crate::signals::classify::Route;
    use crate::signals::{normalize, RawSignal, ThreatSignal};

    fn context(external_id: &str, cvss: Option<f64>, exploit: bool) -> ThreatContext {
        let signal: ThreatSignal = normalize(RawSignal {
            external_id: external_id.to_string(),
            source: Some("nvd".to_string()),
            title: Some("test CVE".to_string()),
            description: Some("test description".to_string()),
            cvss,
            cvss_vector: None,
            weaknesses: vec![],
            affected: vec![],
            references: vec![],
            exploit_available: Some(exploit),
            published: None,
        })
        .expect("normalizes");
        ThreatContext {
            signal,
            techniques: vec!["T1190".to_string()],
            actor: "unattributed".to_string(),
            confidence: 0.55,
            summary: "test".to_string(),
        }
    }

    fn spawn_agent(
        exposure: Vec<String>,
    ) -> (
        mpsc::Receiver<BusEvent>,
        broadcast::Sender<BusEvent>,
        tokio::task::JoinHandle<()>,
    ) {
        let (bus_tx, bus_rx) = mpsc::channel(32);
        let (pub_tx, _) = broadcast::channel(16);
        let agent = ReconA3::with_exposure(bus_tx, pub_tx.subscribe(), exposure);
        let handle = tokio::spawn(async move {
            let _ = agent.run().await;
        });
        (bus_rx, pub_tx, handle)
    }

    async fn publish_context(pub_tx: &broadcast::Sender<BusEvent>, ctx: &ThreatContext) {
        let evt = BusEvent::new(
            ContextId::ReconA2,
            CommitType::Feat,
            ContextScope::Llm,
            "synthesized ThreatContext",
        )
        .with_payload(ctx.payload());
        pub_tx.send(evt).expect("publish");
    }

    #[tokio::test]
    async fn critical_context_routes_to_hil_queue() {
        let (mut bus_rx, pub_tx, handle) = spawn_agent(vec![]);
        bus_rx.recv().await.expect("boot");

        publish_context(&pub_tx, &context("CVE-2026-1337", Some(9.8), false)).await;
        let out = bus_rx.recv().await.expect("routing event");
        assert_eq!(out.source, ContextId::ReconA3);
        assert!(out.description.contains("sev=CRITICAL"));
        assert!(out.description.contains("HIL escalation queue"));
        assert_eq!(out.severity, Some(Severity::Critical));

        let decision = RoutingDecision::from_payload(out.payload.as_ref().expect("payload"))
            .expect("decision");
        assert_eq!(decision.route, Route::HilQueue);
        assert_eq!(decision.external_id, "CVE-2026-1337");
        assert_eq!(decision.techniques, vec!["T1190".to_string()]);
        handle.abort();
    }

    #[tokio::test]
    async fn high_context_routes_to_policy_gate() {
        let (mut bus_rx, pub_tx, handle) = spawn_agent(vec![]);
        bus_rx.recv().await.expect("boot");

        publish_context(&pub_tx, &context("CVE-2026-2000", Some(7.2), false)).await;
        let out = bus_rx.recv().await.expect("routing event");
        assert!(out.description.contains("sev=HIGH"));
        assert!(out.description.contains("policy gate"));
        let decision = RoutingDecision::from_payload(out.payload.as_ref().expect("payload"))
            .expect("decision");
        assert_eq!(decision.route, Route::PolicyGate);
        handle.abort();
    }

    #[tokio::test]
    async fn exposure_watchlist_escalates_medium_to_high() {
        let (mut bus_rx, pub_tx, handle) = spawn_agent(vec!["test cve".to_string()]);
        bus_rx.recv().await.expect("boot");

        publish_context(&pub_tx, &context("CVE-2026-3000", Some(5.0), false)).await;
        let out = bus_rx.recv().await.expect("routing event");
        assert!(
            out.description.contains("sev=HIGH"),
            "got: {}",
            out.description
        );
        handle.abort();
    }

    #[tokio::test]
    async fn a3_ignores_non_context_events() {
        let (mut bus_rx, pub_tx, handle) = spawn_agent(vec![]);
        bus_rx.recv().await.expect("boot");

        let noise = BusEvent::new(
            ContextId::Core,
            CommitType::Chore,
            ContextScope::Core,
            "healthcheck ok",
        );
        pub_tx.send(noise).expect("publish");
        let got = tokio::time::timeout(Duration::from_millis(100), bus_rx.recv()).await;
        assert!(got.is_err(), "A3 emitted for a non-context event");
        handle.abort();
    }
}
