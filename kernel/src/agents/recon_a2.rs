//! RECON-A2 — Threat Intelligence Synthesis.
//!
//! Enriches `ThreatSignal` → `ThreatContext`: deterministic keyword mapping to
//! MITRE ATT&CK techniques, a confidence score, and a bounded summary. Actor
//! attribution stays `unattributed` until a real actor knowledge base lands
//! (ROADMAP v0.4+). Subscribes to the bus broadcast for A1 signal events and
//! re-emits each as `feat(llm)` with the enriched context payload.

use std::sync::Arc;

use anyhow::Result;
use tokio::sync::{broadcast, mpsc, Mutex};
use tokio::time::{interval, Duration};
use tracing::{info, warn};

use crate::events::{BusEvent, CommitType, ContextId, ContextScope};
use crate::signals::{ThreatContext, ThreatSignal};

const HEARTBEAT_SECS: u64 = 60;

/// Keyword → MITRE ATT&CK technique ids. Deliberately small, high-precision
/// set; every entry is explainable in an audit review.
const TECHNIQUE_MAP: &[(&str, &[&str])] = &[
    ("remote code execution", &["T1059", "T1203"]),
    ("arbitrary code execution", &["T1059", "T1203"]),
    ("code injection", &["T1059"]),
    ("sql injection", &["T1190"]),
    ("command injection", &["T1059"]),
    ("privilege escalation", &["T1068"]),
    ("elevation of privilege", &["T1068"]),
    ("cross-site scripting", &["T1059.007"]),
    ("xss", &["T1059.007"]),
    ("request forgery", &["T1566"]),
    ("credential", &["T1078", "T1552"]),
    ("authentication bypass", &["T1078", "T1552"]),
    ("weak password", &["T1078"]),
    ("phishing", &["T1566"]),
    ("ransomware", &["T1486"]),
    ("data exfiltration", &["T1041"]),
    ("supply chain", &["T1195"]),
    ("denial of service", &["T1498", "T1499"]),
    ("buffer overflow", &["T1203"]),
    ("use-after-free", &["T1203"]),
    ("path traversal", &["T1083"]),
    ("directory traversal", &["T1083"]),
    ("deserialization", &["T1059"]),
    ("remote access", &["T1133"]),
    ("vpn", &["T1133"]),
];

/// Normalize free text so keyword matching is word-ish rather than raw
/// substring (avoids "source" matching "rce").
fn normalize_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len() + 2);
    out.push(' ');
    let mut last_space = true;
    for ch in text.chars().flat_map(char::to_lowercase) {
        if ch.is_ascii_alphanumeric() || ch == '-' {
            out.push(ch);
            last_space = false;
        } else if !last_space {
            out.push(' ');
            last_space = true;
        }
    }
    if !last_space {
        out.push(' ');
    }
    out
}

/// Map a signal to MITRE ATT&CK technique ids via the keyword table.
pub fn mitre_techniques(signal: &ThreatSignal) -> Vec<String> {
    let hay = normalize_text(&format!("{} {}", signal.title, signal.description));
    let mut out: Vec<String> = Vec::new();
    for (keyword, techniques) in TECHNIQUE_MAP {
        if !hay.contains(&format!(" {keyword} ")) {
            continue;
        }
        for t in *techniques {
            if !out.iter().any(|existing| existing == t) {
                out.push((*t).to_string());
            }
        }
    }
    out
}

fn confidence(technique_count: usize) -> f64 {
    if technique_count == 0 {
        0.25
    } else {
        0.4 + 0.15 * technique_count.min(4) as f64
    }
}

fn synthesize(signal: ThreatSignal) -> ThreatContext {
    let techniques = mitre_techniques(&signal);
    let summary = signal.description.chars().take(200).collect::<String>();
    ThreatContext {
        actor: "unattributed".to_string(),
        confidence: confidence(techniques.len()),
        summary,
        techniques,
        signal,
    }
}

pub struct ReconA2 {
    bus_tx: mpsc::Sender<BusEvent>,
    events: Mutex<broadcast::Receiver<BusEvent>>,
}

impl ReconA2 {
    pub fn new(bus_tx: mpsc::Sender<BusEvent>, events: broadcast::Receiver<BusEvent>) -> Self {
        Self {
            bus_tx,
            events: Mutex::new(events),
        }
    }

    async fn handle_event(&self, evt: &BusEvent) {
        if evt.source != ContextId::ReconA1 {
            return;
        }
        let Some(signal) = evt.payload.as_ref().and_then(ThreatSignal::from_payload) else {
            return;
        };
        let ctx = synthesize(signal);
        let ttp_list = if ctx.techniques.is_empty() {
            "none".to_string()
        } else {
            ctx.techniques.join(",")
        };
        let event = BusEvent::new(
            ContextId::ReconA2,
            CommitType::Feat,
            ContextScope::Llm,
            format!(
                "synthesized ThreatContext for {} (TTPs=[{}], actor={}, confidence={:.2})",
                ctx.signal.external_id, ttp_list, ctx.actor, ctx.confidence
            ),
        )
        .with_payload(ctx.payload());
        if self.bus_tx.send(event).await.is_err() {
            warn!("RECON-A2: bus closed; dropping context");
        }
    }

    pub async fn run(&self) -> Result<()> {
        info!("RECON-A2 online");
        let boot = BusEvent::new(
            ContextId::ReconA2,
            CommitType::Feat,
            ContextScope::Llm,
            "RECON-A2 online (threat synthesis; deterministic MITRE enrichment)",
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
                            warn!("RECON-A2: lagged {n} bus events; continuing");
                        }
                        Err(broadcast::error::RecvError::Closed) => {
                            info!("RECON-A2: bus closed; exiting");
                            break;
                        }
                    }
                }
                _ = heartbeat.tick() => {
                    let hb = BusEvent::new(
                        ContextId::ReconA2,
                        CommitType::Chore,
                        ContextScope::Llm,
                        "RECON-A2 heartbeat",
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
    use crate::signals::{normalize, RawSignal};

    fn signal(title: &str, description: &str) -> ThreatSignal {
        normalize(RawSignal {
            external_id: "CVE-2026-1337".to_string(),
            source: Some("nvd".to_string()),
            title: Some(title.to_string()),
            description: Some(description.to_string()),
            cvss: Some(9.8),
            cvss_vector: None,
            weaknesses: vec![],
            affected: vec![],
            references: vec![],
            exploit_available: None,
            published: None,
        })
        .expect("normalizes")
    }

    #[test]
    fn keyword_map_hits_expected_techniques() {
        let sig = signal(
            "Remote code execution",
            "A SQL injection flaw allows remote code execution and privilege escalation.",
        );
        let t = mitre_techniques(&sig);
        assert!(t.contains(&"T1190".to_string()), "sql injection → T1190");
        assert!(t.contains(&"T1059".to_string()));
        assert!(t.contains(&"T1068".to_string()));
    }

    #[test]
    fn substring_false_positives_avoided() {
        // "source" must not match "rce"; "assess" must not match "xss".
        let sig = signal(
            "Open source library",
            "Security assessment tooling updated.",
        );
        assert!(mitre_techniques(&sig).is_empty());
    }

    #[test]
    fn unknown_signal_gets_low_confidence() {
        let sig = signal("Minor cosmetic issue", "Icon alignment corrected.");
        let ctx = synthesize(sig);
        assert!(ctx.techniques.is_empty());
        assert!((ctx.confidence - 0.25).abs() < f64::EPSILON);
        assert_eq!(ctx.actor, "unattributed");
    }

    #[tokio::test]
    async fn a2_enriches_a1_signal_events() {
        let (bus_tx, mut bus_rx) = mpsc::channel(32);
        let (pub_tx, _) = broadcast::channel(16);
        let agent = ReconA2::new(bus_tx, pub_tx.subscribe());
        let handle = tokio::spawn(async move { agent.run().await });
        bus_rx.recv().await.expect("boot");

        let sig = signal("Remote code execution", "RCE via crafted request.");
        let evt = BusEvent::new(
            ContextId::ReconA1,
            CommitType::Feat,
            ContextScope::Bus,
            "ingested CVE-2026-1337 signal",
        )
        .with_payload(sig.payload());
        pub_tx.send(evt).expect("publish");

        let out = bus_rx.recv().await.expect("context event");
        assert_eq!(out.source, ContextId::ReconA2);
        assert!(out
            .description
            .contains("synthesized ThreatContext for CVE-2026-1337"));
        let ctx = ThreatContext::from_payload(out.payload.as_ref().expect("payload"))
            .expect("context payload");
        assert!(!ctx.techniques.is_empty());
        handle.abort();
    }

    #[tokio::test]
    async fn a2_ignores_non_signal_events() {
        let (bus_tx, mut bus_rx) = mpsc::channel(32);
        let (pub_tx, _) = broadcast::channel(16);
        let agent = ReconA2::new(bus_tx, pub_tx.subscribe());
        let handle = tokio::spawn(async move { agent.run().await });
        bus_rx.recv().await.expect("boot");

        let noise = BusEvent::new(
            ContextId::Core,
            CommitType::Chore,
            ContextScope::Core,
            "healthcheck ok",
        );
        pub_tx.send(noise).expect("publish");

        // Nothing should come back before the next heartbeat; recv with timeout.
        let got = tokio::time::timeout(Duration::from_millis(100), bus_rx.recv()).await;
        assert!(got.is_err(), "A2 emitted for a non-signal event");
        handle.abort();
    }
}
