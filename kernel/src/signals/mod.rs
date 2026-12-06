//! Canonical threat-signal schema — the unit of work that flows through the
//! RECON pipeline (v0.3).
//!
//! RECON-A1 normalizes every external observation (NVD/CVE feed, SIEM
//! webhook, honeypot event) into a [`ThreatSignal`]. A2 wraps it in a
//! [`ThreatContext`]; A3 emits a [`RoutingDecision`]. All three travel the bus
//! as [`crate::events::BusEvent`] payloads under the `kind` tags defined here.

pub mod classify;
pub mod dedup;
pub mod nvd;

use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

/// Bus payload tag for a normalized [`ThreatSignal`].
pub const KIND_SIGNAL: &str = "threat_signal";
/// Bus payload tag for an enriched [`ThreatContext`].
pub const KIND_CONTEXT: &str = "threat_context";
/// Bus payload tag for a [`RoutingDecision`].
pub const KIND_ROUTING: &str = "routing_decision";

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "lowercase")]
pub enum SignalSource {
    Nvd,
    Cve,
    Siem,
    Honeypot,
    Webhook,
}

impl SignalSource {
    pub fn as_str(&self) -> &'static str {
        match self {
            SignalSource::Nvd => "nvd",
            SignalSource::Cve => "cve",
            SignalSource::Siem => "siem",
            SignalSource::Honeypot => "honeypot",
            SignalSource::Webhook => "webhook",
        }
    }

    pub fn parse(s: &str) -> Option<Self> {
        match s.trim().to_lowercase().as_str() {
            "nvd" | "nvd-feed" => Some(SignalSource::Nvd),
            "cve" | "cve-feed" => Some(SignalSource::Cve),
            "siem" | "siem-webhook" => Some(SignalSource::Siem),
            "honeypot" | "honeypot-collector" => Some(SignalSource::Honeypot),
            "webhook" | "manual" => Some(SignalSource::Webhook),
            _ => None,
        }
    }
}

/// Canonical, source-agnostic threat observation.
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub struct ThreatSignal {
    pub id: Uuid,
    pub external_id: String,
    pub source: SignalSource,
    pub title: String,
    pub description: String,
    pub published: DateTime<Utc>,
    pub received: DateTime<Utc>,
    pub cvss: Option<f64>,
    pub cvss_vector: Option<String>,
    pub weaknesses: Vec<String>,
    pub affected: Vec<String>,
    pub references: Vec<String>,
    pub exploit_available: bool,
    /// Stable dedupe key — `{source}:{external_id}` lowercased.
    pub dedupe_key: String,
}

impl ThreatSignal {
    pub fn payload(&self) -> serde_json::Value {
        serde_json::json!({ "kind": KIND_SIGNAL, "signal": self })
    }

    pub fn from_payload(value: &serde_json::Value) -> Option<Self> {
        if value.get("kind").and_then(|k| k.as_str()) != Some(KIND_SIGNAL) {
            return None;
        }
        serde_json::from_value(value.get("signal")?.clone()).ok()
    }
}

/// Untrusted inbound signal (operator webhook body or feed parse result)
/// before normalization.
#[derive(Debug, Clone, Deserialize)]
pub struct RawSignal {
    pub external_id: String,
    #[serde(default)]
    pub source: Option<String>,
    #[serde(default)]
    pub title: Option<String>,
    #[serde(default)]
    pub description: Option<String>,
    #[serde(default)]
    pub cvss: Option<f64>,
    #[serde(default)]
    pub cvss_vector: Option<String>,
    #[serde(default)]
    pub weaknesses: Vec<String>,
    #[serde(default)]
    pub affected: Vec<String>,
    #[serde(default)]
    pub references: Vec<String>,
    #[serde(default)]
    pub exploit_available: Option<bool>,
    #[serde(default)]
    pub published: Option<DateTime<Utc>>,
}

#[derive(Debug, thiserror::Error, PartialEq, Eq)]
pub enum SignalError {
    #[error("external_id is required")]
    MissingExternalId,
    #[error("title or description is required")]
    MissingTitle,
    #[error("unknown signal source {0:?}")]
    UnknownSource(String),
}

/// Normalize a raw inbound signal into the canonical schema.
///
/// Validation rejects empty identifiers and signals with neither title nor
/// description; everything else gets sane defaults.
pub fn normalize(raw: RawSignal) -> Result<ThreatSignal, SignalError> {
    let external_id = raw.external_id.trim().to_string();
    if external_id.is_empty() {
        return Err(SignalError::MissingExternalId);
    }
    let source = match raw.source.as_deref() {
        Some(s) => {
            SignalSource::parse(s).ok_or_else(|| SignalError::UnknownSource(s.to_string()))?
        }
        None => SignalSource::Webhook,
    };
    let description = raw.description.unwrap_or_default().trim().to_string();
    let title = raw
        .title
        .map(|t| t.trim().to_string())
        .filter(|t| !t.is_empty())
        .unwrap_or_else(|| {
            description
                .chars()
                .take(90)
                .collect::<String>()
                .trim()
                .to_string()
        });
    if title.is_empty() {
        return Err(SignalError::MissingTitle);
    }
    let dedupe_key = format!("{}:{}", source.as_str(), external_id.to_lowercase());
    Ok(ThreatSignal {
        id: Uuid::new_v4(),
        external_id,
        source,
        title,
        description,
        published: raw.published.unwrap_or_else(Utc::now),
        received: Utc::now(),
        cvss: raw.cvss,
        cvss_vector: raw.cvss_vector,
        weaknesses: raw.weaknesses,
        affected: raw.affected,
        references: raw.references,
        exploit_available: raw.exploit_available.unwrap_or(false),
        dedupe_key,
    })
}

/// A2 enrichment: the signal plus deterministic, explainable synthesis.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatContext {
    pub signal: ThreatSignal,
    pub techniques: Vec<String>,
    pub actor: String,
    pub confidence: f64,
    pub summary: String,
}

impl ThreatContext {
    pub fn payload(&self) -> serde_json::Value {
        serde_json::json!({ "kind": KIND_CONTEXT, "context": self })
    }

    pub fn from_payload(value: &serde_json::Value) -> Option<Self> {
        if value.get("kind").and_then(|k| k.as_str()) != Some(KIND_CONTEXT) {
            return None;
        }
        serde_json::from_value(value.get("context")?.clone()).ok()
    }
}

/// A3 output: deterministic severity classification and policy routing.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RoutingDecision {
    pub signal_id: Uuid,
    pub external_id: String,
    pub severity: crate::events::Severity,
    pub route: classify::Route,
    pub reasons: Vec<String>,
    pub techniques: Vec<String>,
}

impl RoutingDecision {
    pub fn payload(&self) -> serde_json::Value {
        serde_json::json!({ "kind": KIND_ROUTING, "decision": self })
    }

    pub fn from_payload(value: &serde_json::Value) -> Option<Self> {
        if value.get("kind").and_then(|k| k.as_str()) != Some(KIND_ROUTING) {
            return None;
        }
        serde_json::from_value(value.get("decision")?.clone()).ok()
    }
}

/// One intake-queue entry: a raw signal plus a oneshot reply for the operator
/// API (`POST /api/signals` awaits the ack so it can report accepted vs.
/// duplicate).
pub struct IntakeItem {
    pub raw: RawSignal,
    pub ack: tokio::sync::oneshot::Sender<IntakeOutcome>,
}

/// Outcome of one intake item, reported back to the operator API.
/// Constructed once per webhook call and consumed once — the large variant
/// is not on a hot loop, so boxing buys nothing.
#[derive(Debug, Clone, PartialEq)]
#[allow(clippy::large_enum_variant)]
pub enum IntakeOutcome {
    Accepted(ThreatSignal),
    Duplicate(String),
    Rejected(String),
}

#[cfg(test)]
mod tests {
    use super::*;

    fn raw() -> RawSignal {
        RawSignal {
            external_id: "CVE-2026-1337".to_string(),
            source: Some("nvd".to_string()),
            title: None,
            description: Some("Remote code execution in example daemon.".to_string()),
            cvss: Some(9.8),
            cvss_vector: Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H".to_string()),
            weaknesses: vec!["CWE-94".to_string()],
            affected: vec!["cpe:2.3:a:example:daemon:1.0".to_string()],
            references: vec!["https://example.com/advisory".to_string()],
            exploit_available: Some(true),
            published: None,
        }
    }

    #[test]
    fn normalize_builds_canonical_signal() {
        let signal = normalize(raw()).expect("normalizes");
        assert_eq!(signal.external_id, "CVE-2026-1337");
        assert_eq!(signal.source, SignalSource::Nvd);
        assert!(signal.title.starts_with("Remote code execution"));
        assert!(!signal.title.is_empty());
        assert_eq!(signal.dedupe_key, "nvd:cve-2026-1337");
        assert!(signal.exploit_available);
        assert!(signal.published <= Utc::now());
    }

    #[test]
    fn normalize_rejects_invalid() {
        let mut missing_id = raw();
        missing_id.external_id = "  ".to_string();
        assert_eq!(
            normalize(missing_id).unwrap_err(),
            SignalError::MissingExternalId
        );

        let mut empty = raw();
        empty.title = Some(String::new());
        empty.description = Some(String::new());
        assert_eq!(normalize(empty).unwrap_err(), SignalError::MissingTitle);

        let mut bad_source = raw();
        bad_source.source = Some("dark-web".to_string());
        assert!(matches!(
            normalize(bad_source),
            Err(SignalError::UnknownSource(_))
        ));
    }

    #[test]
    fn source_parse_roundtrip() {
        for s in [
            "nvd",
            "NVD-feed",
            "cve",
            "siem-webhook",
            "honeypot",
            "manual",
        ] {
            assert!(SignalSource::parse(s).is_some(), "{s}");
        }
        assert!(SignalSource::parse("osv").is_none());
        assert_eq!(SignalSource::Cve.as_str(), "cve");
    }

    #[test]
    fn payload_roundtrip() {
        let signal = normalize(raw()).expect("normalizes");
        let restored = ThreatSignal::from_payload(&signal.payload()).expect("roundtrip");
        assert_eq!(restored.external_id, signal.external_id);
        assert_eq!(restored.id, signal.id);

        let ctx = ThreatContext {
            signal: signal.clone(),
            techniques: vec!["T1059".to_string()],
            actor: "unattributed".to_string(),
            confidence: 0.55,
            summary: signal.description.chars().take(200).collect(),
        };
        let restored_ctx = ThreatContext::from_payload(&ctx.payload()).expect("roundtrip");
        assert_eq!(restored_ctx.techniques, vec!["T1059".to_string()]);

        let decision = RoutingDecision {
            signal_id: signal.id,
            external_id: signal.external_id.clone(),
            severity: crate::events::Severity::Critical,
            route: classify::Route::HilQueue,
            reasons: vec!["cvss=9.8".to_string()],
            techniques: ctx.techniques.clone(),
        };
        let restored_decision =
            RoutingDecision::from_payload(&decision.payload()).expect("roundtrip");
        assert_eq!(
            restored_decision.severity,
            crate::events::Severity::Critical
        );
        assert!(ThreatSignal::from_payload(&ctx.payload()).is_none());
    }
}
