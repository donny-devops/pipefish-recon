//! RECON-A3 deterministic severity classifier.
//!
//! Pure logic — no LLM on the hot path (per SOUL.md). Severity is derived
//! from impact (CVSS base score), exploit-availability (CISA KEV / exploit
//! references), and exposure (operator-supplied watchlist of products/CPE
//! keywords). Routing follows POLICY.md §1.

use serde::{Deserialize, Serialize};

use crate::events::Severity;
use crate::signals::ThreatSignal;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "kebab-case")]
pub enum Route {
    /// LOW/MEDIUM — RECON-A4 may act autonomously.
    Autonomous,
    /// HIGH — RECON-A4 with policy gate.
    PolicyGate,
    /// CRITICAL — human-in-the-loop queue plus staged A4 dry-run.
    HilQueue,
}

impl Route {
    pub fn as_str(&self) -> &'static str {
        match self {
            Route::Autonomous => "autonomous",
            Route::PolicyGate => "policy-gate",
            Route::HilQueue => "hil-queue",
        }
    }

    /// Human-readable target for commit messages (POLICY §1 wording).
    pub fn label(&self) -> &'static str {
        match self {
            Route::Autonomous => "RECON-A4 autonomous",
            Route::PolicyGate => "RECON-A4 with policy gate",
            Route::HilQueue => "HIL escalation queue",
        }
    }
}

#[derive(Debug, Clone, PartialEq)]
pub struct Classification {
    pub severity: Severity,
    pub route: Route,
    pub reasons: Vec<String>,
}

/// Base severity from CVSS base score. Unscored signals default to MEDIUM:
/// unknown risk is not low risk.
fn base_severity(cvss: Option<f64>) -> Severity {
    match cvss {
        None => Severity::Medium,
        Some(v) if v >= 9.0 => Severity::Critical,
        Some(v) if v >= 7.0 => Severity::High,
        Some(v) if v >= 4.0 => Severity::Medium,
        Some(_) => Severity::Low,
    }
}

/// One-level upward adjustment, capped at CRITICAL.
fn bump(severity: Severity) -> Severity {
    match severity {
        Severity::Info | Severity::Low => Severity::Low,
        Severity::Medium => Severity::High,
        Severity::High => Severity::Critical,
        Severity::Critical => Severity::Critical,
    }
}

/// Does the watchlist keyword match this signal? Case-insensitive substring
/// over title, description, and affected CPE criteria.
fn exposed(signal: &ThreatSignal, keyword: &str) -> bool {
    let kw = keyword.trim().to_lowercase();
    if kw.is_empty() {
        return false;
    }
    signal.title.to_lowercase().contains(&kw)
        || signal.description.to_lowercase().contains(&kw)
        || signal
            .affected
            .iter()
            .any(|cpe| cpe.to_lowercase().contains(&kw))
}

/// Classify a signal into (severity, route, reasons).
///
/// * Base severity from CVSS.
/// * `exploit_available` bumps one level (KEV enrollment / exploit refs).
/// * Any exposure-watchlist match bumps one level.
/// * Route per POLICY §1: CRITICAL → HIL queue, HIGH → policy gate, else autonomous.
pub fn classify(signal: &ThreatSignal, exposure: &[String]) -> Classification {
    let mut severity = base_severity(signal.cvss);
    let mut reasons = Vec::new();
    match signal.cvss {
        Some(score) => reasons.push(format!("cvss={score:.1}")),
        None => reasons.push("cvss=unscored".to_string()),
    }

    if signal.exploit_available {
        let before = severity;
        severity = bump(severity);
        if severity != before {
            reasons.push("exploit-available".to_string());
        }
    }

    let hits: Vec<&str> = exposure
        .iter()
        .map(|k| k.as_str())
        .filter(|kw| exposed(signal, kw))
        .collect();
    if !hits.is_empty() {
        let before = severity;
        severity = bump(severity);
        if severity != before {
            reasons.push(format!("exposure:{}", hits.join(",")));
        }
    }

    let route = match severity {
        Severity::Critical => Route::HilQueue,
        Severity::High => Route::PolicyGate,
        _ => Route::Autonomous,
    };
    Classification {
        severity,
        route,
        reasons,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::signals::{normalize, RawSignal};

    fn signal(cvss: Option<f64>, exploit: bool) -> ThreatSignal {
        normalize(RawSignal {
            external_id: "CVE-2026-1337".to_string(),
            source: Some("nvd".to_string()),
            title: Some("example daemon RCE".to_string()),
            description: Some("Remote code execution in the example daemon.".to_string()),
            cvss,
            cvss_vector: None,
            weaknesses: vec![],
            affected: vec!["cpe:2.3:a:example:daemon:1.0".to_string()],
            references: vec![],
            exploit_available: Some(exploit),
            published: None,
        })
        .expect("normalizes")
    }

    #[test]
    fn cvss_bands_map_to_severity() {
        assert_eq!(
            classify(&signal(Some(9.8), false), &[]).severity,
            Severity::Critical
        );
        assert_eq!(
            classify(&signal(Some(8.5), false), &[]).severity,
            Severity::High
        );
        assert_eq!(
            classify(&signal(Some(5.5), false), &[]).severity,
            Severity::Medium
        );
        assert_eq!(
            classify(&signal(Some(1.2), false), &[]).severity,
            Severity::Low
        );
        assert_eq!(
            classify(&signal(None, false), &[]).severity,
            Severity::Medium
        );
    }

    #[test]
    fn route_follows_policy_gates() {
        assert_eq!(
            classify(&signal(Some(9.8), false), &[]).route,
            Route::HilQueue
        );
        assert_eq!(
            classify(&signal(Some(7.5), false), &[]).route,
            Route::PolicyGate
        );
        assert_eq!(
            classify(&signal(Some(5.0), false), &[]).route,
            Route::Autonomous
        );
        assert_eq!(
            classify(&signal(Some(1.0), false), &[]).route,
            Route::Autonomous
        );
    }

    #[test]
    fn exploit_availability_bumps_one_level() {
        let c = classify(&signal(Some(7.5), true), &[]);
        assert_eq!(c.severity, Severity::Critical);
        assert_eq!(c.route, Route::HilQueue);
        assert!(c.reasons.iter().any(|r| r == "exploit-available"));
    }

    #[test]
    fn exposure_watchlist_bumps_one_level() {
        let exposure = vec!["example daemon".to_string()];
        let c = classify(&signal(Some(5.5), false), &exposure);
        assert_eq!(c.severity, Severity::High);
        assert_eq!(c.route, Route::PolicyGate);
        assert!(c.reasons.iter().any(|r| r.starts_with("exposure:")));

        // No match → no bump.
        let c = classify(&signal(Some(5.5), false), &["other product".to_string()]);
        assert_eq!(c.severity, Severity::Medium);
    }

    #[test]
    fn bumps_cap_at_critical() {
        let exposure = vec!["example".to_string()];
        let c = classify(&signal(Some(9.8), true), &exposure);
        assert_eq!(c.severity, Severity::Critical);
    }

    #[test]
    fn blank_keywords_never_match() {
        let c = classify(
            &signal(Some(5.0), false),
            &["".to_string(), "  ".to_string()],
        );
        assert_eq!(c.severity, Severity::Medium);
    }
}
