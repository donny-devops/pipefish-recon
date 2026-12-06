//! NVD API 2.0 client types and parser.
//!
//! The HTTP transport is only compiled with the `live-feeds` Cargo feature
//! (see [`HttpFeedClient`]). Parsing and normalization are always available
//! and unit-tested against recorded response bodies, so the default CI build
//! keeps full coverage without network access.
//!
//! RECON-A1 polls `https://services.nvd.nist.gov/rest/json/cves/2.0` for the
//! window since its last successful poll (24h lookback on first boot).

use chrono::{DateTime, NaiveDateTime, Utc};
use serde::Deserialize;

use super::{RawSignal, SignalSource};

pub const NVD_BASE_URL: &str = "https://services.nvd.nist.gov/rest/json/cves/2.0";

/// NVD returns ISO-8601 timestamps *without* a timezone offset (UTC implied),
/// e.g. `2026-11-20T14:00:00.000`. Accept that plus full RFC3339.
fn de_opt_datetime<'de, D>(deserializer: D) -> Result<Option<DateTime<Utc>>, D::Error>
where
    D: serde::Deserializer<'de>,
{
    let raw = Option::<String>::deserialize(deserializer)?;
    let Some(s) = raw else { return Ok(None) };
    if let Ok(dt) = DateTime::parse_from_rfc3339(&s) {
        return Ok(Some(dt.with_timezone(&Utc)));
    }
    NaiveDateTime::parse_from_str(&s, "%Y-%m-%dT%H:%M:%S%.3f")
        .map(|naive| Some(naive.and_utc()))
        .map_err(serde::de::Error::custom)
}

/// Build the `cves/2.0` recent-CVEs URL for a poll window.
pub fn nvd_recent_url(start: DateTime<Utc>, end: DateTime<Utc>) -> String {
    let fmt = |t: DateTime<Utc>| t.format("%Y-%m-%dT%H:%M:%S%.3f").to_string();
    format!(
        "{NVD_BASE_URL}?pubStartDate={}&pubEndDate={}",
        fmt(start),
        fmt(end)
    )
}

// ---------------------------------------------------------------------------
// Response schema (only the fields RECON consumes)
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, Deserialize)]
pub struct NvdResponse {
    #[serde(default)]
    pub vulnerabilities: Vec<NvdVulnerability>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdVulnerability {
    pub cve: NvdCve,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdCve {
    pub id: String,
    #[serde(default, deserialize_with = "de_opt_datetime")]
    pub published: Option<DateTime<Utc>>,
    #[serde(default)]
    pub descriptions: Vec<NvdLangValue>,
    #[serde(rename = "lastModified", default, deserialize_with = "de_opt_datetime")]
    pub last_modified: Option<DateTime<Utc>>,
    #[serde(default)]
    pub metrics: NvdMetrics,
    #[serde(default)]
    pub weaknesses: Vec<NvdWeakness>,
    #[serde(default)]
    pub configurations: Vec<NvdConfiguration>,
    #[serde(default)]
    pub references: Vec<NvdReference>,
    /// CISA KEV enrollment — presence means known-exploited.
    #[serde(rename = "cisaExploitAdd")]
    pub cisa_exploit_add: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdLangValue {
    pub lang: Option<String>,
    #[serde(default)]
    pub value: String,
}

#[derive(Debug, Clone, Default, Deserialize)]
pub struct NvdMetrics {
    #[serde(rename = "cvssMetricV40", default)]
    pub v40: Vec<NvdCvssMetric>,
    #[serde(rename = "cvssMetricV31", default)]
    pub v31: Vec<NvdCvssMetric>,
    #[serde(rename = "cvssMetricV30", default)]
    pub v30: Vec<NvdCvssMetric>,
    #[serde(rename = "cvssMetricV2", default)]
    pub v2: Vec<NvdCvssMetric>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdCvssMetric {
    #[serde(rename = "cvssData")]
    pub cvss_data: NvdCvssData,
}

#[derive(Debug, Clone, Deserialize)]
#[serde(rename_all = "camelCase")]
pub struct NvdCvssData {
    pub base_score: Option<f64>,
    #[serde(default)]
    pub vector_string: Option<String>,
    #[serde(default)]
    pub base_severity: Option<String>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdWeakness {
    #[serde(default)]
    pub description: Vec<NvdLangValue>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdConfiguration {
    #[serde(default)]
    pub nodes: Vec<NvdNode>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdNode {
    #[serde(rename = "cpeMatch", default)]
    pub cpe_match: Vec<NvdCpeMatch>,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdCpeMatch {
    pub criteria: Option<String>,
    #[serde(default)]
    pub vulnerable: bool,
}

#[derive(Debug, Clone, Deserialize)]
pub struct NvdReference {
    #[serde(default)]
    pub url: Option<String>,
    #[serde(default)]
    pub tags: Vec<String>,
}

impl NvdCve {
    /// Highest CVSS base score across all metric versions (V40 > V31 > V30 > V2
    /// order on ties) plus the winning metric's vector.
    fn best_cvss(&self) -> (Option<f64>, Option<String>) {
        let mut best: Option<(&f64, &Option<String>)> = None;
        for metric in self
            .metrics
            .v40
            .iter()
            .chain(self.metrics.v31.iter())
            .chain(self.metrics.v30.iter())
            .chain(self.metrics.v2.iter())
        {
            if let Some(score) = &metric.cvss_data.base_score {
                let better = best
                    .map(|(b, _)| score.partial_cmp(b) == Some(std::cmp::Ordering::Greater))
                    .unwrap_or(true);
                if better {
                    best = Some((score, &metric.cvss_data.vector_string));
                }
            }
        }
        best.map(|(s, v)| (Some(*s), v.clone()))
            .unwrap_or((None, None))
    }

    fn english_description(&self) -> String {
        self.descriptions
            .iter()
            .find(|d| d.lang.as_deref() == Some("en"))
            .map(|d| d.value.clone())
            .unwrap_or_default()
    }

    fn weaknesses(&self) -> Vec<String> {
        self.weaknesses
            .iter()
            .flat_map(|w| &w.description)
            .filter(|d| d.lang.as_deref() == Some("en"))
            .map(|d| d.value.clone())
            .filter(|v| !v.is_empty())
            .collect()
    }

    fn affected_cpes(&self) -> Vec<String> {
        self.configurations
            .iter()
            .flat_map(|c| &c.nodes)
            .flat_map(|n| &n.cpe_match)
            .filter(|m| m.vulnerable)
            .filter_map(|m| m.criteria.clone())
            .collect()
    }

    fn reference_urls(&self) -> Vec<String> {
        self.references
            .iter()
            .filter_map(|r| r.url.clone())
            .collect()
    }

    fn exploit_available(&self) -> bool {
        self.cisa_exploit_add.is_some()
            || self
                .references
                .iter()
                .any(|r| r.tags.iter().any(|t| t.eq_ignore_ascii_case("exploit")))
    }

    pub fn to_raw_signal(&self) -> RawSignal {
        let (cvss, cvss_vector) = self.best_cvss();
        let description = self.english_description();
        RawSignal {
            external_id: self.id.clone(),
            source: Some(SignalSource::Nvd.as_str().to_string()),
            title: None, // title derived from description by normalize()
            description: Some(description),
            cvss,
            cvss_vector,
            weaknesses: self.weaknesses(),
            affected: self.affected_cpes(),
            references: self.reference_urls(),
            exploit_available: Some(self.exploit_available()),
            published: self.published,
        }
    }
}

/// Parse an NVD `cves/2.0` response body into raw signals (pre-normalization).
pub fn parse_nvd_response(body: &str) -> Result<Vec<RawSignal>, serde_json::Error> {
    let parsed: NvdResponse = serde_json::from_str(body)?;
    Ok(parsed
        .vulnerabilities
        .iter()
        .map(|v| v.cve.to_raw_signal())
        .collect())
}

// ---------------------------------------------------------------------------
// Transport
// ---------------------------------------------------------------------------

#[derive(Debug, thiserror::Error)]
pub enum FeedError {
    #[cfg(feature = "live-feeds")]
    #[error("http error: {0}")]
    Http(#[from] reqwest::Error),
    #[error("feed returned HTTP status {0}")]
    Status(u16),
    #[error("feed error: {0}")]
    Other(String),
}

/// Minimal async fetch abstraction so the poller is testable without network.
/// Used only inside this crate (generic, never `dyn`), so the lack of auto
/// trait bounds on the returned future is fine.
#[allow(async_fn_in_trait)]
pub trait FeedClient: Send + Sync {
    async fn fetch(&self, url: &str) -> Result<String, FeedError>;
}

/// Default poll interval: 30 minutes (well inside NVD's unauthenticated
/// rate limit of 5 requests / 30s).
pub const DEFAULT_POLL_INTERVAL_SECS: u64 = 1800;

/// Poll interval from `PIPEFISH_NVD_POLL_SECS` (clamped to >= 5 minutes).
pub fn nvd_poll_interval() -> std::time::Duration {
    let secs: u64 = std::env::var("PIPEFISH_NVD_POLL_SECS")
        .ok()
        .and_then(|v| v.parse().ok())
        .unwrap_or(DEFAULT_POLL_INTERVAL_SECS);
    std::time::Duration::from_secs(secs.max(300))
}

/// Live NVD client (requires the `live-feeds` feature). Authenticates with the
/// optional `NVD_API_KEY` environment variable.
#[cfg(feature = "live-feeds")]
#[derive(Debug, Clone)]
pub struct HttpFeedClient {
    client: reqwest::Client,
    api_key: Option<String>,
}

#[cfg(feature = "live-feeds")]
impl HttpFeedClient {
    pub fn new(api_key: Option<String>) -> Result<Self, FeedError> {
        let client = reqwest::Client::builder()
            .user_agent("pipefish-recon-kernel/0.3")
            .build()?;
        Ok(Self { client, api_key })
    }

    pub fn from_env() -> Result<Self, FeedError> {
        Self::new(std::env::var("NVD_API_KEY").ok())
    }
}

#[cfg(feature = "live-feeds")]
impl FeedClient for HttpFeedClient {
    async fn fetch(&self, url: &str) -> Result<String, FeedError> {
        let mut req = self.client.get(url);
        if let Some(key) = &self.api_key {
            req = req.header("apiKey", key);
        }
        let res = req.send().await?;
        let status = res.status();
        if !status.is_success() {
            return Err(FeedError::Status(status.as_u16()));
        }
        Ok(res.text().await?)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    const FIXTURE: &str = r##"{
      "resultsPerPage": 2,
      "startIndex": 0,
      "totalResults": 2,
      "vulnerabilities": [
        {
          "cve": {
            "id": "CVE-2026-1337",
            "published": "2026-11-20T14:00:00.000",
            "lastModified": "2026-11-21T09:30:00.000",
            "descriptions": [
              { "lang": "en", "value": "Remote code execution in the example daemon via a crafted config." },
              { "lang": "es", "value": "spanish text ignored" }
            ],
            "metrics": {
              "cvssMetricV31": [
                {
                  "type": "Primary",
                  "cvssData": {
                    "baseScore": 9.8,
                    "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
                    "baseSeverity": "CRITICAL"
                  }
                }
              ]
            },
            "weaknesses": [
              { "description": [ { "lang": "en", "value": "CWE-94" } ] }
            ],
            "configurations": [
              { "nodes": [ { "cpeMatch": [
                  { "criteria": "cpe:2.3:a:example:daemon:*:*:*:*:*:*:*:*", "vulnerable": true },
                  { "criteria": "cpe:2.3:a:example:safe:*:*:*:*:*:*:*:*", "vulnerable": false }
              ] } ] }
            ],
            "references": [
              { "url": "https://example.com/advisory", "tags": ["Vendor Advisory"] },
              { "url": "https://example.com/poc", "tags": ["Exploit", "Third Party Advisory"] }
            ],
            "cisaExploitAdd": "2026-11-22"
          }
        },
        {
          "cve": {
            "id": "CVE-2026-9999",
            "published": "2026-11-21T10:00:00.000",
            "descriptions": [
              { "lang": "en", "value": "A NULL pointer dereference causes a denial of service." }
            ],
            "metrics": {
              "cvssMetricV40": [
                { "cvssData": { "baseScore": 8.7, "vectorString": "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:N/VA:N/SC:N/SI:N/SA:N" } }
              ],
              "cvssMetricV2": [
                { "cvssData": { "baseScore": 5.0, "vectorString": "AV:N/AC:L/Au:N/C:N/I:N/A:P" } }
              ]
            },
            "references": [ { "url": "https://nvd.nist.gov/vuln/detail/CVE-2026-9999" } ]
          }
        }
      ]
    }"##;

    #[test]
    fn parses_nvd_response_to_raw_signals() {
        let raws = parse_nvd_response(FIXTURE).expect("fixture parses");
        assert_eq!(raws.len(), 2);

        let first = &raws[0];
        assert_eq!(first.external_id, "CVE-2026-1337");
        assert_eq!(first.source.as_deref(), Some("nvd"));
        assert_eq!(first.cvss, Some(9.8));
        assert_eq!(
            first.cvss_vector.as_deref(),
            Some("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
        );
        assert_eq!(first.weaknesses, vec!["CWE-94".to_string()]);
        // Only the vulnerable CPE is collected.
        assert_eq!(
            first.affected,
            vec!["cpe:2.3:a:example:daemon:*:*:*:*:*:*:*:*".to_string()]
        );
        assert_eq!(first.exploit_available, Some(true));
        assert!(first.published.is_some());
        assert!(first
            .description
            .as_deref()
            .expect("description")
            .starts_with("Remote code execution"));

        // V40 score wins over the V2 score for the second CVE.
        let second = &raws[1];
        assert_eq!(second.cvss, Some(8.7));
        assert_eq!(second.exploit_available, Some(false));
    }

    #[test]
    fn parse_rejects_garbage() {
        assert!(parse_nvd_response("not json").is_err());
        assert!(parse_nvd_response("{}").is_ok()); // zero vulnerabilities
    }

    #[test]
    fn nvd_url_formats_window() {
        let start: DateTime<Utc> = "2026-11-27T00:00:00Z".parse().unwrap();
        let end: DateTime<Utc> = "2026-11-28T00:00:00Z".parse().unwrap();
        let url = nvd_recent_url(start, end);
        assert!(url.starts_with(NVD_BASE_URL));
        assert!(url.contains("pubStartDate=2026-11-27T00:00:00.000"));
        assert!(url.contains("pubEndDate=2026-11-28T00:00:00.000"));
    }
}
