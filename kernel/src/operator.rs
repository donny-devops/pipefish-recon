//! Operator HTTP surface — localhost JSON API for the dashboard.
//!
//! Serves public status, the recent bus ring, the loaded ACL matrix, and the
//! threat-signal pipeline view (v0.3). `POST /api/signals` is the SIEM webhook
//! ingest path: it is ACL-gated on `(recon-a1, siem-webhook)` and hands the
//! raw signal to RECON-A1's intake queue. Private keys never appear on this
//! API.

use std::collections::{HashMap, VecDeque};
use std::net::SocketAddr;
use std::sync::Arc;
use std::time::Duration;

use axum::extract::{Query, State};
use axum::http::{header, HeaderValue, Method, StatusCode};
use axum::response::Json;
use axum::routing::get;
use axum::Router;
use serde::{Deserialize, Serialize};
use tokio::net::TcpListener;
use tokio::sync::{mpsc, oneshot, Mutex};
use tower_http::cors::CorsLayer;

use crate::events::{BusEvent, CommitType, ContextId, ContextScope};
use crate::mcp::policy::ToolPolicy;
use crate::signals::{
    IntakeItem, IntakeOutcome, RawSignal, RoutingDecision, ThreatSignal, KIND_ROUTING, KIND_SIGNAL,
};

pub const DEFAULT_BIND: &str = "127.0.0.1:8080";
pub const RING_CAPACITY: usize = 256;
pub const SIGNAL_RING_CAPACITY: usize = 512;
/// How long the ingest handler waits for A1's intake ack before 504.
const INTAKE_ACK_TIMEOUT: Duration = Duration::from_secs(5);

#[derive(Clone)]
pub struct OperatorState {
    ring: Arc<Mutex<VecDeque<BusEvent>>>,
    policy: Arc<ToolPolicy>,
    capacity: usize,
    signals: Arc<Mutex<VecDeque<SignalRow>>>,
    intake_tx: Option<mpsc::Sender<IntakeItem>>,
    bus_tx: Option<mpsc::Sender<BusEvent>>,
}

/// One row of the operator signal view: the normalized signal plus A3's
/// routing outcome once it lands.
#[derive(Debug, Clone, Serialize)]
pub struct SignalRow {
    pub id: uuid::Uuid,
    pub external_id: String,
    pub source: String,
    pub title: String,
    pub cvss: Option<f64>,
    pub exploit_available: bool,
    pub published: chrono::DateTime<chrono::Utc>,
    pub received: chrono::DateTime<chrono::Utc>,
    pub severity: Option<String>,
    pub route: Option<String>,
    pub techniques: Vec<String>,
}

impl SignalRow {
    fn from_signal(signal: &ThreatSignal) -> Self {
        Self {
            id: signal.id,
            external_id: signal.external_id.clone(),
            source: signal.source.as_str().to_string(),
            title: signal.title.clone(),
            cvss: signal.cvss,
            exploit_available: signal.exploit_available,
            published: signal.published,
            received: signal.received,
            severity: None,
            route: None,
            techniques: Vec::new(),
        }
    }
}

#[derive(Debug, Serialize)]
pub struct SignalsResponse {
    pub signals: Vec<SignalRow>,
    /// severity (or "pending") → count over the retained rows.
    pub tally: HashMap<String, usize>,
}

#[derive(Debug, Serialize)]
pub struct IngestResponse {
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub signal: Option<SignalRow>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub error: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct HealthResponse {
    pub status: &'static str,
}

#[derive(Debug, Serialize)]
pub struct ComponentStatus {
    pub id: String,
    pub kind: &'static str,
    pub online: bool,
    pub last_event_at: Option<chrono::DateTime<chrono::Utc>>,
    pub last_commit: Option<String>,
}

#[derive(Debug, Serialize)]
pub struct StatusResponse {
    pub kernel: &'static str,
    pub contexts: Vec<ComponentStatus>,
    pub agents: Vec<ComponentStatus>,
}

#[derive(Debug, Deserialize)]
pub struct EventsQuery {
    pub limit: Option<usize>,
}

#[derive(Debug, Deserialize)]
pub struct SignalsQuery {
    pub limit: Option<usize>,
}

impl OperatorState {
    pub fn new(policy: Arc<ToolPolicy>, capacity: usize) -> Self {
        Self {
            ring: Arc::new(Mutex::new(VecDeque::with_capacity(capacity))),
            policy,
            capacity,
            signals: Arc::new(Mutex::new(VecDeque::with_capacity(SIGNAL_RING_CAPACITY))),
            intake_tx: None,
            bus_tx: None,
        }
    }

    pub fn with_intake(mut self, intake_tx: mpsc::Sender<IntakeItem>) -> Self {
        self.intake_tx = Some(intake_tx);
        self
    }

    pub fn with_bus(mut self, bus_tx: mpsc::Sender<BusEvent>) -> Self {
        self.bus_tx = Some(bus_tx);
        self
    }

    pub async fn push(&self, evt: BusEvent) {
        self.track_signal_event(&evt).await;
        let mut ring = self.ring.lock().await;
        if ring.len() >= self.capacity {
            ring.pop_front();
        }
        ring.push_back(evt);
    }

    /// Keep the signal view in sync with the bus stream: A1's signal events
    /// insert rows, A3's routing decisions fill in severity/route/techniques.
    async fn track_signal_event(&self, evt: &BusEvent) {
        let Some(payload) = &evt.payload else { return };
        match payload.get("kind").and_then(|k| k.as_str()) {
            Some(KIND_SIGNAL) => {
                if let Some(signal) = ThreatSignal::from_payload(payload) {
                    let mut signals = self.signals.lock().await;
                    if signals.len() >= SIGNAL_RING_CAPACITY {
                        signals.pop_front();
                    }
                    signals.push_back(SignalRow::from_signal(&signal));
                }
            }
            Some(KIND_ROUTING) => {
                if let Some(decision) = RoutingDecision::from_payload(payload) {
                    let mut signals = self.signals.lock().await;
                    if let Some(row) = signals.iter_mut().find(|r| r.id == decision.signal_id) {
                        row.severity = Some(decision.severity.as_str().to_string());
                        row.route = Some(decision.route.as_str().to_string());
                        row.techniques = decision.techniques.clone();
                    }
                }
            }
            _ => {}
        }
    }

    pub async fn events(&self, limit: usize) -> Vec<BusEvent> {
        let ring = self.ring.lock().await;
        let n = limit.min(ring.len());
        ring.iter()
            .rev()
            .take(n)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect()
    }

    pub async fn signals(&self, limit: usize) -> SignalsResponse {
        let signals = self.signals.lock().await;
        let n = limit.min(signals.len());
        let rows: Vec<SignalRow> = signals
            .iter()
            .rev()
            .take(n)
            .cloned()
            .collect::<Vec<_>>()
            .into_iter()
            .rev()
            .collect();
        let mut tally: HashMap<String, usize> = HashMap::new();
        for row in rows.iter() {
            let key = row
                .severity
                .clone()
                .unwrap_or_else(|| "pending".to_string());
            *tally.entry(key).or_insert(0) += 1;
        }
        SignalsResponse {
            signals: rows,
            tally,
        }
    }

    /// Emit a policy-denial commit for operator-surface refusals (POLICY.md:
    /// violations are emitted as `chore(core): policy denied …`).
    async fn emit_denial(&self, agent: &str, tool: &str) {
        if let Some(bus_tx) = &self.bus_tx {
            let evt = BusEvent::new(
                ContextId::Core,
                CommitType::Chore,
                ContextScope::Core,
                format!("policy denied {agent} {tool} via operator ingest"),
            );
            let _ = bus_tx.send(evt).await;
        }
    }

    pub fn policy(&self) -> &ToolPolicy {
        &self.policy
    }

    pub async fn status(&self) -> StatusResponse {
        let ring = self.ring.lock().await;
        let mut last: HashMap<ContextId, &BusEvent> = HashMap::new();
        for evt in ring.iter() {
            last.insert(evt.source, evt);
        }
        let mut contexts = Vec::new();
        let mut agents = Vec::new();
        for id in ContextId::all_runtime() {
            let seen = last.get(id);
            let row = ComponentStatus {
                id: id.as_str().to_string(),
                kind: if id.is_agent() { "agent" } else { "context" },
                online: seen.is_some(),
                last_event_at: seen.map(|e| e.timestamp),
                last_commit: seen.map(|e| e.to_commit_string()),
            };
            if id.is_agent() {
                agents.push(row);
            } else {
                contexts.push(row);
            }
        }
        StatusResponse {
            kernel: "online",
            contexts,
            agents,
        }
    }
}

pub fn router(state: OperatorState) -> Router {
    let cors = CorsLayer::new()
        .allow_origin([
            HeaderValue::from_static("http://localhost:3000"),
            HeaderValue::from_static("http://127.0.0.1:3000"),
        ])
        .allow_methods([Method::GET, Method::POST])
        .allow_headers([header::CONTENT_TYPE]);

    Router::new()
        .route("/health", get(health))
        .route("/api/status", get(status))
        .route("/api/events", get(events))
        .route("/api/policy", get(policy))
        .route("/api/signals", get(signals_list).post(signals_ingest))
        .layer(cors)
        .with_state(state)
}

pub async fn serve(bind: &str, state: OperatorState) -> anyhow::Result<()> {
    let addr: SocketAddr = bind.parse()?;
    let listener = TcpListener::bind(addr).await?;
    tracing::info!(%addr, "operator HTTP listening");
    axum::serve(listener, router(state)).await?;
    Ok(())
}

async fn health() -> Json<HealthResponse> {
    Json(HealthResponse { status: "ok" })
}

async fn status(State(state): State<OperatorState>) -> Json<StatusResponse> {
    Json(state.status().await)
}

async fn events(
    State(state): State<OperatorState>,
    Query(q): Query<EventsQuery>,
) -> Json<Vec<BusEvent>> {
    let limit = q.limit.unwrap_or(50).min(RING_CAPACITY);
    Json(state.events(limit).await)
}

async fn policy(State(state): State<OperatorState>) -> Json<crate::mcp::policy::PolicyMatrix> {
    Json(state.policy().matrix())
}

async fn signals_list(
    State(state): State<OperatorState>,
    Query(q): Query<SignalsQuery>,
) -> Json<SignalsResponse> {
    let limit = q.limit.unwrap_or(50).min(SIGNAL_RING_CAPACITY);
    Json(state.signals(limit).await)
}

/// SIEM webhook ingest. ACL-gated on `(recon-a1, siem-webhook)`; forwards the
/// raw signal to A1's intake queue and reports accepted / duplicate / rejected.
async fn signals_ingest(
    State(state): State<OperatorState>,
    Json(raw): Json<RawSignal>,
) -> (StatusCode, Json<IngestResponse>) {
    if !state.policy().is_allowed("recon-a1", "siem-webhook") {
        state.emit_denial("recon-a1", "siem-webhook").await;
        return (
            StatusCode::FORBIDDEN,
            Json(IngestResponse {
                status: "denied",
                signal: None,
                error: Some("policy denied recon-a1 siem-webhook".to_string()),
            }),
        );
    }
    let Some(intake_tx) = &state.intake_tx else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(IngestResponse {
                status: "unavailable",
                signal: None,
                error: Some("signal intake not wired".to_string()),
            }),
        );
    };
    let (ack_tx, ack_rx) = oneshot::channel();
    if intake_tx
        .send(IntakeItem { raw, ack: ack_tx })
        .await
        .is_err()
    {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            Json(IngestResponse {
                status: "unavailable",
                signal: None,
                error: Some("signal intake closed".to_string()),
            }),
        );
    }
    let outcome = match tokio::time::timeout(INTAKE_ACK_TIMEOUT, ack_rx).await {
        Ok(Ok(outcome)) => outcome,
        Ok(Err(_)) => {
            return (
                StatusCode::SERVICE_UNAVAILABLE,
                Json(IngestResponse {
                    status: "unavailable",
                    signal: None,
                    error: Some("intake ack dropped".to_string()),
                }),
            )
        }
        Err(_) => {
            return (
                StatusCode::GATEWAY_TIMEOUT,
                Json(IngestResponse {
                    status: "timeout",
                    signal: None,
                    error: Some("intake ack timed out".to_string()),
                }),
            )
        }
    };
    match outcome {
        IntakeOutcome::Accepted(signal) => (
            StatusCode::ACCEPTED,
            Json(IngestResponse {
                status: "accepted",
                signal: Some(SignalRow::from_signal(&signal)),
                error: None,
            }),
        ),
        IntakeOutcome::Duplicate(key) => (
            StatusCode::OK,
            Json(IngestResponse {
                status: "duplicate",
                signal: None,
                error: Some(format!("already ingested: {key}")),
            }),
        ),
        IntakeOutcome::Rejected(reason) => (
            StatusCode::UNPROCESSABLE_ENTITY,
            Json(IngestResponse {
                status: "rejected",
                signal: None,
                error: Some(reason),
            }),
        ),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::events::Severity;
    use crate::signals::classify::Route;
    use crate::signals::{normalize, RawSignal};
    use axum::body::Body;
    use axum::http::Request;
    use http_body_util::BodyExt;
    use tower::ServiceExt as _;

    async fn json_body(res: axum::response::Response) -> serde_json::Value {
        let bytes = res.into_body().collect().await.unwrap().to_bytes();
        serde_json::from_slice(&bytes).unwrap()
    }

    fn test_signal() -> ThreatSignal {
        normalize(RawSignal {
            external_id: "CVE-2026-1337".to_string(),
            source: Some("nvd".to_string()),
            title: Some("example daemon RCE".to_string()),
            description: Some("Remote code execution.".to_string()),
            cvss: Some(9.8),
            cvss_vector: None,
            weaknesses: vec![],
            affected: vec![],
            references: vec![],
            exploit_available: Some(true),
            published: None,
        })
        .expect("normalizes")
    }

    #[tokio::test]
    async fn health_ok() {
        let state = OperatorState::new(Arc::new(ToolPolicy::new()), 16);
        let app = router(state);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/health")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let v = json_body(res).await;
        assert_eq!(v["status"], "ok");
    }

    #[tokio::test]
    async fn events_and_status_and_policy() {
        let mut policy = ToolPolicy::new();
        policy.allow("recon-a1", "cve-feed");
        let state = OperatorState::new(Arc::new(policy), 16);
        state
            .push(BusEvent::new(
                ContextId::ReconA1,
                CommitType::Feat,
                ContextScope::Bus,
                "RECON-A1 online",
            ))
            .await;

        let app = router(state.clone());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/events?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let events = json_body(res).await;
        assert_eq!(events.as_array().unwrap().len(), 1);
        assert_eq!(events[0]["source"], "recon-a1");

        let app = router(state.clone());
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/status")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let status = json_body(res).await;
        assert_eq!(status["kernel"], "online");
        let agents = status["agents"].as_array().unwrap();
        let a1 = agents.iter().find(|a| a["id"] == "recon-a1").unwrap();
        assert_eq!(a1["online"], true);

        let app = router(state);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/policy")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        let matrix = json_body(res).await;
        assert!(matrix["allow"]
            .as_array()
            .unwrap()
            .iter()
            .any(|p| p[0] == "recon-a1" && p[1] == "cve-feed"));
    }

    #[tokio::test]
    async fn signal_rows_track_bus_pipeline() {
        let state = OperatorState::new(Arc::new(ToolPolicy::new()), 16);
        let signal = test_signal();

        // A1 signal event → pending row.
        state
            .push(
                BusEvent::new(
                    ContextId::ReconA1,
                    CommitType::Feat,
                    ContextScope::Bus,
                    "ingested",
                )
                .with_payload(signal.payload()),
            )
            .await;
        let view = state.signals(10).await;
        assert_eq!(view.signals.len(), 1);
        assert_eq!(view.signals[0].severity, None);
        assert_eq!(view.tally.get("pending"), Some(&1));

        // A3 routing decision → row gains severity/route/techniques.
        let decision = RoutingDecision {
            signal_id: signal.id,
            external_id: signal.external_id.clone(),
            severity: Severity::Critical,
            route: Route::HilQueue,
            reasons: vec!["cvss=9.8".to_string(), "exploit-available".to_string()],
            techniques: vec!["T1059".to_string()],
        };
        state
            .push(
                BusEvent::new(
                    ContextId::ReconA3,
                    CommitType::Feat,
                    ContextScope::Core,
                    "routed",
                )
                .with_payload(decision.payload()),
            )
            .await;
        let view = state.signals(10).await;
        assert_eq!(view.signals[0].severity.as_deref(), Some("critical"));
        assert_eq!(view.signals[0].route.as_deref(), Some("hil-queue"));
        assert_eq!(view.signals[0].techniques, vec!["T1059".to_string()]);
        assert_eq!(view.tally.get("critical"), Some(&1));
    }

    /// Stub A1 intake: ack every item as accepted.
    fn stub_intake() -> mpsc::Sender<IntakeItem> {
        let (tx, mut rx) = mpsc::channel::<IntakeItem>(8);
        tokio::spawn(async move {
            while let Some(item) = rx.recv().await {
                let signal = normalize(item.raw).expect("test raw normalizes");
                let _ = item.ack.send(IntakeOutcome::Accepted(signal));
            }
        });
        tx
    }

    #[tokio::test]
    async fn ingest_accepts_when_policy_allows() {
        let mut policy = ToolPolicy::new();
        policy.allow("recon-a1", "siem-webhook");
        let state = OperatorState::new(Arc::new(policy), 16).with_intake(stub_intake());
        let app = router(state);

        let body = serde_json::json!({
            "external_id": "CVE-2026-1337",
            "source": "siem",
            "title": "edge appliance RCE",
            "description": "Remote code execution on the edge appliance.",
            "cvss": 9.8
        });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/signals")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::ACCEPTED);
        let v = json_body(res).await;
        assert_eq!(v["status"], "accepted");
        assert_eq!(v["signal"]["external_id"], "CVE-2026-1337");
        assert_eq!(v["signal"]["source"], "siem");
    }

    #[tokio::test]
    async fn ingest_denied_without_acl() {
        // Policy has no siem-webhook grant → 403 + policy-denied bus event.
        let policy = ToolPolicy::new();
        let (bus_tx, mut bus_rx) = mpsc::channel(8);
        let state = OperatorState::new(Arc::new(policy), 16)
            .with_intake(stub_intake())
            .with_bus(bus_tx);
        let app = router(state);

        let body = serde_json::json!({ "external_id": "CVE-2026-1337", "title": "x" });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/signals")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::FORBIDDEN);
        let denial = bus_rx.recv().await.expect("denial event");
        assert!(denial
            .description
            .contains("policy denied recon-a1 siem-webhook"));
    }

    #[tokio::test]
    async fn ingest_unavailable_without_intake() {
        let mut policy = ToolPolicy::new();
        policy.allow("recon-a1", "siem-webhook");
        let state = OperatorState::new(Arc::new(policy), 16);
        let app = router(state);
        let body = serde_json::json!({ "external_id": "CVE-2026-1337", "title": "x" });
        let res = app
            .oneshot(
                Request::builder()
                    .method("POST")
                    .uri("/api/signals")
                    .header(header::CONTENT_TYPE, "application/json")
                    .body(Body::from(serde_json::to_vec(&body).unwrap()))
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::SERVICE_UNAVAILABLE);
    }

    #[tokio::test]
    async fn signals_endpoint_lists_rows() {
        let state = OperatorState::new(Arc::new(ToolPolicy::new()), 16);
        let signal = test_signal();
        state
            .push(
                BusEvent::new(
                    ContextId::ReconA1,
                    CommitType::Feat,
                    ContextScope::Bus,
                    "ingested",
                )
                .with_payload(signal.payload()),
            )
            .await;
        let app = router(state);
        let res = app
            .oneshot(
                Request::builder()
                    .uri("/api/signals?limit=10")
                    .body(Body::empty())
                    .unwrap(),
            )
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::OK);
        let v = json_body(res).await;
        assert_eq!(v["signals"].as_array().unwrap().len(), 1);
        assert_eq!(v["signals"][0]["external_id"], "CVE-2026-1337");
        assert_eq!(v["tally"]["pending"], 1);
    }
}
