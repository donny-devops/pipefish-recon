# PipeFish RECON - Agentic OS

> A living threat intelligence organism whose nervous system is the
> **Agentic OS kernel**. Five AI agents observing, reasoning, and acting
> under a constitutional policy loaded from `POLICY.md`.

**v0.3.0** boots five runtime contexts **and** RECON-A1 … A5, enforces a
deny-by-default tool ACL parsed from `POLICY.md` §2, writes the full bus
stream to `audit_log.jsonl`, and serves a localhost operator API consumed
by the Next.js dashboard. The passive threat-intel pipeline is live:
RECON-A1 ingests signals (SIEM webhook, plus an NVD poller behind the
`live-feeds` feature), RECON-A2 enriches them with MITRE ATT&CK techniques,
and RECON-A3 routes them by deterministic severity. LLM providers,
nftables apply, and `POLICY.md.sig` verification are **not** in this
release — see [`ROADMAP.md`](./ROADMAP.md).

## Monorepo layout

```
.
  kernel/            # Rust package pipefish-recon-kernel 0.3.0 (lib + bin)
    src/main.rs      # Kernel entrypoint
    src/contexts/    # core, bus, llm, tool, dx
    src/agents/      # RECON-A1 .. A5 (spawned at boot)
    src/signals/     # ThreatSignal schema, dedup, NVD parser, severity classifier
    src/crypto/      # ML-KEM-768 + SLH-DSA (feature-gated)
    src/mcp/         # Tool registry + POLICY.md ACL parser
    src/operator.rs  # Localhost JSON API
    src/commits/     # Conventional Commit formatter
    src/events.rs    # BusEvent schema
  dashboard/         # Next.js 15 operator UI
  .github/
    workflows/       # CI, release, cargo-audit
    dependabot.yml
  RECON.md           # Mission and principles
  SOUL.md            # Agent role definitions
  POLICY.md          # Operating constitution (ACL loaded at boot)
  ROADMAP.md         # What ships when
```

## Kernel architecture (what actually boots)

`kernel/src/main.rs` loads `POLICY.md`, constructs a bounded mpsc bus
(`capacity = 1024`), and runs five contexts plus five agents concurrently.
Shutdown is Ctrl+C on all platforms and SIGTERM on Unix.

```
CoreContext  -- healthcheck every 5s; holds loaded ToolPolicy + empty signing-key slot
BusContext   -- drains the inbox, logs type(scope): description, fans out to dx,
                and publishes every event to a broadcast channel for agent subscribers
LlmContext   -- idle tick every 30s; no LLM providers
ToolContext  -- empty MCP registry; check_dispatch uses deny-by-default ACL
DxContext    -- writes the full bus stream to ./audit_log.jsonl; operator HTTP
RECON-A1     -- signal ingestion: webhook intake queue + optional NVD poller;
                normalizes to ThreatSignal, dedups on a 30-day rolling window
RECON-A2     -- subscribes to A1 signals; deterministic MITRE ATT&CK enrichment
RECON-A3     -- subscribes to A2 contexts; deterministic severity router
                (CRITICAL/HIGH/MEDIUM/LOW → HIL queue / policy gate / autonomous)
RECON-A4..A5 -- long-running stubs; heartbeat on the bus; no external tools
```

Contexts and agents talk **only** through `tokio::sync::mpsc::Sender<BusEvent>`.
`send().await` applies backpressure when the bus is full; events are not
silently dropped. `BusContext` forwards every event to `DxContext`, so
`audit_log.jsonl` is the full stream, and publishes to a bounded broadcast
channel (capacity 256; lagging subscribers skip, never stall the bus) that
A2 and A3 subscribe to.

The signal pipeline flows A1 → A2 → A3 over that broadcast: each stage emits
a `BusEvent` whose payload carries the typed envelope (`threat_signal` →
`threat_context` → `routing_decision`), so the whole chain is reconstructable
from `audit_log.jsonl` alone.

Event format (`BusEvent::to_commit_string`):

```text
feat(llm): routed threat signal to RECON-A3
```

## Building the kernel

Requires a stable Rust toolchain with Clippy and rustfmt (same as CI).
MSRV for this crate is **1.83**.

```bash
cargo fmt    --manifest-path kernel/Cargo.toml -- --check
cargo check  --manifest-path kernel/Cargo.toml
cargo test   --manifest-path kernel/Cargo.toml
cargo clippy --manifest-path kernel/Cargo.toml -- -D warnings
cargo run    --manifest-path kernel/Cargo.toml
```

Binary name: `pipefish-recon-kernel`. With the repository workspace, Cargo
writes artifacts under the workspace-root `target/` by default; set
`CARGO_TARGET_DIR` to override it.

Policy path: `PIPEFISH_POLICY_PATH`, else `./POLICY.md`, else
`kernel/../POLICY.md`. Missing or unparseable ACL fails boot.

Operator bind: `PIPEFISH_OPERATOR_BIND` (default `127.0.0.1:8080`).

```
GET  /health
GET  /api/status
GET  /api/events?limit=50
GET  /api/policy
GET  /api/signals?limit=50     # signal rows + severity tally
POST /api/signals              # SIEM webhook ingest (ACL-gated)
```

The webhook body is a raw signal — only `external_id` is required:

```bash
curl -X POST http://127.0.0.1:8080/api/signals \
  -H 'content-type: application/json' \
  -d '{"external_id":"CVE-2026-1337","source":"siem","title":"edge appliance RCE","cvss":9.8,"exploit_available":true}'
```

Responses: `202 accepted` (new signal), `200 duplicate`, `422 rejected`
(validation), `403 denied` (POLICY.md ACL refuses `recon-a1 siem-webhook`).
Accepted signals flow A1 → A2 → A3 within milliseconds and appear in
`GET /api/signals` and the dashboard `/signals` page.

### Live NVD polling (`live-feeds` feature)

The default build ingests via the webhook only. To also poll the NVD API
2.0 for recently published CVEs:

```bash
NVD_API_KEY=... cargo run --manifest-path kernel/Cargo.toml --features live-feeds
```

- `NVD_API_KEY` is optional; unauthenticated polling is rate-limited by NVD.
- `PIPEFISH_NVD_POLL_SECS` sets the interval (default `1800`, floor `300`).
- First poll looks back 24h; later polls cover the window since the last one.
- Every fetch failure is emitted as a `fix(bus)` commit, never silently dropped.

A3's exposure watchlist is `PIPEFISH_EXPOSURE` — comma-separated product/CPE
keywords (e.g. `PIPEFISH_EXPOSURE="tomcat,openssl"`). A matching signal gets
a one-level severity bump, so internet-facing assets you actually run route
hotter.

Logging uses `tracing` + `EnvFilter`. Default is `info`:

```bash
RUST_LOG=pipefish_recon_kernel=debug,info cargo run --manifest-path kernel/Cargo.toml
```

On run, `DxContext` appends JSON lines to `./audit_log.jsonl` in the process
working directory (gitignored). Stop with Ctrl+C.

### Post-quantum feature

The default build compiles **without** libOQS so CI passes on a vanilla
runner. Crypto APIs still exist: `MlKemKeyPair::generate`, `encapsulate`,
`decapsulate`, `SlhDsaKeyPair::generate`, `sign`, and `verify` return empty
keys / empty signatures / `verify == true`.

```bash
cargo build --manifest-path kernel/Cargo.toml --features pq-crypto
cargo test  --manifest-path kernel/Cargo.toml --features pq-crypto
```

- Pulls optional crate `oqs` `0.9`.
- ML-KEM uses `oqs::kem::Algorithm::MlKem768`.
- Signatures use `oqs::sig::Algorithm::SphincsShake128sSimple` — **not**
  the SLH-DSA-SHA2-128s parameter set named in `POLICY.md` / `RECON.md`.
- CI does **not** enable this feature.

## Operator dashboard

```bash
cd dashboard
npm install
npm run dev
```

Open `http://localhost:3000`. The UI polls the kernel API (CORS allows
localhost:3000). Set `NEXT_PUBLIC_KERNEL_URL` to override
`http://127.0.0.1:8080`.

## CI, Dependabot, and releases

| Workflow | Trigger | What it does |
|---|---|---|
| `.github/workflows/ci.yml` | push + pull_request | `cargo fmt --check`, `check`, `test`, `clippy -D warnings` on `kernel/Cargo.toml`; `npm ci` + `npm run build` in `dashboard/`. Permissions: `contents: read`. |
| `.github/workflows/security-scan.yml` | push to `main`, Monday 06:00 UTC | `cargo generate-lockfile --manifest-path kernel/Cargo.toml`, `cargo check --locked`, then `cargo audit --file Cargo.lock`. |
| `.github/workflows/release.yml` | tag `v*`, or `workflow_dispatch` | Cross-compile release binaries. Uploads artifacts; does not create a GitHub Release. |

`Cargo.lock` is gitignored. Security scan generates a workspace-root lockfile
in CI before auditing.

## Troubleshooting

| Symptom | Cause / fix |
|---|---|
| CI clippy fails on warnings | Run `cargo clippy --manifest-path kernel/Cargo.toml -- -D warnings`. |
| Boot fails reading POLICY.md | Run from repo root or set `PIPEFISH_POLICY_PATH`. |
| A1 cannot use nftables | Expected: deny-by-default ACL from §2. |
| `pq-crypto` build fails | libOQS missing. Default (no feature) is the supported CI path. |
| Kernel runs but no CVE polling | NVD polling needs `--features live-feeds`; the webhook works in every build. |
| `POST /api/signals` returns 403 | POLICY.md ACL denies `(recon-a1, siem-webhook)`; check §2 and a `chore(core): policy denied` commit. |
| `POST /api/signals` returns 503 | Kernel booted without the intake wiring — restart; if it persists, file a bug. |
| POLICY.md.sig not checked | Signature boot gate is v0.4. |
| Dashboard cannot reach kernel | Start the kernel first; browser must hit localhost:3000 for CORS. |
| Release job cannot find the binary | Path is `target/<triple>/release/pipefish-recon-kernel` at the workspace root. |

## Principles

1. **Security-first at every layer.** Memory safety in the kernel (Rust),
   microVM isolation for every external tool, policy-gated execution.
2. **Post-quantum by default.** Design target: ML-KEM-768 (FIPS 203) for
   KEM, SLH-DSA (FIPS 205) for signatures. Default builds stub those APIs.
3. **Every action is a commit.** Every agentic decision emits a Conventional
   Commit event. Auditable, diff-able, revertible.

See [`RECON.md`](./RECON.md), [`SOUL.md`](./SOUL.md), [`POLICY.md`](./POLICY.md),
and [`ROADMAP.md`](./ROADMAP.md).
