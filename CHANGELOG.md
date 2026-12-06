# Changelog

All notable changes to PipeFish RECON will be documented in this file.

## [Unreleased]

## [0.3.0]

### Added
- Canonical `ThreatSignal` schema (`kernel/src/signals/`) with normalization,
  validation, and stable dedupe keys
- RECON-A1 live signal intake: `POST /api/signals` SIEM webhook, ACL-gated on
  `(recon-a1, siem-webhook)`, with accepted / duplicate / rejected acks
- RECON-A1 30-day rolling-window signal deduplication
- RECON-A1 NVD API 2.0 poller behind the `live-feeds` Cargo feature
  (`PIPEFISH_NVD_POLL_SECS`, optional `NVD_API_KEY`), including CISA KEV
  exploit-availability detection
- RECON-A2 deterministic MITRE ATT&CK keyword enrichment
  (`ThreatSignal` → `ThreatContext`)
- RECON-A3 deterministic severity router: CRITICAL/HIGH/MEDIUM/LOW from
  impact × exploit-availability × exposure (`PIPEFISH_EXPOSURE` watchlist),
  routed per POLICY.md §1 (autonomous / policy-gate / HIL queue)
- Bus broadcast fan-out so agents subscribe to each other's events
- Operator API: `GET /api/signals` (rows + severity tally) and
  `POST /api/signals` (webhook ingest)
- Dashboard `/signals` page: pipeline table, severity badges, tally chips

### Changed
- `DxContext::new` takes the A1 intake sender; `OperatorState` carries the
  intake and bus handles
- RECON-A1/A2/A3 boot commit strings now describe their live behavior

### Removed
- Unused `tokio-util` dependency

## [0.2.0]

### Added
- Agentic OS kernel with five contexts and RECON-A1..A5 agents
- Deny-by-default tool ACL loaded from POLICY.md
- Full bus stream written to audit_log.jsonl
- Localhost operator API and Next.js dashboard
- Optional post-quantum feature (ML-KEM-768 + SLH-DSA stubs)
- CI with cargo fmt/check/test/clippy and npm build
