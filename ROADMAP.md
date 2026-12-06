# Roadmap

PipeFish RECON versioning. Mission and constitution stay in [`RECON.md`](./RECON.md),
[`SOUL.md`](./SOUL.md), and [`POLICY.md`](./POLICY.md). This file is **what ships
when**, not the design target.

## v0.3.0 (this branch)

Bootable kernel plus the passive threat-intel pipeline:

- Canonical `ThreatSignal` schema with normalization and validation
- RECON-A1 SIEM webhook ingest (`POST /api/signals`, ACL-gated) with 30-day
  rolling dedup
- RECON-A1 NVD API 2.0 poller behind the `live-feeds` Cargo feature
- RECON-A2 deterministic MITRE ATT&CK enrichment (keyword-based stub)
- RECON-A3 deterministic severity router (impact × exploit-availability ×
  exposure) with POLICY §1 routing
- Operator API `GET /api/signals` + dashboard `/signals` page

Not in v0.3.0: LLM providers, nftables/WAF apply, `POLICY.md.sig` boot refusal,
SLH-DSA-SHA2-128s, Google Sheets/Drive, browser LibOQS WASM.

## v0.4

- Detached `POLICY.md.sig` (SLH-DSA) verified before the ACL is installed
- Switch `pq-crypto` signatures from `SphincsShake128sSimple` to SLH-DSA-SHA2-128s
- Track `Cargo.lock` in git so `cargo audit` does not generate a lockfile in CI

## v0.5

- Human-in-the-loop queue for HIGH/CRITICAL
- RECON-A4 dry-run artifacts (signed, persisted) — no production nftables apply

## v0.6

- Batch audit rows to Google Sheets / Drive
- Browser LibOQS WASM verification of SLH-DSA signatures on audit rows
