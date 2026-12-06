"use client";

import { fetchSignals } from "@/lib/api";
import { usePoll } from "@/lib/use-poll";

const SEVERITY_ORDER = ["critical", "high", "medium", "low", "pending"];

function SeverityBadge({ severity }: { severity: string | null }) {
  const cls = severity ?? "pending";
  return <span className={`badge ${cls}`}>{severity ?? "pending"}</span>;
}

export default function SignalsPage() {
  const { data, error } = usePoll(fetchSignals, 3000);

  const tally = data?.tally ?? {};
  const chips = SEVERITY_ORDER.filter((s) => (tally[s] ?? 0) > 0);

  return (
    <main>
      <p className="lede">
        Threat-signal pipeline: RECON-A1 ingests (SIEM webhook{" "}
        <span className="mono">POST /api/signals</span>, NVD poller with{" "}
        <span className="mono">--features live-feeds</span>), A2 enriches with
        MITRE ATT&CK techniques, A3 routes by severity.
      </p>
      {error ? <div className="error">{error}</div> : null}
      {chips.length > 0 ? (
        <div className="tally">
          {chips.map((sev) => (
            <span key={sev} className={`badge ${sev}`}>
              {sev}: {tally[sev]}
            </span>
          ))}
        </div>
      ) : null}
      <section className="card">
        {(data?.signals ?? []).length === 0 && !error ? (
          <p className="muted">
            No signals yet. Push one with{" "}
            <span className="mono">
              curl -X POST localhost:8080/api/signals -H &quot;content-type:
              application/json&quot; -d
              &apos;{"{"}&quot;external_id&quot;:&quot;CVE-2026-1337&quot;,&quot;title&quot;:&quot;…&quot;&apos;
            </span>
          </p>
        ) : null}
        {(data?.signals ?? []).length > 0 ? (
          <table>
            <thead>
              <tr>
                <th>Received</th>
                <th>Signal</th>
                <th>Source</th>
                <th>CVSS</th>
                <th>Severity</th>
                <th>Route</th>
                <th>TTPs</th>
              </tr>
            </thead>
            <tbody>
              {(data?.signals ?? [])
                .slice()
                .reverse()
                .map((row) => (
                  <tr key={row.id}>
                    <td className="mono">{row.received.slice(0, 19)}</td>
                    <td style={{ textAlign: "left" }}>
                      <span className="mono">{row.external_id}</span>
                      <div className="muted">{row.title}</div>
                    </td>
                    <td>
                      <span className="pill">{row.source}</span>
                      {row.exploit_available ? (
                        <div className="badge high" style={{ marginTop: 4 }}>
                          exploit
                        </div>
                      ) : null}
                    </td>
                    <td className="mono">{row.cvss?.toFixed(1) ?? "n/a"}</td>
                    <td>
                      <SeverityBadge severity={row.severity} />
                    </td>
                    <td className="mono">{row.route ?? "—"}</td>
                    <td className="mono">{row.techniques.join(", ") || "—"}</td>
                  </tr>
                ))}
            </tbody>
          </table>
        ) : null}
      </section>
    </main>
  );
}
