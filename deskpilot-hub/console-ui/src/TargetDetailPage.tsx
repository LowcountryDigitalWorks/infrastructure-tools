import { Link, useParams } from "@tanstack/react-router";
import { useEffect, useState } from "react";
import { fetchTarget, runCheck } from "./api";
import { StatusPill } from "./StatusPill";
import {
  displayStatus,
  formatLastSeen,
  formatLatency,
  formatPlatform,
  type TargetRow,
} from "./status";

export function TargetDetailPage() {
  const { targetId } = useParams({ from: "/fleet/$targetId" });
  const [row, setRow] = useState<TargetRow | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [result, setResult] = useState<string | null>(null);

  const load = async () => {
    try {
      setRow(await fetchTarget(targetId));
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "TARGET_UNAVAILABLE");
    }
  };

  useEffect(() => {
    void load();
  }, [targetId]);

  const run = async (check: "health" | "canary") => {
    try {
      const payload = await runCheck(targetId, check);
      setResult(`${payload.check} ${payload.ok ? "passed" : "failed"}: ${JSON.stringify(payload.result)}`);
      await load();
    } catch (err) {
      setResult(err instanceof Error ? err.message : "CHECK_FAILED");
    }
  };

  if (error) return <div className="error" role="alert">{error}</div>;
  if (!row) return <div className="panel">Loading target…</div>;

  return (
    <div className="panel">
      <p><Link to="/fleet">Back to fleet</Link></p>
      <div className="card-row-top">
        <h2>{row.name}</h2>
        <StatusPill status={displayStatus(row)} />
      </div>
      <dl className="facts">
        <div className="fact"><dt>Tailscale host</dt><dd>{row.tailscale_host}</dd></div>
        <div className="fact"><dt>Reported host</dt><dd>{row.host ?? "—"}</dd></div>
        <div className="fact"><dt>Platform</dt><dd>{formatPlatform(row.platform)}</dd></div>
        <div className="fact"><dt>Version</dt><dd>{row.version ?? "—"}{row.version_skew ? " · skew vs hub" : ""}</dd></div>
        <div className="fact"><dt>Architecture</dt><dd>{row.arch ?? "—"}</dd></div>
        <div className="fact"><dt>Latency</dt><dd>{formatLatency(row.latency_ms)}</dd></div>
        <div className="fact"><dt>Last seen</dt><dd>{formatLastSeen(row.last_seen)}</dd></div>
        <div className="fact"><dt>Write enabled</dt><dd>{row.write_enabled ? "Yes" : "No"}</dd></div>
        <div className="fact"><dt>Active leases</dt><dd>{row.leases}</dd></div>
        <div className="fact">
          <dt>Allowed roots</dt>
          <dd>
            {row.allowed_read_roots
              ? (row.allowed_read_roots.length ? row.allowed_read_roots.map((root) => <div key={root} className="mono">{root}</div>) : "None configured")
              : "—"}
          </dd>
        </div>
      </dl>
      <div className="row-actions">
        <button className="btn" type="button" disabled={!row.enabled} onClick={() => void run("health")}>Run health</button>
        <button className="btn" type="button" disabled={!row.enabled} onClick={() => void run("canary")}>Run canary</button>
      </div>
      {result ? <div className="check-result">{result}</div> : null}
    </div>
  );
}
