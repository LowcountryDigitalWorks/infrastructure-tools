import { Link, useNavigate } from "@tanstack/react-router";
import {
  flexRender,
  getCoreRowModel,
  getFilteredRowModel,
  getSortedRowModel,
  useReactTable,
  type ColumnDef,
} from "@tanstack/react-table";
import { useEffect, useMemo, useRef, useState } from "react";
import { fetchFleet, runCheck, type CheckPayload } from "./api";
import { StatusPill } from "./StatusPill";
import {
  displayStatus,
  formatLastSeen,
  formatLatency,
  formatPlatform,
  needsAttention,
  type TargetRow,
} from "./status";

type FilterId = "all" | "online" | "offline" | "disabled" | "lease" | "attention";

export function FleetPage() {
  const navigate = useNavigate();
  const [rows, setRows] = useState<TargetRow[]>([]);
  const [hubVersion, setHubVersion] = useState("");
  const [query, setQuery] = useState("");
  const [filter, setFilter] = useState<FilterId>("all");
  const [error, setError] = useState<string | null>(null);
  const [updatedAt, setUpdatedAt] = useState<number>(Date.now());
  const [focusIndex, setFocusIndex] = useState(0);
  const [results, setResults] = useState<Record<string, string>>({});
  const searchRef = useRef<HTMLInputElement>(null);

  const load = async () => {
    try {
      const payload = await fetchFleet();
      setRows(payload.targets);
      setHubVersion(payload.hub_version);
      setUpdatedAt(Date.now());
      setError(null);
    } catch (err) {
      setError(err instanceof Error ? err.message : "FLEET_UNAVAILABLE");
    }
  };

  useEffect(() => {
    void load();
    const timer = window.setInterval(() => {
      if (document.visibilityState === "visible") void load();
    }, 15000);
    return () => window.clearInterval(timer);
  }, []);

  const visible = useMemo(() => {
    return rows.filter((row) => {
      const hay = `${row.name} ${row.tailscale_host}`.toLowerCase();
      if (query && !hay.includes(query.toLowerCase())) return false;
      const status = displayStatus(row);
      switch (filter) {
        case "all":
          return true;
        case "online":
          return status === "online" || status === "degraded";
        case "offline":
          return status === "offline" || status === "unauthorized" || status === "token_insecure";
        case "disabled":
          return status === "disabled";
        case "lease":
          return row.leases > 0;
        case "attention":
          return needsAttention(row);
        default: {
          const exhaustive: never = filter;
          return exhaustive;
        }
      }
    });
  }, [rows, query, filter]);

  const run = async (name: string, check: "health" | "canary") => {
    setResults((current) => ({ ...current, [name]: `Running ${check}…` }));
    try {
      const payload: CheckPayload = await runCheck(name, check);
      const detail = payload.ok ? `${check} passed` : `${check} failed`;
      setResults((current) => ({ ...current, [name]: `${detail}: ${JSON.stringify(payload.result)}` }));
      await load();
    } catch (err) {
      setResults((current) => ({ ...current, [name]: err instanceof Error ? err.message : "CHECK_FAILED" }));
    }
  };

  const columns = useMemo<ColumnDef<TargetRow>[]>(() => [
    {
      header: "Target",
      accessorKey: "name",
      cell: ({ row }) => (
        <Link className="row-link" to="/fleet/$targetId" params={{ targetId: row.original.name }}>
          {row.original.name}
          <div className="muted">{row.original.tailscale_host}</div>
        </Link>
      ),
    },
    {
      header: "Status",
      cell: ({ row }) => <StatusPill status={displayStatus(row.original)} />,
    },
    {
      header: "OS",
      cell: ({ row }) => formatPlatform(row.original.platform),
    },
    {
      header: "Version",
      cell: ({ row }) => row.original.version ?? "—",
    },
    {
      header: "Latency",
      cell: ({ row }) => (
        <span>
          {formatLatency(row.original.latency_ms)}
          {typeof row.original.latency_ms === "number" && row.original.latency_ms > 1000 ? " · slow" : ""}
        </span>
      ),
    },
    {
      header: "Allowed roots",
      cell: ({ row }) => row.original.allowed_read_roots ? String(row.original.allowed_read_roots.length) : "—",
    },
    {
      header: "Leases",
      accessorKey: "leases",
    },
    {
      header: "Last seen",
      cell: ({ row }) => formatLastSeen(row.original.last_seen),
    },
    {
      header: "Checks",
      cell: ({ row }) => (
        <div className="row-actions">
          <button className="row-action" type="button" disabled={!row.original.enabled} onClick={() => void run(row.original.name, "health")}>Health</button>
          <button className="row-action" type="button" disabled={!row.original.enabled} onClick={() => void run(row.original.name, "canary")}>Canary</button>
        </div>
      ),
    },
  ], []);

  const table = useReactTable({
    data: visible,
    columns,
    getCoreRowModel: getCoreRowModel(),
    getFilteredRowModel: getFilteredRowModel(),
    getSortedRowModel: getSortedRowModel(),
  });

  useEffect(() => {
    const onKey = (event: KeyboardEvent) => {
      if (event.key === "/" && document.activeElement !== searchRef.current) {
        event.preventDefault();
        searchRef.current?.focus();
      }
      if (event.key === "j" || event.key === "ArrowDown") {
        setFocusIndex((value) => Math.min(visible.length - 1, value + 1));
      }
      if (event.key === "k" || event.key === "ArrowUp") {
        setFocusIndex((value) => Math.max(0, value - 1));
      }
      if (event.key === "Enter" && visible[focusIndex]) {
        void navigate({ to: "/fleet/$targetId", params: { targetId: visible[focusIndex].name } });
      }
    };
    window.addEventListener("keydown", onKey);
    return () => window.removeEventListener("keydown", onKey);
  }, [visible, focusIndex, navigate]);

  const attention = rows.filter(needsAttention);

  return (
    <div>
      {attention.length ? (
        <div className="attention">
          {attention.length} target{attention.length === 1 ? "" : "s"} need attention.
        </div>
      ) : null}
      <div className="toolbar">
        <div className="filters">
          <input
            ref={searchRef}
            className="search"
            value={query}
            onChange={(event) => setQuery(event.target.value)}
            placeholder="Search name or host"
            aria-label="Search targets"
          />
          {(["all", "online", "offline", "disabled", "lease", "attention"] as FilterId[]).map((id) => (
            <button key={id} type="button" className="chip" aria-pressed={filter === id} onClick={() => setFilter(id)}>
              {id === "all" ? "All" : id === "lease" ? "Has lease" : id === "attention" ? "Needs attention" : id[0].toUpperCase() + id.slice(1)}
            </button>
          ))}
        </div>
        <div className="row-actions">
          <button className="btn" type="button" onClick={() => void load()}>Refresh</button>
          <button
            className="btn btn-primary"
            type="button"
            onClick={() => {
              void (async () => {
                for (const row of visible.filter((item) => item.enabled)) {
                  await run(row.name, "health");
                  await run(row.name, "canary");
                }
              })();
            }}
          >
            Check all safe
          </button>
        </div>
      </div>
      <p className="muted">{visible.length} targets · hub {hubVersion || "—"} · Updated {Math.max(0, Math.round((Date.now() - updatedAt) / 1000))} s ago</p>
      {error ? <div className="error" role="alert">{error}</div> : null}
      {!visible.length && !error ? <div className="empty">No targets match this filter.</div> : null}
      <div className="table-wrap">
        <table className="fleet">
          <thead>
            {table.getHeaderGroups().map((group) => (
              <tr key={group.id}>
                {group.headers.map((header) => (
                  <th key={header.id}>{flexRender(header.column.columnDef.header, header.getContext())}</th>
                ))}
              </tr>
            ))}
          </thead>
          <tbody>
            {table.getRowModel().rows.map((row, index) => (
              <tr key={row.id} data-focused={index === focusIndex ? "true" : "false"}>
                {row.getVisibleCells().map((cell) => (
                  <td key={cell.id}>{flexRender(cell.column.columnDef.cell, cell.getContext())}</td>
                ))}
              </tr>
            ))}
          </tbody>
        </table>
      </div>
      <div className="cards">
        {visible.map((row) => (
          <div key={row.name} className="card-row">
            <Link to="/fleet/$targetId" params={{ targetId: row.name }} className="card-row-top">
              <h2>{row.name}</h2>
              <StatusPill status={displayStatus(row)} />
            </Link>
            <p className="muted">{formatPlatform(row.platform)} · {formatLatency(row.latency_ms)} · leases {row.leases}</p>
            <div className="row-actions">
              <button className="row-action" type="button" disabled={!row.enabled} onClick={() => void run(row.name, "health")}>Health</button>
              <button className="row-action" type="button" disabled={!row.enabled} onClick={() => void run(row.name, "canary")}>Canary</button>
              <Link className="btn" to="/fleet/$targetId" params={{ targetId: row.name }}>More</Link>
            </div>
            {results[row.name] ? <div className="check-result">{results[row.name]}</div> : null}
          </div>
        ))}
      </div>
      {visible.map((row) => results[row.name] ? (
        <div key={`${row.name}-result`} className="check-result hide-phone">{row.name}: {results[row.name]}</div>
      ) : null)}
    </div>
  );
}
