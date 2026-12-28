export type FleetStatus =
  | "online"
  | "offline"
  | "disabled"
  | "unauthorized"
  | "token_insecure"
  | "degraded"
  | "unknown";

export type TargetRow = {
  name: string;
  tailscale_host: string;
  enabled: boolean;
  capabilities: string[];
  write_enabled: boolean;
  reachable: boolean;
  status: string;
  platform: string | null;
  host: string | null;
  version: string | null;
  arch: string | null;
  allowed_read_roots: string[] | null;
  latency_ms: number | null;
  last_seen: number | null;
  leases: number;
  version_skew: boolean;
};

export function displayStatus(row: TargetRow): FleetStatus {
  if (row.status === "disabled" || !row.enabled) return "disabled";
  if (row.status === "unauthorized") return "unauthorized";
  if (row.status === "token_insecure") return "token_insecure";
  if (row.status === "offline" || !row.reachable) return "offline";
  if (row.version_skew || (typeof row.latency_ms === "number" && row.latency_ms > 1000)) {
    return "degraded";
  }
  if (row.status === "online" || row.reachable) return "online";
  return "unknown";
}

export function statusLabel(status: FleetStatus): string {
  switch (status) {
    case "online":
      return "Online";
    case "offline":
      return "Offline";
    case "disabled":
      return "Disabled";
    case "unauthorized":
      return "Unauthorized";
    case "token_insecure":
      return "Token insecure";
    case "degraded":
      return "Degraded";
    case "unknown":
      return "Unknown";
    default: {
      const exhaustive: never = status;
      return exhaustive;
    }
  }
}

export function formatLatency(value: number | null): string {
  if (typeof value !== "number") return "—";
  return `${value} ms`;
}

export function formatLastSeen(value: number | null): string {
  if (typeof value !== "number" || value <= 0) return "—";
  return new Date(value * 1000).toISOString().replace("T", " ").slice(0, 19) + " UTC";
}

export function formatPlatform(value: string | null): string {
  if (!value) return "—";
  if (value === "linux") return "Linux";
  if (value === "windows") return "Windows";
  return value;
}

export function needsAttention(row: TargetRow): boolean {
  const status = displayStatus(row);
  return status === "offline" || status === "unauthorized" || status === "token_insecure" || status === "degraded";
}
