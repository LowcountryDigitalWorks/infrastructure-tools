import type { TargetRow } from "./status";

export type FleetPayload = {
  hub_version: string;
  targets: TargetRow[];
  pending_approvals: number;
  active_leases: number;
};

export type CheckPayload = {
  check: string;
  target: string;
  ok: boolean;
  result: Record<string, unknown>;
};

async function parseJson(response: Response): Promise<unknown> {
  const text = await response.text();
  if (!text) return null;
  return JSON.parse(text) as unknown;
}

export async function fetchFleet(): Promise<FleetPayload> {
  const response = await fetch("/api/owner/fleet", {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (response.status === 401) {
    const next = encodeURIComponent(window.location.pathname);
    window.location.assign(`/account?next=${next}`);
    throw new Error("OWNER_AUTH_REQUIRED");
  }
  if (!response.ok) {
    throw new Error("FLEET_UNAVAILABLE");
  }
  return (await parseJson(response)) as FleetPayload;
}

export async function fetchTarget(name: string): Promise<TargetRow> {
  const response = await fetch(`/api/owner/fleet/${encodeURIComponent(name)}`, {
    credentials: "same-origin",
    headers: { Accept: "application/json" },
  });
  if (response.status === 401) {
    const next = encodeURIComponent(window.location.pathname);
    window.location.assign(`/account?next=${next}`);
    throw new Error("OWNER_AUTH_REQUIRED");
  }
  if (!response.ok) {
    throw new Error("TARGET_UNAVAILABLE");
  }
  return (await parseJson(response)) as TargetRow;
}

export async function runCheck(name: string, check: "health" | "canary"): Promise<CheckPayload> {
  const response = await fetch(`/api/owner/targets/${encodeURIComponent(name)}/checks/${check}`, {
    method: "POST",
    credentials: "same-origin",
    headers: {
      Accept: "application/json",
      "Content-Type": "application/json",
    },
    body: "{}",
  });
  const payload = (await parseJson(response)) as CheckPayload & { error?: string };
  if (!response.ok) {
    throw new Error(payload?.error || "CHECK_FAILED");
  }
  return payload;
}
