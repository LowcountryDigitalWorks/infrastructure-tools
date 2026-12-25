import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const HEALTH_ARTIFACT_KINDS = [
  "health_snapshot",
  "health_alert",
  "pov_from_telemetry",
] as const;
export type HealthArtifactKind = (typeof HEALTH_ARTIFACT_KINDS)[number];

export const HEALTH_ARTIFACT_STATUSES = [
  "validation_failed",
  "collected",
  "waiting",
  "ready_to_send",
  "rejected",
  "held",
  "no_alert",
] as const;
export type HealthArtifactStatus = (typeof HEALTH_ARTIFACT_STATUSES)[number];

export interface HealthArtifactRecord {
  operation_ref: string;
  kind: HealthArtifactKind;
  run_id: string;
  status: HealthArtifactStatus;
  markdown: string;
  html: string;
  payload_json: string;
  ready_to_send: boolean;
  email_sent: false;
  message_sent: false;
  reasons: string[];
  approval_event_type: "eddie-approval" | null;
}

export interface HealthArtifactStore {
  get(
    operationRef: string,
    kind: HealthArtifactKind,
  ): Promise<HealthArtifactRecord | null>;
  put(record: HealthArtifactRecord): Promise<void>;
}

export class MemoryHealthArtifactStore implements HealthArtifactStore {
  private readonly records = new Map<string, HealthArtifactRecord>();

  async get(
    operationRef: string,
    kind: HealthArtifactKind,
  ): Promise<HealthArtifactRecord | null> {
    return this.records.get(storeKey(operationRef, kind)) ?? null;
  }

  async put(record: HealthArtifactRecord): Promise<void> {
    this.records.set(storeKey(record.operation_ref, record.kind), record);
  }
}

export class FilesystemHealthArtifactStore implements HealthArtifactStore {
  constructor(private readonly rootDir: string) {}

  async get(
    operationRef: string,
    kind: HealthArtifactKind,
  ): Promise<HealthArtifactRecord | null> {
    try {
      const raw = readFileSync(statusPath(this.rootDir, operationRef, kind), "utf8");
      return JSON.parse(raw) as HealthArtifactRecord;
    } catch (error) {
      if (isNotFound(error)) {
        return null;
      }
      throw error;
    }
  }

  async put(record: HealthArtifactRecord): Promise<void> {
    const dir = artifactDir(this.rootDir, record.operation_ref);
    mkdirSync(dir, { recursive: true });
    const stem = stemFor(record.kind);
    if (record.markdown.length > 0) {
      writeFileSync(join(dir, `${stem}.md`), record.markdown, "utf8");
    }
    if (record.html.length > 0) {
      writeFileSync(join(dir, `${stem}.html`), record.html, "utf8");
    }
    writeFileSync(join(dir, `${stem}.json`), `${record.payload_json}\n`, "utf8");
    writeFileSync(
      statusPath(this.rootDir, record.operation_ref, record.kind),
      `${JSON.stringify(record, null, 2)}\n`,
      "utf8",
    );
  }
}

export function artifactDir(rootDir: string, operationRef: string): string {
  return join(rootDir, operationRef);
}

export function healthArtifactPaths(
  rootDir: string,
  operationRef: string,
  kind: HealthArtifactKind,
): { markdown: string; html: string; json: string; status: string } {
  const dir = artifactDir(rootDir, operationRef);
  const stem = stemFor(kind);
  return {
    markdown: join(dir, `${stem}.md`),
    html: join(dir, `${stem}.html`),
    json: join(dir, `${stem}.json`),
    status: statusPath(rootDir, operationRef, kind),
  };
}

function stemFor(kind: HealthArtifactKind): string {
  switch (kind) {
    case "health_snapshot":
      return "health-snapshot";
    case "health_alert":
      return "health-alert";
    case "pov_from_telemetry":
      return "pov-from-telemetry";
    default: {
      const exhaustive: never = kind;
      throw new Error(`unsupported_health_artifact_kind:${exhaustive}`);
    }
  }
}

function statusPath(
  rootDir: string,
  operationRef: string,
  kind: HealthArtifactKind,
): string {
  return join(artifactDir(rootDir, operationRef), `${stemFor(kind)}.status.json`);
}

function storeKey(operationRef: string, kind: HealthArtifactKind): string {
  return `${kind}:${operationRef}`;
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: string }).code === "ENOENT"
  );
}
