import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const CLIENT_OPS_KINDS = ["onboarding_packet", "pov_report"] as const;
export type ClientOpsKind = (typeof CLIENT_OPS_KINDS)[number];

export const CLIENT_OPS_STATUSES = [
  "validation_failed",
  "waiting",
  "ready_to_send",
  "rejected",
  "held",
] as const;
export type ClientOpsStatus = (typeof CLIENT_OPS_STATUSES)[number];

export interface ClientOpsArtifactRecord {
  operation_ref: string;
  kind: ClientOpsKind;
  run_id: string;
  status: ClientOpsStatus;
  markdown: string;
  html: string;
  ready_to_send: boolean;
  email_sent: false;
  message_sent: false;
  reasons: string[];
  approval_event_type: "eddie-approval";
}

export interface ClientOpsArtifactStore {
  get(
    operationRef: string,
    kind: ClientOpsKind,
  ): Promise<ClientOpsArtifactRecord | null>;
  put(record: ClientOpsArtifactRecord): Promise<void>;
}

export class MemoryClientOpsArtifactStore implements ClientOpsArtifactStore {
  private readonly records = new Map<string, ClientOpsArtifactRecord>();

  async get(
    operationRef: string,
    kind: ClientOpsKind,
  ): Promise<ClientOpsArtifactRecord | null> {
    return this.records.get(storeKey(operationRef, kind)) ?? null;
  }

  async put(record: ClientOpsArtifactRecord): Promise<void> {
    this.records.set(storeKey(record.operation_ref, record.kind), record);
  }
}

export class FilesystemClientOpsArtifactStore implements ClientOpsArtifactStore {
  constructor(private readonly rootDir: string) {}

  async get(
    operationRef: string,
    kind: ClientOpsKind,
  ): Promise<ClientOpsArtifactRecord | null> {
    try {
      const raw = readFileSync(statusPath(this.rootDir, operationRef, kind), "utf8");
      return JSON.parse(raw) as ClientOpsArtifactRecord;
    } catch (error) {
      if (isNotFound(error)) {
        return null;
      }
      throw error;
    }
  }

  async put(record: ClientOpsArtifactRecord): Promise<void> {
    const dir = artifactDir(this.rootDir, record.operation_ref);
    mkdirSync(dir, { recursive: true });
    const stem = record.kind === "onboarding_packet" ? "onboarding-packet" : "pov-report";
    writeFileSync(join(dir, `${stem}.md`), record.markdown, "utf8");
    writeFileSync(join(dir, `${stem}.html`), record.html, "utf8");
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

export function artifactPaths(
  rootDir: string,
  operationRef: string,
  kind: ClientOpsKind,
): { markdown: string; html: string; status: string } {
  const dir = artifactDir(rootDir, operationRef);
  const stem = kind === "onboarding_packet" ? "onboarding-packet" : "pov-report";
  return {
    markdown: join(dir, `${stem}.md`),
    html: join(dir, `${stem}.html`),
    status: statusPath(rootDir, operationRef, kind),
  };
}

function statusPath(
  rootDir: string,
  operationRef: string,
  kind: ClientOpsKind,
): string {
  const stem = kind === "onboarding_packet" ? "onboarding-packet" : "pov-report";
  return join(artifactDir(rootDir, operationRef), `${stem}.status.json`);
}

function storeKey(operationRef: string, kind: ClientOpsKind): string {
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
