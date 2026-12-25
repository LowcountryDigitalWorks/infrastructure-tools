import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";

export const PROPOSAL_OPS_STATUSES = [
  "validation_failed",
  "waiting",
  "ready_to_send",
  "rejected",
  "held",
] as const;
export type ProposalOpsStatus = (typeof PROPOSAL_OPS_STATUSES)[number];

export interface ProposalOpsArtifactRecord {
  operation_ref: string;
  kind: "proposal_sow_packet";
  run_id: string;
  status: ProposalOpsStatus;
  proposal_markdown: string;
  sow_markdown: string;
  html: string;
  ready_to_send: boolean;
  email_sent: false;
  message_sent: false;
  reasons: string[];
  approval_event_type: "eddie-approval";
  payment_rail?: "stripe" | "mercury_ach";
  price_label?: string;
}

export interface ProposalOpsArtifactStore {
  get(operationRef: string): Promise<ProposalOpsArtifactRecord | null>;
  put(record: ProposalOpsArtifactRecord): Promise<void>;
}

export class MemoryProposalOpsArtifactStore implements ProposalOpsArtifactStore {
  private readonly records = new Map<string, ProposalOpsArtifactRecord>();

  async get(operationRef: string): Promise<ProposalOpsArtifactRecord | null> {
    return this.records.get(operationRef) ?? null;
  }

  async put(record: ProposalOpsArtifactRecord): Promise<void> {
    this.records.set(record.operation_ref, record);
  }
}

export class FilesystemProposalOpsArtifactStore implements ProposalOpsArtifactStore {
  constructor(private readonly rootDir: string) {}

  async get(operationRef: string): Promise<ProposalOpsArtifactRecord | null> {
    try {
      const raw = readFileSync(statusPath(this.rootDir, operationRef), "utf8");
      return JSON.parse(raw) as ProposalOpsArtifactRecord;
    } catch (error) {
      if (isNotFound(error)) {
        return null;
      }
      throw error;
    }
  }

  async put(record: ProposalOpsArtifactRecord): Promise<void> {
    const dir = artifactDir(this.rootDir, record.operation_ref);
    mkdirSync(dir, { recursive: true });
    writeFileSync(join(dir, "proposal.md"), record.proposal_markdown, "utf8");
    writeFileSync(join(dir, "sow.md"), record.sow_markdown, "utf8");
    writeFileSync(join(dir, "proposal-sow.html"), record.html, "utf8");
    writeFileSync(
      statusPath(this.rootDir, record.operation_ref),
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
): {
  proposal_markdown: string;
  sow_markdown: string;
  html: string;
  status: string;
} {
  const dir = artifactDir(rootDir, operationRef);
  return {
    proposal_markdown: join(dir, "proposal.md"),
    sow_markdown: join(dir, "sow.md"),
    html: join(dir, "proposal-sow.html"),
    status: statusPath(rootDir, operationRef),
  };
}

function statusPath(rootDir: string, operationRef: string): string {
  return join(artifactDir(rootDir, operationRef), "proposal-sow.status.json");
}

function isNotFound(error: unknown): boolean {
  return (
    typeof error === "object" &&
    error !== null &&
    "code" in error &&
    (error as { code?: string }).code === "ENOENT"
  );
}
