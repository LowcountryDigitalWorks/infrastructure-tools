import {
  runIntakeWorkflow,
  type ApprovalEventPayload,
  type IntakeWorkflowParams,
  type WorkflowRuntime,
} from "./intakeWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "./workflowContract.js";
import type { FormalooClient, WorkflowStore } from "./types.js";

interface Waiter {
  resolve: (payload: ApprovalEventPayload) => void;
  reject: (error: Error) => void;
}

export class LocalWorkflowEngine {
  private readonly waiters = new Map<string, Waiter>();
  private readonly buffered = new Map<string, ApprovalEventPayload>();
  private readonly running = new Map<string, Promise<void>>();
  readonly issuedApprovals = new Map<
    string,
    { approve_token: string; reject_token: string }
  >();

  constructor(
    private readonly store: WorkflowStore,
    private readonly formaloo: FormalooClient,
    private readonly approvalSecret: string,
  ) {}

  async create(id: string, params: IntakeWorkflowParams): Promise<void> {
    if (this.running.has(id)) {
      throw new Error("workflow instance already exists");
    }
    const runtime: WorkflowRuntime = {
      doStep: async (_name, fn) => fn(),
      waitForApproval: async () => this.waitFor(id),
    };
    const task = runIntakeWorkflow(
      {
        store: this.store,
        formaloo: this.formaloo,
        approvalSecret: this.approvalSecret,
        onApprovalTokens: (tokens) => {
          this.issuedApprovals.set(tokens.workflow_id, {
            approve_token: tokens.approve_token,
            reject_token: tokens.reject_token,
          });
        },
      },
      runtime,
      params,
    ).then(() => undefined);
    this.running.set(id, task);
    void task.finally(() => {
      this.running.delete(id);
    });
    await Promise.resolve();
  }

  async sendEvent(
    id: string,
    event: { type: string; payload: ApprovalEventPayload },
  ): Promise<void> {
    if (event.type !== APPROVAL_EVENT_TYPE) {
      throw new Error("unsupported_event_type");
    }
    const waiter = this.waiters.get(id);
    if (waiter) {
      this.waiters.delete(id);
      waiter.resolve(event.payload);
      return;
    }
    this.buffered.set(id, event.payload);
  }

  getIssuedApprovals(id: string) {
    return this.issuedApprovals.get(id) ?? null;
  }

  private waitFor(id: string): Promise<ApprovalEventPayload> {
    const buffered = this.buffered.get(id);
    if (buffered) {
      this.buffered.delete(id);
      return Promise.resolve(buffered);
    }
    return new Promise((resolve, reject) => {
      this.waiters.set(id, { resolve, reject });
    });
  }
}
