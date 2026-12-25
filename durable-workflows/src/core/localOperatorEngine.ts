import {
  runBillingReviewWorkflow,
  type BillingReviewWorkflowInput,
} from "../billing/billingWorkflowBridge.js";
import { runCareWorkflow, type CareWorkflowInput } from "./careWorkflow.js";
import type { ApprovalEventPayload, WorkflowRuntime } from "./intakeWorkflow.js";
import {
  MemoryOnboardingProviders,
  runOnboardingWorkflow,
  type OnboardingWorkflowInput,
} from "./onboardingWorkflow.js";
import {
  runProposalWorkflow,
  type ProposalWorkflowInput,
} from "./proposalWorkflow.js";
import { APPROVAL_EVENT_TYPE } from "./workflowContract.js";
import type { WorkflowStore } from "./types.js";

interface Waiter {
  resolve: (payload: ApprovalEventPayload) => void;
  reject: (error: Error) => void;
}

export class LocalOperatorEngine {
  private readonly waiters = new Map<string, Waiter>();
  private readonly buffered = new Map<string, ApprovalEventPayload>();
  private readonly running = new Map<string, Promise<void>>();
  readonly issuedApprovals = new Map<
    string,
    { approve_token: string; reject_token: string }
  >();

  constructor(
    private readonly store: WorkflowStore,
    private readonly approvalSecret: string,
  ) {}

  proposalBinding() {
    return this.binding("proposal");
  }

  onboardingBinding() {
    return this.binding("onboarding");
  }

  careBinding() {
    return this.binding("care");
  }

  billingBinding() {
    return this.binding("billing");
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

  private binding(kind: "proposal" | "onboarding" | "care" | "billing") {
    return {
      create: async (options: { id: string; params: unknown }) => {
        await this.start(kind, options.id, options.params);
        return { id: options.id };
      },
      get: async (id: string) => ({
        sendEvent: async (event: {
          type: string;
          payload: ApprovalEventPayload;
        }) => this.sendEvent(id, event),
      }),
    };
  }

  private runtime(id: string): WorkflowRuntime {
    return {
      doStep: async (_name, fn) => fn(),
      waitForApproval: async () => this.waitFor(id),
    };
  }

  private async start(
    kind: "proposal" | "onboarding" | "care" | "billing",
    id: string,
    params: unknown,
  ): Promise<void> {
    if (this.running.has(id)) {
      throw new Error("workflow instance already exists");
    }
    const deps = {
      store: this.store,
      approvalSecret: this.approvalSecret,
      onApprovalTokens: (tokens: {
        workflow_id: string;
        approve_token: string;
        reject_token: string;
      }) => {
        this.issuedApprovals.set(tokens.workflow_id, {
          approve_token: tokens.approve_token,
          reject_token: tokens.reject_token,
        });
      },
    };
    const runtime = this.runtime(id);
    let task: Promise<void>;
    switch (kind) {
      case "proposal":
        task = runProposalWorkflow(
          deps,
          runtime,
          params as ProposalWorkflowInput,
        ).then(() => undefined);
        break;
      case "onboarding":
        task = runOnboardingWorkflow(
          { ...deps, providers: new MemoryOnboardingProviders() },
          runtime,
          params as OnboardingWorkflowInput,
        ).then(() => undefined);
        break;
      case "care":
        task = runCareWorkflow(deps, runtime, params as CareWorkflowInput).then(
          () => undefined,
        );
        break;
      case "billing":
        task = runBillingReviewWorkflow(
          deps,
          runtime,
          params as BillingReviewWorkflowInput,
        ).then(() => undefined);
        break;
      default: {
        const exhaustive: never = kind;
        throw new Error(`unsupported_kind:${exhaustive}`);
      }
    }
    this.running.set(id, task);
    void task.finally(() => {
      this.running.delete(id);
    });
    await Promise.resolve();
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
