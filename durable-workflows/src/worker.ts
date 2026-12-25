import {
  WorkflowEntrypoint,
  type WorkflowEvent,
  type WorkflowSleepDuration,
  type WorkflowStep,
  type WorkflowStepConfig,
} from "cloudflare:workers";
import {
  runBillingReviewWorkflow,
  type BillingReviewWorkflowInput,
} from "./billing/billingWorkflowBridge.js";
import { runCareWorkflow, type CareWorkflowInput } from "./core/careWorkflow.js";
import {
  runIntakeWorkflow,
  type ApprovalEventPayload,
  type WorkflowRuntime,
} from "./core/intakeWorkflow.js";
import {
  MemoryOnboardingProviders,
  runOnboardingWorkflow,
  type OnboardingWorkflowInput,
} from "./core/onboardingWorkflow.js";
import {
  runProposalWorkflow,
  type ProposalWorkflowInput,
} from "./core/proposalWorkflow.js";
import {
  APPROVAL_EVENT_TYPE,
  APPROVAL_WAIT_TIMEOUT,
} from "./core/workflowContract.js";
import {
  createFormalooClient,
  createStore,
  handleScheduled,
  type Env,
  type IntakeWorkflowParams,
} from "./handlers.js";
import { handleAppFetch } from "./httpApp.js";

export type { Env, IntakeWorkflowParams, WorkflowBindingLike } from "./handlers.js";
export {
  createFormalooClient,
  createStore,
  handleApproval,
  handleHealth,
  handleScheduled,
  handleWebhook,
} from "./handlers.js";

const NO_RETRY: WorkflowStepConfig = {
  retries: { limit: 0, delay: 0, backoff: "constant" },
  timeout: "2 minutes",
};

function cloudflareRuntime(step: WorkflowStep): WorkflowRuntime {
  return {
    async doStep<T>(name: string, fn: () => Promise<T>): Promise<T> {
      return (await step.do(name, NO_RETRY, async () => (await fn()) as never)) as T;
    },
    async waitForApproval(name: string, timeout: string) {
      const event = await step.waitForEvent<ApprovalEventPayload>(name, {
        type: APPROVAL_EVENT_TYPE,
        timeout: timeout as WorkflowSleepDuration,
      });
      return event.payload;
    },
  };
}

export class IntakeWorkflow extends WorkflowEntrypoint<Env, IntakeWorkflowParams> {
  override async run(
    event: WorkflowEvent<IntakeWorkflowParams>,
    step: WorkflowStep,
  ): Promise<unknown> {
    const store = createStore(this.env);
    const formaloo = createFormalooClient(this.env);
    const result = await runIntakeWorkflow(
      {
        store,
        formaloo,
        approvalSecret: this.env.APPROVAL_HMAC_SECRET,
      },
      cloudflareRuntime(step),
      event.payload,
    );
    return result.receipt;
  }
}

export class ProposalWorkflow extends WorkflowEntrypoint<Env, ProposalWorkflowInput> {
  override async run(
    event: WorkflowEvent<ProposalWorkflowInput>,
    step: WorkflowStep,
  ): Promise<unknown> {
    const result = await runProposalWorkflow(
      {
        store: createStore(this.env),
        approvalSecret: this.env.APPROVAL_HMAC_SECRET,
      },
      cloudflareRuntime(step),
      event.payload,
    );
    return result.run;
  }
}

export class OnboardingWorkflow extends WorkflowEntrypoint<
  Env,
  OnboardingWorkflowInput
> {
  override async run(
    event: WorkflowEvent<OnboardingWorkflowInput>,
    step: WorkflowStep,
  ): Promise<unknown> {
    const result = await runOnboardingWorkflow(
      {
        store: createStore(this.env),
        approvalSecret: this.env.APPROVAL_HMAC_SECRET,
        providers: new MemoryOnboardingProviders(),
      },
      cloudflareRuntime(step),
      event.payload,
    );
    return result.run;
  }
}

export class CareWorkflow extends WorkflowEntrypoint<Env, CareWorkflowInput> {
  override async run(
    event: WorkflowEvent<CareWorkflowInput>,
    step: WorkflowStep,
  ): Promise<unknown> {
    const result = await runCareWorkflow(
      {
        store: createStore(this.env),
        approvalSecret: this.env.APPROVAL_HMAC_SECRET,
      },
      cloudflareRuntime(step),
      event.payload,
    );
    return result.run;
  }
}

export class BillingWorkflow extends WorkflowEntrypoint<
  Env,
  BillingReviewWorkflowInput
> {
  override async run(
    event: WorkflowEvent<BillingReviewWorkflowInput>,
    step: WorkflowStep,
  ): Promise<unknown> {
    const result = await runBillingReviewWorkflow(
      {
        store: createStore(this.env),
        approvalSecret: this.env.APPROVAL_HMAC_SECRET,
      },
      cloudflareRuntime(step),
      event.payload,
    );
    return result.run;
  }
}

export async function handleFetch(
  request: Request,
  env: Env,
): Promise<Response> {
  return handleAppFetch(request, env, createStore(env), createFormalooClient(env));
}

export default {
  async fetch(request: Request, env: Env): Promise<Response> {
    return handleFetch(request, env);
  },
  async scheduled(
    _controller: ScheduledController,
    env: Env,
  ): Promise<void> {
    await handleScheduled(env);
  },
};

export { APPROVAL_WAIT_TIMEOUT };
