export class WorkflowEntrypoint<Env = unknown, _Params = unknown> {
  ctx: unknown;
  env: Env;

  constructor(ctx: unknown, env: Env) {
    this.ctx = ctx;
    this.env = env;
  }
}

export type WorkflowEvent<T> = {
  payload: Readonly<T>;
  timestamp: Date;
  instanceId: string;
  workflowName: string;
};

export type WorkflowSleepDuration = `${number} ${string}` | number;

export type WorkflowStepConfig = {
  retries?: {
    limit: number;
    delay: number | string;
    backoff?: "constant" | "linear" | "exponential";
  };
  timeout?: WorkflowSleepDuration | string;
};

export type WorkflowStep = {
  do: <T>(
    name: string,
    configOrFn: unknown,
    maybeFn?: () => Promise<T>,
  ) => Promise<T>;
  waitForEvent: <T>(
    name: string,
    options: { type: string; timeout?: string },
  ) => Promise<{ payload: T; type: string; timestamp: Date }>;
};
