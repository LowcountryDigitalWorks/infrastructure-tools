import { createServer, type IncomingMessage, type ServerResponse } from "node:http";
import { FormalooHttpClient } from "./adapters/formalooHttp.js";
import { MemoryFormalooClient } from "./adapters/memoryFormaloo.js";
import { openSqliteStore } from "./adapters/sqliteStore.js";
import { LocalOperatorEngine } from "./core/localOperatorEngine.js";
import { LocalWorkflowEngine } from "./core/localWorkflowEngine.js";
import { reconcileD1AgainstFormaloo } from "./core/reconcile.js";
import type { FormalooClient, WorkflowStore } from "./core/types.js";
import { handleAppFetch } from "./httpApp.js";
import type { Env, IntakeWorkflowParams } from "./handlers.js";

export interface LocalServerOptions {
  host?: string;
  port?: number;
  sqlitePath?: string;
  store?: WorkflowStore;
  formaloo?: FormalooClient;
  env?: Partial<Env>;
}

export interface LocalServerHandle {
  url: string;
  store: WorkflowStore;
  formaloo: FormalooClient;
  engine: LocalWorkflowEngine;
  close: () => Promise<void>;
}

function requiredEnv(name: string, fallback?: string): string {
  const value = process.env[name] ?? fallback;
  if (!value) {
    throw new Error(`missing_env_${name}`);
  }
  return value;
}

async function readBody(req: IncomingMessage): Promise<Buffer> {
  const chunks: Buffer[] = [];
  for await (const chunk of req) {
    chunks.push(Buffer.isBuffer(chunk) ? chunk : Buffer.from(chunk));
  }
  return Buffer.concat(chunks);
}

async function toRequest(req: IncomingMessage): Promise<Request> {
  const host = req.headers.host ?? "127.0.0.1";
  const url = `http://${host}${req.url ?? "/"}`;
  const method = req.method ?? "GET";
  const headers = new Headers();
  for (const [key, value] of Object.entries(req.headers)) {
    if (typeof value === "string") {
      headers.set(key, value);
    } else if (Array.isArray(value)) {
      headers.set(key, value.join(","));
    }
  }
  if (method === "GET" || method === "HEAD") {
    return new Request(url, { method, headers });
  }
  return new Request(url, { method, headers, body: await readBody(req) });
}

async function writeResponse(
  res: ServerResponse,
  response: Response,
): Promise<void> {
  res.statusCode = response.status;
  response.headers.forEach((value, key) => {
    res.setHeader(key, value);
  });
  const buffer = Buffer.from(await response.arrayBuffer());
  res.end(buffer);
}

export function buildLocalEnv(
  engine: LocalWorkflowEngine,
  overrides: Partial<Env> = {},
  operator?: LocalOperatorEngine,
): Env {
  return {
    DB: {
      prepare() {
        throw new Error("local server uses injected SQLite store");
      },
    },
    INTAKE_WORKFLOW: {
      create: async (options: { id: string; params: IntakeWorkflowParams }) => {
        await engine.create(options.id, options.params);
        return { id: options.id };
      },
      get: async (id: string) => ({
        sendEvent: async (event) => engine.sendEvent(id, event),
      }),
    },
    WEBHOOK_HMAC_SECRET: requiredEnv("WEBHOOK_HMAC_SECRET", "local-webhook-hmac"),
    FORMALOO_WEBHOOK_SECRET: requiredEnv(
      "FORMALOO_WEBHOOK_SECRET",
      "local-formaloo-webhook",
    ),
    APPROVAL_HMAC_SECRET: requiredEnv(
      "APPROVAL_HMAC_SECRET",
      "local-approval-hmac",
    ),
    FORMALOO_API_KEY: process.env.FORMALOO_API_KEY ?? "local-unused",
    FORMALOO_API_TOKEN: process.env.FORMALOO_API_TOKEN ?? "local-unused",
    FORMALOO_WORKSPACE_ID: process.env.FORMALOO_WORKSPACE_ID ?? "rznrlPYZ",
    FORMALOO_FORM_ID: process.env.FORMALOO_FORM_ID ?? "piAiLYG1",
    ...(process.env.ADMIN_BEARER_TOKEN
      ? { ADMIN_BEARER_TOKEN: process.env.ADMIN_BEARER_TOKEN }
      : {}),
    ...(process.env.CF_ACCESS_ALLOWED_EMAILS
      ? { CF_ACCESS_ALLOWED_EMAILS: process.env.CF_ACCESS_ALLOWED_EMAILS }
      : {}),
    ...(process.env.STRIPE_WEBHOOK_SECRET
      ? { STRIPE_WEBHOOK_SECRET: process.env.STRIPE_WEBHOOK_SECRET }
      : {}),
    ...(operator
      ? {
          PROPOSAL_WORKFLOW: operator.proposalBinding(),
          ONBOARDING_WORKFLOW: operator.onboardingBinding(),
          CARE_WORKFLOW: operator.careBinding(),
          BILLING_WORKFLOW: operator.billingBinding(),
        }
      : {}),
    ...overrides,
  };
}

export async function startLocalServer(
  options: LocalServerOptions = {},
): Promise<LocalServerHandle> {
  const host = options.host ?? process.env.LOCAL_HOST ?? "127.0.0.1";
  const port = options.port ?? Number.parseInt(process.env.LOCAL_PORT ?? "8790", 10);
  const sqlitePath =
    options.sqlitePath ??
    process.env.SQLITE_PATH ??
    "data/durable-workflows.sqlite";
  const store = options.store ?? openSqliteStore(sqlitePath);
  const formaloo =
    options.formaloo ??
    (process.env.FORMALOO_API_KEY && process.env.FORMALOO_API_TOKEN
      ? new FormalooHttpClient({
          baseUrl: process.env.FORMALOO_API_BASE ?? "https://api.formaloo.me",
          apiKey: process.env.FORMALOO_API_KEY,
          apiToken: process.env.FORMALOO_API_TOKEN,
          workspaceId: process.env.FORMALOO_WORKSPACE_ID ?? "rznrlPYZ",
        })
      : new MemoryFormalooClient());
  const approvalSecret =
    options.env?.APPROVAL_HMAC_SECRET ??
    process.env.APPROVAL_HMAC_SECRET ??
    "local-approval-hmac";
  const engine = new LocalWorkflowEngine(store, formaloo, approvalSecret);
  const operator = new LocalOperatorEngine(store, approvalSecret);
  const env = buildLocalEnv(engine, options.env, operator);

  const server = createServer((req, res) => {
    void (async () => {
      try {
        const request = await toRequest(req);
        const response = await handleAppFetch(request, env, store, formaloo);
        await writeResponse(res, response);
      } catch {
        res.statusCode = 500;
        res.end();
      }
    })();
  });

  await new Promise<void>((resolve) => {
    server.listen(port, host, () => resolve());
  });
  const address = server.address();
  const boundPort =
    typeof address === "object" && address !== null ? address.port : port;

  return {
    url: `http://${host}:${boundPort}`,
    store,
    formaloo,
    engine,
    close: () =>
      new Promise((resolve, reject) => {
        server.close((error) => (error ? reject(error) : resolve()));
      }),
  };
}

export async function runLocalReconcile(
  store: WorkflowStore,
  formaloo: FormalooClient,
  formId: string,
) {
  return reconcileD1AgainstFormaloo({ store, formaloo }, formId);
}

const isDirectRun = process.argv[1]?.includes("localServer");
if (isDirectRun) {
  const handle = await startLocalServer();
  console.log(`ldw durable workflows local server listening on ${handle.url}`);
}
