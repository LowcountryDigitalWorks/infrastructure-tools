import {
  authorizeAdminAccess,
  cssResponse,
  renderApprovalReview,
  verifyApprovalCsrf,
} from "./core/approvalUi.js";
import type { CareWorkflowInput } from "./core/careWorkflow.js";
import {
  buildOperatorSnapshot,
  operatorHtmlResponse,
  renderOperatorHtml,
} from "./core/operatorInspect.js";
import type { OnboardingWorkflowInput } from "./core/onboardingWorkflow.js";
import type { ProposalWorkflowInput } from "./core/proposalWorkflow.js";
import { handleStripeWebhook } from "./billing/stripeWebhookHandler.js";
import type { FormalooClient, WorkflowStore } from "./core/types.js";
import {
  handleApproval,
  handleHealth,
  handleWebhook,
  type Env,
} from "./handlers.js";

function json(data: unknown, status = 200): Response {
  return new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });
}

export async function handleAppFetch(
  request: Request,
  env: Env,
  store: WorkflowStore,
  formaloo: FormalooClient,
): Promise<Response> {
  const url = new URL(request.url);

  if (request.method === "GET" && url.pathname === "/healthz") {
    return handleHealth(env, store);
  }
  if (request.method === "GET" && url.pathname === "/static/app.css") {
    return cssResponse();
  }
  if (request.method === "GET" && url.pathname === "/approvals/review") {
    const token = url.searchParams.get("token");
    if (!token) {
      return json({ error: "missing_token" }, 400);
    }
    return renderApprovalReview({
      token,
      secret: env.APPROVAL_HMAC_SECRET,
      store,
      formId: env.FORMALOO_FORM_ID,
    });
  }
  if (request.method === "POST" && url.pathname === "/webhooks/formaloo") {
    return handleWebhook(request, env, store, formaloo);
  }
  if (request.method === "POST" && url.pathname === "/webhooks/stripe") {
    return handleStripeWebhook(request, env, store);
  }

  const approvalMatch = url.pathname.match(/^\/approvals\/([^/]+)$/);
  if (request.method === "POST" && approvalMatch?.[1]) {
    const token = decodeURIComponent(approvalMatch[1]);
    const contentType = request.headers.get("content-type") ?? "";
    if (contentType.includes("application/x-www-form-urlencoded")) {
      const form = new URLSearchParams(await request.text());
      const csrfOk = await verifyApprovalCsrf(
        env.APPROVAL_HMAC_SECRET,
        token,
        form.get("csrf"),
      );
      if (!csrfOk) {
        return json({ error: "csrf_rejected" }, 403);
      }
    }
    return handleApproval(request, env, token, store);
  }

  if (
    url.pathname === "/admin/held" ||
    url.pathname === "/admin/reconcile/latest" ||
    url.pathname === "/admin/ui" ||
    url.pathname.startsWith("/admin/workflows/")
  ) {
    const auth = await authorizeAdminAccess(request, {
      bearerToken: env.ADMIN_BEARER_TOKEN,
      accessAllowedEmails: env.CF_ACCESS_ALLOWED_EMAILS,
    });
    if (auth === "forbidden") {
      return json({ error: "forbidden" }, 403);
    }
    if (auth !== "authorized") {
      return json({ error: "unauthorized" }, 401);
    }
  }

  if (url.pathname === "/admin/held" || url.pathname === "/admin/reconcile/latest") {
    if (request.method !== "GET") {
      return json({ error: "method_not_allowed" }, 405);
    }
    if (url.pathname === "/admin/held") {
      return json({ held: await store.listHeldReceipts() });
    }
    return json({ latest: await store.getLatestReconciliationRun() });
  }

  if (url.pathname === "/admin/ui") {
    if (request.method !== "GET") {
      return json({ error: "method_not_allowed" }, 405);
    }
    const snapshot = await buildOperatorSnapshot(store);
    const accept = request.headers.get("accept") ?? "";
    if (accept.includes("application/json") || url.searchParams.get("format") === "json") {
      return json(snapshot);
    }
    return operatorHtmlResponse(renderOperatorHtml(snapshot));
  }

  if (request.method === "POST" && url.pathname === "/admin/workflows/proposal") {
    const body = (await request.json()) as ProposalWorkflowInput;
    if (!env.PROPOSAL_WORKFLOW) {
      return json({ error: "workflow_binding_missing" }, 500);
    }
    await env.PROPOSAL_WORKFLOW.create({
      id: body.run_id,
      params: body as unknown as Record<string, unknown>,
    });
    return json({ ok: true, run_id: body.run_id });
  }
  if (request.method === "POST" && url.pathname === "/admin/workflows/onboarding") {
    const body = (await request.json()) as OnboardingWorkflowInput;
    if (!env.ONBOARDING_WORKFLOW) {
      return json({ error: "workflow_binding_missing" }, 500);
    }
    await env.ONBOARDING_WORKFLOW.create({
      id: body.run_id,
      params: body as unknown as Record<string, unknown>,
    });
    return json({ ok: true, run_id: body.run_id });
  }
  if (request.method === "POST" && url.pathname === "/admin/workflows/care") {
    const body = (await request.json()) as CareWorkflowInput;
    if (!env.CARE_WORKFLOW) {
      return json({ error: "workflow_binding_missing" }, 500);
    }
    await env.CARE_WORKFLOW.create({
      id: body.run_id,
      params: body as unknown as Record<string, unknown>,
    });
    return json({ ok: true, run_id: body.run_id });
  }

  return json({ error: "not_found" }, 404);
}
