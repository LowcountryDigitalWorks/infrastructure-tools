import {
  authorizeAdmin,
  cssResponse,
  renderApprovalReview,
  verifyApprovalCsrf,
} from "./core/approvalUi.js";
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

  if (url.pathname === "/admin/held" || url.pathname === "/admin/reconcile/latest") {
    if (request.method !== "GET") {
      return json({ error: "method_not_allowed" }, 405);
    }
    const allowed = await authorizeAdmin(request, env.ADMIN_BEARER_TOKEN);
    if (!allowed) {
      return json({ error: "unauthorized" }, 401);
    }
    if (url.pathname === "/admin/held") {
      return json({ held: await store.listHeldReceipts() });
    }
    return json({ latest: await store.getLatestReconciliationRun() });
  }

  return json({ error: "not_found" }, 404);
}
