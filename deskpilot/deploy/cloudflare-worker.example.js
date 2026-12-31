/**
 * Example Cloudflare Worker reverse proxy for a DeskPilot commercial pilot.
 * Bind DESKPILOT_ORIGIN_URL as a Worker var. Do not hardcode secrets or tokens.
 */
export default {
  async fetch(request, env) {
    const origin = env.DESKPILOT_ORIGIN_URL;
    if (!origin) {
      return new Response(JSON.stringify({ error: "ORIGIN_UNCONFIGURED" }), {
        status: 500,
        headers: { "content-type": "application/json; charset=utf-8" },
      });
    }
    const inbound = new URL(request.url);
    const target = new URL(inbound.pathname + inbound.search, origin);
    const headers = new Headers(request.headers);
    headers.set("x-forwarded-host", inbound.host);
    headers.set("x-forwarded-proto", inbound.protocol.replace(":", ""));
    return fetch(target, {
      method: request.method,
      headers,
      body: request.method === "GET" || request.method === "HEAD" ? undefined : request.body,
      redirect: "manual",
    });
  },
};
