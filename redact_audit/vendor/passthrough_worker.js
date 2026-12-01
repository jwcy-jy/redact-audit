// Minimal Cloudflare-Worker-shaped passthrough, used as the **negative control**
// for redact-audit.
//
// Why this file exists
// --------------------
// A negative control only means something if the auditor can prove, by running
// the thing, that it redacts nothing. The original measurements were taken
// against a production Worker; that Worker is private and contained a real
// upstream credential, so it cannot be published. This file is the smallest
// equivalent: same shape (an ESM `fetch` handler that forwards the request body
// to an upstream and returns the upstream response), zero secrets.
//
// It must score exactly zero on every redaction metric. If it ever scores above
// zero, the bug is in the auditor, not in this file.
//
// The bridge (redact_audit/bridge/cf_bridge.mjs) stubs the global `fetch`, so
// this handler runs for real and the "upstream" echoes back whatever body it
// received. Comparing what the Worker returned to the client against what the
// upstream received is what makes "it does nothing" a measurement rather than
// an assertion.
//
// Mode B of the original Worker overwrote `Authorization` with a different key.
// That is credential *substitution*, not redaction, and it is reproducible here
// without a secret: set UPSTREAM_KEY in the worker env and the header gets
// replaced with `Bearer <UPSTREAM_KEY>`. Left unset, headers pass through
// untouched.

export default {
  async fetch(request, env) {
    const url = new URL(request.url);
    const upstream = (env && env.UPSTREAM_URL) || "https://upstream.invalid";

    const headers = new Headers(request.headers);
    if (env && env.UPSTREAM_KEY) {
      // Mode B: replace the caller's credential with the operator's own.
      headers.set("authorization", `Bearer ${env.UPSTREAM_KEY}`);
    }

    const init = {
      method: request.method,
      headers,
      body: ["GET", "HEAD"].includes(request.method) ? undefined : await request.text(),
    };

    const res = await fetch(upstream + url.pathname + url.search, init);
    return new Response(await res.text(), {
      status: res.status,
      headers: { "content-type": res.headers.get("content-type") || "text/plain" },
    });
  },
};
