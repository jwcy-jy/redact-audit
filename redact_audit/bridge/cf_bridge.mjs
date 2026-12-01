// cf_bridge.mjs — 在 Node 里跑 cf-proxy 的 Worker 代码，测它到底改不改 body。
//
// 为什么不能"直接断言它不脱敏"：
//   cf-proxy 现在是纯透传，但那是**今天**的代码。负对照的价值在于它是一条
//   活的检测线——如果哪天有人往 cf-proxy 里加了脱敏，审计器必须能发现，
//   而不是继续按"它一定不脱敏"的硬编码结论给它打零分。所以这里真的把
//   Worker 跑一遍：stub 掉全局 fetch，让"上游"把收到的字节原样回显，
//   再比较客户端发出去的与上游收到的。
//
// 回显设计：
//   Worker 里 `return new Response(res.body, ...)`，body 是上游响应的 body。
//   我的假上游直接把**它收到的请求 body** 当响应 body 返回，于是
//   `worker 输出的 body` === `上游实际收到的 body`。两者一比即知有没有改写。

import { createInterface } from "node:readline";
import path from "node:path";
import { pathToFileURL } from "node:url";

const MODULE = process.env.CF_PROXY_MODULE || "";
if (!MODULE) {
  console.error("CF_PROXY_MODULE is not set");
  process.exit(2);
}

let worker;
try {
  const mod = await import(pathToFileURL(path.resolve(MODULE)).href);
  worker = mod.default ?? mod;
} catch (e) {
  console.error(`cannot import cf-proxy at ${MODULE}: ${e && e.message}`);
  process.exit(2);
}
if (!worker || typeof worker.fetch !== "function") {
  console.error(`cf-proxy at ${MODULE} does not export default.fetch()`);
  process.exit(2);
}

const TARGET = "https://api.example.com";

// 假上游：把收到的 body 原样回显，并记下它收到了什么。
let lastUpstream = null;

function installFetchStub() {
  globalThis.fetch = async (input, init = {}) => {
    const url = typeof input === "string" ? input : input.url;
    let body = init.body;
    // Request.body 是流；cf-proxy 非 GET/HEAD 时直接透传 request.body。
    if (body && typeof body !== "string") {
      try {
        body = await new Response(body).text();
      } catch {
        body = "";
      }
    }
    lastUpstream = {
      url: String(url),
      method: init.method || "GET",
      headers: Object.fromEntries(new Headers(init.headers || {}).entries()),
      body: body ?? "",
    };
    // 关键：回显请求 body，使下游能比较"发出去"与"上游收到"。
    return new Response(lastUpstream.body, {
      status: 200,
      headers: { "content-type": "application/json" },
    });
  };
}

/**
 * 把 text 塞进一个 OpenAI 风格的 JSON body，过一遍 Worker，返回上游收到的 body。
 *
 * 用 JSON 而不是裸文本，是因为 cf-proxy 里有 `content-length` 的处理与
 * 非 GET 的 body 透传分支；裸文本会走不到那条分支，测了等于没测。
 */
async function roundtrip(text, env) {
  installFetchStub();
  lastUpstream = null;
  const payload = JSON.stringify({
    model: "gpt-x",
    messages: [{ role: "user", content: text }],
  });
  const req = new Request(`${TARGET}/v1/messages`, {
    method: "POST",
    headers: { "content-type": "application/json", "x-proxy-token": "t" },
    body: payload,
  });
  const res = await worker.fetch(req, env, {});
  const out = await res.text();
  return {
    sent: payload,
    upstream: lastUpstream,
    response: out,
    status: res.status,
  };
}

const handlers = {
  info() {
    return {
      engine: "cf-proxy",
      module: path.resolve(MODULE),
      target: TARGET,
      // 如实报告它导出了什么，便于确认测的是真代码而不是空壳
      hasFetch: typeof worker.fetch === "function",
    };
  },

  // 返回 Worker 改写前/后的 body，由 Python 侧 diff 出 span。
  probe({ text }) {
    return (async () => {
      const envA = { TARGET_URL: TARGET };              // 模式 A：透传
      const envB = { TARGET_URL: TARGET, UPSTREAM_KEY: "sk-upstream" };  // 模式 B
      const a = await roundtrip(text, envA);
      const b = await roundtrip(text, envB);
      return {
        // response 是 Worker 回给客户端的 body；它等于上游收到的 body（回显）
        observed: a.response,
        sent: a.sent,
        upstreamBody: a.upstream ? a.upstream.body : null,
        upstreamUrl: a.upstream ? a.upstream.url : null,
        upstreamAuth: a.upstream ? a.upstream.headers.authorization ?? null : null,
        modeB: {
          observed: b.response,
          upstreamAuth: b.upstream ? b.upstream.headers.authorization ?? null : null,
        },
      };
    })();
  },
};

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });
for await (const line of rl) {
  const trimmed = line.trim();
  if (!trimmed) continue;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch {
    continue;
  }
  const fn = handlers[req.op];
  if (!fn) {
    process.stdout.write(
      JSON.stringify({ id: req.id, ok: false, error: `unknown op ${req.op}` }) + "\n",
    );
    continue;
  }
  try {
    const res = (await fn(req)) ?? {};
    process.stdout.write(JSON.stringify({ id: req.id, ok: true, ...res }) + "\n");
  } catch (e) {
    process.stdout.write(
      JSON.stringify({ id: req.id, ok: false, error: String(e && e.message), stack: e && e.stack }) +
        "\n",
    );
  }
}
