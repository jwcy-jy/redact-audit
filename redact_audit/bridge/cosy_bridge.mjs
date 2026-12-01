#!/usr/bin/env node
/**
 * cosy_bridge.mjs — 把 CosyRedactGateway 的 worker.js 包成 JSONL RPC 服务。
 *
 * 为什么需要桥：Cosy 是 Cloudflare Worker，核心是 ESM 模块，没有 CLI。它的
 * RedactionContext 是**有状态**的（token→raw 映射在实例里），所以测试必须让
 * "脱敏"和"还原"落在同一个 session 上。Python 侧无法直接持有 JS 对象，
 * 因此由本进程持有 session 表，Python 只发 op。
 *
 * 协议：stdin 每行一个 JSON 请求，stdout 每行一个 JSON 响应。
 *   {"id":1,"op":"spans","text":"..."}
 *   {"id":1,"ok":true,"spans":[{"start":8,"end":35,"type":"gitleaks","ruleId":"..."}]}
 *
 * op 清单：
 *   info                          → 引擎能力与版本
 *   new_session {salt?}           → {sid}
 *   close_session {sid}
 *   spans {text, flags?}          → {spans:[...]}
 *   redact {sid, text, flags?}    → {text}
 *   restore {sid, text}           → {text}
 *   roundtrip {sid, text, flags?} → {redacted, restored, exact}
 *   redact_json {sid, value, flags?, protocol?} → {value}
 *   restore_json {sid, value}     → {value}
 *   restore_sse {sid, chunks:[...]} → {text}
 */
import { createInterface } from "node:readline";
import { pathToFileURL } from "node:url";
import path from "node:path";

const WORKER = process.env.COSY_WORKER || "./vendor/cosy_worker.js";

const w = await import(pathToFileURL(path.resolve(WORKER)).href);

const ALL_FLAGS = "HPSIBEGM";
const sessions = new Map();
let sidCounter = 0;

function flagsOf(raw) {
  if (raw === undefined || raw === null) return w.parseFlags(ALL_FLAGS);
  if (typeof raw === "object") return raw;
  return w.parseFlags(String(raw));
}

function normalizeSpan(s) {
  // 只暴露可比较的字段，屏蔽内部 priority 等实现细节
  return {
    start: s.start,
    end: s.end,
    type: s.type ?? null,
    ruleId: s.ruleId ?? null,
  };
}

/** 把 string[] 拼成 ReadableStream<Uint8Array> */
function chunksToStream(chunks) {
  const enc = new TextEncoder();
  return new ReadableStream({
    start(controller) {
      for (const c of chunks) controller.enqueue(enc.encode(c));
      controller.close();
    },
  });
}

async function streamToString(stream) {
  if (typeof stream === "string") return stream;
  if (!stream || typeof stream.getReader !== "function") {
    return String(stream);
  }
  const reader = stream.getReader();
  const dec = new TextDecoder();
  let out = "";
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    out += dec.decode(value, { stream: true });
  }
  out += dec.decode();
  return out;
}

function getSession(sid) {
  const ctx = sessions.get(sid);
  if (!ctx) throw new Error(`unknown session: ${sid}`);
  return ctx;
}

const handlers = {
  async info() {
    return {
      worker: path.resolve(WORKER),
      gitleaksRules: w.GITLEAK_PORTABLE_RULE_COUNT,
      exports: Object.keys(w).sort(),
      tokenPrefix: w.TOKEN_PREFIX ?? null,
      tokenRe: w.TOKEN_RE ? String(w.TOKEN_RE) : null,
      defaultMaxRedactions: w.DEFAULT_MAX_REDACTIONS ?? null,
    };
  },

  async new_session(req) {
    const sid = `s${++sidCounter}`;
    const opts = {};
    if (req.salt !== undefined) opts.salt = req.salt;
    if (req.maxRedactions !== undefined) opts.maxRedactions = req.maxRedactions;
    sessions.set(sid, new w.RedactionContext(opts));
    return { sid };
  },

  async close_session(req) {
    sessions.delete(req.sid);
    return { closed: true, remaining: sessions.size };
  },

  async spans(req) {
    const flags = flagsOf(req.flags);
    const spans = w.findSensitiveSpans(req.text ?? "", flags, req.manualWords ?? []);
    return { spans: spans.map(normalizeSpan), count: spans.length };
  },

  async redact(req) {
    const ctx = getSession(req.sid);
    const flags = flagsOf(req.flags);
    const out = await ctx.redactText(req.text ?? "", flags);
    return { text: out };
  },

  async restore(req) {
    const ctx = getSession(req.sid);
    return { text: ctx.restoreText(req.text ?? "") };
  },

  async roundtrip(req) {
    const ctx = getSession(req.sid);
    const flags = flagsOf(req.flags);
    const src = req.text ?? "";
    const redacted = await ctx.redactText(src, flags);
    const restored = ctx.restoreText(redacted);
    return { redacted, restored, exact: restored === src };
  },

  async redact_json(req) {
    const ctx = getSession(req.sid);
    const flags = flagsOf(req.flags);
    const value = await w.redactJson(
      req.value,
      ctx,
      flags,
      req.protocol ?? "generic",
      [],
      req.value,
    );
    return { value };
  },

  async restore_json(req) {
    const ctx = getSession(req.sid);
    // restoreJson 原地改写，传副本进去避免污染调用方
    const copy = structuredClone(req.value);
    return { value: w.restoreJson(copy, ctx) };
  },

  async restore_sse(req) {
    const ctx = getSession(req.sid);
    const stream = chunksToStream(req.chunks ?? []);
    const out = await w.restoreSseStream(stream, ctx);
    const text = await streamToString(out);
    return { text };
  },
};

const rl = createInterface({ input: process.stdin, crlfDelay: Infinity });

for await (const line of rl) {
  const trimmed = line.trim();
  if (!trimmed) continue;
  let req;
  try {
    req = JSON.parse(trimmed);
  } catch (e) {
    process.stdout.write(JSON.stringify({ id: null, ok: false, error: `bad json: ${e.message}` }) + "\n");
    continue;
  }
  const h = handlers[req.op];
  if (!h) {
    process.stdout.write(JSON.stringify({ id: req.id ?? null, ok: false, error: `unknown op: ${req.op}` }) + "\n");
    continue;
  }
  try {
    const res = await h(req);
    process.stdout.write(JSON.stringify({ id: req.id ?? null, ok: true, ...res }) + "\n");
  } catch (e) {
    process.stdout.write(JSON.stringify({
      id: req.id ?? null,
      ok: false,
      error: e.message,
      stack: (e.stack || "").split("\n").slice(0, 4).join(" | "),
    }) + "\n");
  }
}
