// guard_bridge.mjs — 把 dsh-redact-guard 的 redactor.js 包成 JSONL RPC 服务。
//
// 与 cosy_bridge.mjs 的区别：guard 是纯函数（无 session、无 token 表、无还原），
// 所以这里的 op 只有 info / spans / redact 三个。少了 restore 不是漏做——
// guard 用 [REDACTED:xxx] 覆盖原文后，原文就没了，它本身不提供还原能力。
// 硬塞一个假的 restore 会让往返测试"通过"，而那是审计器在替引擎圆谎。
//
// 路径通过 GUARD_MODULE 传入（由 Python 侧 NodeBridge(module_env="GUARD_MODULE")
// 设置），不写死相对路径——两个 bridge 共用 NodeBridge，写死会互相覆盖。

import { createInterface } from "node:readline";
import path from "node:path";
import { pathToFileURL } from "node:url";

const MODULE = process.env.GUARD_MODULE || "";
if (!MODULE) {
  console.error("GUARD_MODULE is not set");
  process.exit(2);
}

let mod;
try {
  mod = await import(pathToFileURL(path.resolve(MODULE)).href);
} catch (e) {
  console.error(`cannot import guard module at ${MODULE}: ${e && e.message}`);
  process.exit(2);
}

const { RULES, DEFAULT_ENABLED, redactText } = mod;
if (typeof redactText !== "function") {
  console.error(`guard module at ${MODULE} does not export redactText()`);
  process.exit(2);
}

const ALL_IDS = RULES.map((r) => r.id);

/**
 * 把 hits[].match 还原成原文里的区间。
 *
 * 不能用 `text.indexOf(hit.match)` —— 同一个字面量在文本里可能出现两次，
 * 而 indexOf 永远返回第一次，于是第二个实例的 span 会盖住第一个，
 * 第二个被判"未覆盖"（假 FN）。必须为每条 hit 单独维护"已用位置"集合。
 *
 * 更要紧的是：`redactText` 逐条规则串行替换，**后一条规则的 hit.match 是在
 * 已被前几条规则改过的文本里匹配到的**。所以有的字面量根本不在原文里
 * （典型：url-credentials / authorization-header / generic-assignment 这三条
 * 会重建骨架，replacement 与 match 形状都变了）。这类 hit 定位失败时
 * 不能静默跳过——跳过等于把"引擎改写了但我算不出区间"记成"没命中"，
 * 指标会虚高。这里如实返回 missing 计数，由 Python 侧决定退回 diff 反推。
 */
function spansFromHits(text, hits) {
  const used = [];
  const spans = [];
  let missing = 0;
  for (const h of hits) {
    const needle = h.match;
    if (typeof needle !== "string" || needle.length === 0) continue;
    let from = 0;
    let idx = -1;
    while (true) {
      idx = text.indexOf(needle, from);
      if (idx < 0) break;
      const clash = used.some((u) => u.start === idx && u.end === idx + needle.length);
      if (!clash) break;
      from = idx + 1;
    }
    if (idx < 0) {
      missing += 1;
      continue;
    }
    used.push({ start: idx, end: idx + needle.length });
    spans.push({ start: idx, end: idx + needle.length, kind: "rewritten", rule_id: h.rule });
  }
  spans.sort((a, b) => a.start - b.start);
  return { spans, missing };
}

function enabledFor(opts) {
  if (opts && Array.isArray(opts.enabled) && opts.enabled.length) return opts.enabled;
  return DEFAULT_ENABLED;
}

const handlers = {
  info() {
    return {
      engine: "dsh-redact-guard",
      module: path.resolve(MODULE),
      rules: ALL_IDS.length,
      defaultEnabled: DEFAULT_ENABLED.length,
      // 只给数量是不够的：报告里要写清"哪几条默认关着"，
      // 否则读的人分不清"引擎测不到 email"和"email 规则默认没开"。
      defaultEnabledIds: DEFAULT_ENABLED,
      ruleIds: ALL_IDS,
    };
  },

  spans({ text, enabled }) {
    const { hits } = redactText(text, { enabled: enabledFor({ enabled }) });
    const { spans, missing } = spansFromHits(text, hits);
    return { spans, missing };
  },

  redact({ text, enabled }) {
    const out = redactText(text, { enabled: enabledFor({ enabled }) });
    return { text: out.text, hits: out.hits };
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
    const res = fn(req) ?? {};
    process.stdout.write(JSON.stringify({ id: req.id, ok: true, ...res }) + "\n");
  } catch (e) {
    process.stdout.write(
      JSON.stringify({ id: req.id, ok: false, error: String(e && e.message), stack: e && e.stack }) +
        "\n",
    );
  }
}
