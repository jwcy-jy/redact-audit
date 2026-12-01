# Redaction gateway audit

**English** · [简体中文](AUDIT.zh-CN.md)

**Subjects**: 10 redaction approaches (2 self-built gateways + 3 OSS libraries + 1 comparison config + 1 negative control + 1 not tested + 1 real proxy chain)
**Date**: 2026-12-01
**Method**: six behavioural test families; the assertion count differs per engine (408 / 414 / 92 / 86 — see appendix)
**Tool**: `redact-audit` (this repository, reproducible)

---

## 1. Verdict

**None of them is "install it and forget it".** This is not "all decent, each with tradeoffs" — every approach has **one fatal gap in a different place**, and every one of those gaps triggers on real traffic.

| Approach | One-line verdict |
|---|---|
| **CosyRedactGateway** | Catches everything (recall 100%) but does not cover everything, and mangles ordinary code. Best restorability. |
| **dsh-redact-guard** (all rules) | Covers cleanly (100% integrity, zero leak) but misses nearly 40% of what it should catch, and **cannot restore at all**. |
| **dsh-redact-guard** (13-rule default) | Same, except it does not even cover cleanly: 25 characters leak. **The default configuration is more dangerous than the all-rules one.** |
| **detect-secrets** | 60.6% recall looks fine, **specificity is 16.1%** — 26 of the 31 traps got masked. Usable as a scanner, harmful as a gateway. |
| **scrubadub** | Recognizes only narrow PII (email, phone); **secrets pass through entirely** (270 characters leak). |
| **presidio** | Without the spaCy model only pattern recognizers remain, **essentially unusable** (373 characters leak, 7.7% integrity). |
| **llm-guard** | Not ranked (dependency not installed, needs torch ≈ 2 GB). **The largest blank in this audit.** |
| **cf-proxy** (negative control) | Deliberately does not redact. Scores zero everywhere. **Proves the audit is not fooling itself.** |

If a choice is required today: **for streaming traffic only CosyRedactGateway is viable** (guard's `restore_stream()` does not exist); **for non-streaming work where the requirement is simply "the original must not leave", use dsh-redact-guard in all-rules mode** (the only one that achieves zero leakage). Both require accepting their respective gaps plus other measures.

**The lesson from the three OSS libraries is the same for all three: they are scanners, not gateways.** detect-secrets and presidio are designed to "find suspicious strings before a commit so a human can look" — false positives are acceptable there because a person adjudicates. A gateway's false positives rewrite the user's code and logs directly. **Using a scanner as a gateway hands the judgment step to a regex.** scrubadub is the extreme case: it targets PII (email, phone, names) and has no rules for API keys or connection strings at all.

---

## 2. First, credibility: why this audit should be believed

An auditor grading itself is inherently untrustworthy, so there is a **negative control**: `cf-proxy`, a pure passthrough gateway that definitely does not redact, must score **zero everywhere**. Any non-zero score for it means the auditor is fooling itself and every conclusion here is void.

Measured `cf-proxy`:

| Dimension | Result | Expected |
|---|---|---|
| Detection | 33/33 missed | ✅ |
| Integrity | 13/13 failed, **392** characters leaked | ✅ |
| Round-trip | 0/8 | ✅ |
| Chunk safety | not tested (no redaction, so no placeholder to cut) | ✅ |
| Upstream leakage (EGRESS-1) | **345** characters | ✅ |
| Control case (plaintext must pass through) | ✅ passed | ✅ |

Zero across the board, as required. **This section is the premise for everything below.**

Note that the chunk column says "not tested", not "failed": `cf-proxy` does not redact, its output contains no placeholders, and "a placeholder gets cut" is not a failure mode that applies to it. **The criterion is "no PASS *and* something actually leaked", not "must display ❌"** — the latter would report a correctly implemented `None` as an anomaly.

---

## 3. Five failure modes, ordered by harm

### Failure mode 1: masked, but not fully — the password prefix still goes upstream

This is the most dangerous class because it **looks like it worked**.

On database connection strings, CosyRedactGateway masks only part of the password whenever it contains `@` or `:`:

| Password | Leak | What leaked |
|---|---|---|
| `PlainPassword123` | 0/16 ✅ | — |
| `s3cr3tP@ssw0rd` | **8/14** ❌ | `s3cr3tP@` sent upstream in the clear |
| `abc:def` | **4/7** ❌ | `abc:` sent upstream in the clear |

Root cause: the email rule matches from the **last** `@`, leaving the part of the password before it uncovered by any span.

**Why this is worse than no masking at all**: total absence of masking is obvious. Masking 6 characters and missing 8 shows "redacted" in the log while the upstream receives the first half of the password — and a password prefix is usually the most valuable part in a dictionary attack.

dsh-redact-guard leaks 6 characters on the same case (`ssw0rd`); its all-rules mode leaks 0, because it **covers the whole span destructively** — it makes no boundary judgment, so it cannot get the boundary wrong.

### Failure mode 2: missing credentials that are immediately usable

dsh-redact-guard's recall is **54.5%** (18/33). The 15 missed vectors include:

| Category | Missed vectors |
|---|---|
| payment | `sk_live_…` (Stripe production key), `rk_test_…`, `shpat_…` (Shopify) |
| messaging | full Slack webhook URL, SendGrid `SG.…`, Mailgun `key-…`, Twilio `SK…` |
| cloud | Alibaba Cloud `LTAI…`, DigitalOcean `dop_v1_…` |
| ai | HuggingFace `hf_…`, Perplexity `pplx-…` |
| pii_cn | `+8613812345678`, `4111111111111111` (Visa), `6222020200112233446` (UnionPay) |
| pii_generic | `zhangsan.test@example.com` |

These are not edge cases — **a Stripe production key or a Slack webhook is something an attacker uses the moment they have it**. The rule set simply has no fingerprint for those vendors.

Its all-rules mode is somewhat better (63.6%, 21/33), adding Visa and UnionPay card numbers, but still misses **every** payment and messaging credential (all three Stripe keys, Shopify, Slack, SendGrid, Mailgun, one Twilio key).

CosyRedactGateway scores **100%** (33/33) here — not one missed.

### Failure mode 3: the feature does not exist under streaming

LLM applications lean heavily on SSE streaming. The audit tests 303 split points for "can a placeholder cut across two chunks still be restored":

| Approach | Split points | Failed | Result |
|---|---|---|---|
| CosyRedactGateway | 303 | 0 | ✅ all pass |
| mitm / mitmproxy | 303 | 0 | ✅ all pass |
| dsh-redact-guard | 95 | **95** | ❌ `NotImplementedError: guard does not support restore_stream()` |

guard's problem is not "poor fragmentation behaviour" — **the function does not exist**. Any SSE pipeline wired to it either errors out or sends the placeholder through as ordinary text.

This is the only binary verdict in the audit. **If your traffic is streamed, the guard family is out.**

### Failure mode 4: placeholders fail to restore after rewriting, entirely silently

A model sees `{{Redact:a868...}}` and treats it as ordinary text — bold, backticks, case changes, line breaks. 20 rewrite shapes were tested:

| Rewrite | Restored |
|---|---|
| verbatim, markdown backticks, markdown bold, CJK quotes | ✅ 4/20 |
| braces removed, single brace, prefix removed, whole-token case, uppercase hex, space inside braces, space after colon, hex split, hex truncated, square brackets, angle brackets, full-width braces, space inside prefix, line break inside hex | ❌ **16/20** |

**The 20% is not the point — the point is that all 16 failures are silent.** No exception, no warning, no log line. The caller believes the restore succeeded while holding either a leftover placeholder or the original text that was never swapped back.

From the user's side: they send a key to the model, the model returns code containing `{{Redact:a868...}}`, they assume that is "the safe redacted form", and in reality **the original is lost forever**.

The guard family scores 0% here by design — it overwrites the original with `[REDACTED:api-key]` and **keeps no token→original map**, so it has no restore capability at all. That is an explicit architectural choice, not a bug, but readers must know: **choosing guard means giving up restore.**

### Failure mode 5: false positives break ordinary code

CosyRedactGateway's specificity is **58.1%** (18/31), and all 13 false positives come from the `entropy` rule:

Masked by mistake: git SHA-1, MD5, SHA-256, base64 image fragments, hyphen-less UUIDs, trace IDs, docker digests, base32 strings, SSH public keys, PEM public keys, DB schema, ordinary long words.

**Why this is real damage rather than "being conservative"**: mask the commit SHA in `git log` and the model cannot locate the change; mask the docker digest and it cannot tell which image version is running; mask the trace ID and the investigation trail is cut. **A tool that mangles half your technical text gets switched off the next day** — and the leakage risk after that is worse than never having installed it.

guard's precision is 90% (2 false positives, `generic-assignment`); all-rules mode is 87.5% (3, plus one `user-home-path`).

---

## 4. Cross-engine comparison

Sorted by F1 descending. Skipped rows and the negative control do not enter the ranking.

| Approach | Mode | P | R | F1 | Spec | Integrity | Leaked | RT | Chunk | Rewrite | Silent | Egress |
|---|---|---|---|---|---|---|---|---|---|---|---|---|
| `cosy` | offline | 71.7% | **100.0%** | 83.5% | 58.1% | 84.6% | 12 | **8/8** | ✅ | 20.0% | 16 | n/a |
| `mitm` | mitm | 71.7% | **100.0%** | 83.5% | 58.1% | 84.6% | 12 | **8/8** | ✅ | 20.0% | 16 | 0 |
| `mitmproxy` | mitm | 71.7% | **100.0%** | 83.5% | 58.1% | 84.6% | 12 | **8/8** | ✅ | 20.0% | 16 | 0 |
| `guard-all` | offline | 87.5% | 63.6% | 73.7% | 90.3% | **100.0%** | **0** | 0/8 | n/a | 0.0% | 0 | 0 |
| `guard` | offline | 90.0% | 54.5% | 67.9% | 93.5% | 84.6% | 25 | 0/8 | n/a | 0.0% | 0 | 0 |
| `detect-secrets` | offline | 43.5% | 60.6% | 50.6% | 16.1% | 53.8% | 58 | 0/8 | n/a | 0.0% | 0 | n/a |
| `scrubadub` | offline | 83.3% | 15.2% | 25.6% | 96.8% | 30.8% | 270 | 0/8 | n/a | 0.0% | 0 | n/a |
| `presidio` | offline | 37.5% | 9.1% | 14.6% | 83.9% | 7.7% | 373 | 0/8 | n/a | 0.0% | 0 | n/a |
| `cf-proxy` | reverse | n/a | 0.0% | n/a | 100.0% | 0.0% | 392 | 0/8 | n/a | 0.0% | 0 | 345 |
| `llm-guard` | offline | — skipped — | | | | | | | | | | |

**The cosy / mitm / mitmproxy rows are identical, and that is not a coincidence.** They are the same core seen through three attachment points: offline pure function, self-built MITM chain, real mitmproxy. **That consistency is itself a finding**: redaction quality depends on the engine, not on where you plug it in.

**"Not tested" is not "failed".** `n/a` in the chunk column means the engine has no streaming restore at all (`capabilities.streaming=False`) and the failure mode "a placeholder gets cut" does not apply to it. Recording it as ❌ would make guard look like it has a *chunking bug* when it never intended to implement chunking. Likewise `presidio` / `detect-secrets` / `scrubadub` / `cf-proxy` are `n/a` because redaction itself never took effect — plaintext is still in the output, so there is nothing to cut.

**The three Python-ecosystem rows deserve their own note.** `presidio` / `detect-secrets` / `scrubadub` are all "detect but never restore" libraries, so comparing their round-trip against a gateway is unfair; detection accuracy, however, is comparable — and the results are not flattering:

| Library | P | R | F1 | Spec | In one line |
|---|---|---|---|---|---|
| `scrubadub` | 83.3% | 15.2% | 25.6% | 96.8% | Recognizes only narrow PII; **secrets pass through** (270 characters leaked) |
| `detect-secrets` | 43.5% | 60.6% | 50.6% | **16.1%** | Decent recall, but **16.1% specificity means 26 of 31 traps got masked** — unusable as a gateway |
| `presidio` | 37.5% | 9.1% | 14.6% | 83.9% | Without the spaCy model only pattern recognizers remain, **essentially unusable** (373 leaked, 7.7% integrity) |

---

## 5. Three architectural findings

### 1. "Restorable" and "non-leaking" are opposed

`guard-all` has 100% integrity and 0 upstream leakage — because it is a **destructive overwrite**. The original genuinely no longer exists, so there is no map to leak and no map to restore from.

CosyRedactGateway keeps a token→original map, so it can round-trip (8/8), and for exactly that reason **it leaks when the boundary judgment is wrong** (12 characters on connection strings).

This is not one implementation being worse. It is architectural necessity: **the map is the precondition of restorability and the surface of leakage.** The first question when choosing is not "which is more accurate" but "do I actually need restore".

### 2. Wire-level observation tells you *what* leaked, not *why*

The same engine (the cosy core) attributes its 13 false positives differently in two modes:

| Mode | False-positive attribution |
|---|---|
| offline (pure function) | `entropy: 13` |
| mitm / mitmproxy (real wire) | `placeholder: 13` |

Offline mode can see which internal rule fired; MITM mode can only diff input against what upstream received, and rule information is lost in the chain.

**Practical consequence**: MITM monitoring finds leaks, but locating the root cause requires re-running offline. **Treating MITM observation as the sole source of truth gives you "13 false positives" with no way to ever learn why.**

### 3. Chunk safety is a dividing line for this product class, not a bonus

303 split points all passing versus not being tested at all is not a percentage gap, it is **feature presence**. Getting it right needs an incremental state machine: on seeing a half token like `{{Redact:ab`, hold it back instead of emitting, and wait for the remaining bytes.

CosyRedactGateway gets this right (hold back while `possibleTokenSuffixLength > 0`). It is rare among comparable engines and is the one dimension where it is genuinely ahead.

**The other seven engines are all `n/a` in the chunk column, but for two different reasons that must not be conflated:**

| Reason | Engines | Meaning |
|---|---|---|
| no streaming restore (`capabilities.streaming=False`) | `guard` / `guard-all` | They keep no token→original map, so "a half token gets cut" is not a failure mode for them. **Not a defect — a design choice.** |
| redaction never took effect | `presidio` / `detect-secrets` / `scrubadub` / `cf-proxy` | Plaintext is still in the output, so there is not even anything to cut. **A precondition failure, not a chunking defect.** |

That distinction is not pedantry. An early version recorded both as `❌ FAIL`, and guard then appeared in the report as having "a chunking bug" when it never intended to implement streaming restore at all. **Mix "not tested" with "failed" and the report accuses engines of things they never attempted.**

---

## 6. Two pitfalls in this audit itself (recorded honestly)

**1. Numbers in a `--compare` table must come from the same run.** During the audit, `mitm`'s "upstream leakage 58" turned out to be stale data from 10:55, from before egress was wired into the engine. Re-running the same code gave 0. **Comparing numbers across run moments means comparing moments, not engines.** Every row in the final table comes from one batch of runs.

**2. Exit code 1 does not mean the test failed.** The auditor's exit rule is "integrity leak / fragmentation failure / silent failure / upstream leakage → non-zero, so it can gate CI". cosy leaks 12 characters, so its exit code is 1 — that is **honest reporting**, not a crash.

---

## 7. Limitations

What this audit **cannot** establish:

1. **Only 33 positive samples**, 1–5 per category. At this scale you can find "a whole category is not handled at all" (guard has no Stripe rules), but you **cannot** claim "95% accuracy in this category".
2. **Only 31 traps**, so the confidence interval on specificity is wide — **one trap is 3.2 percentage points**. Gaps like "58.1% vs 90.3%" are credible; "58.1% vs 61.3%" is not. detect-secrets' 16.1% means it got 5 of 31 traps right, and that number is extreme enough to stand without a confidence interval.
3. **Only 20 rewrite shapes were tested.** Real models rewrite in far more ways.
4. **Only 6 egress cases**, covering full masking, multiple secrets, and three partial-masking shapes — no very long contexts, binary attachments, or multimodal input.
5. **Performance and concurrency were not measured.** A gateway without enough throughput gets bypassed in production. The three Python libraries (presidio 2.1 s, scrubadub 2.3 s, detect-secrets 0.4 s for the whole suite) are called synchronously in one process; real throughput is far below what those numbers suggest.
6. **`llm-guard` was not tested** (needs torch ≈ 2 GB). This is the largest blank in the audit — it is one of the most frequently recommended OSS options.
7. **The three OSS libraries are an unfair comparison in two of the columns.** None of presidio / detect-secrets / scrubadub declares restore capability (`capabilities.roundtrip=False`), so comparing their round-trip with a gateway's is unfair. **But the detection-accuracy dimension is comparable**, and that dimension is precisely their day job — the results are unflattering, and that comparison is fair.
8. **presidio's score does not represent presidio with the spaCy model.** This environment has only pattern recognizers, no NER model. Installing `zh_core_web_lg` would raise recall noticeably, but **that improvement was not measured, so it cannot be claimed on presidio's behalf**.

---

## 8. Advice for different readers

**If you are choosing a gateway**:
- Streaming traffic → only CosyRedactGateway is an option, and you must accept 58.1% specificity (it will mangle commit SHAs, trace IDs, docker digests) and 20% rewrite resilience.
- Non-streaming where only "the original must not leave" matters → dsh-redact-guard in all-rules mode, zero leakage, accepting that it misses payment/messaging credentials and **never restores**.
- **Do not use the three OSS libraries as gateways**: detect-secrets 16.1% specificity (26 of 31 traps got masked), scrubadub only handles PII (270 characters of secrets leaked), presidio is unusable without the model (373 leaked). Their correct use is **scanning before a commit with a human reviewing the output**, not automatic rewriting in the request path.
- If you do want an OSS library, **presidio is the only one with a plausible path** — recall should rise substantially with the spaCy NER model installed. That was not measured here, so do not treat this sentence as evidence; run it yourself first.
- Do not expect "install and forget" from any of them.

**If you are building this kind of product**:
- For chunk safety, copy what CosyRedactGateway does (hold back half tokens).
- Rewrite resilience is the most easily overlooked and most user-damaging part — a failed restore must **raise**, because silent failure is worse than not trying.
- For boundary judgment (the `@` and `:` inside connection-string passwords), do not rely on a single regex matching from the tail; cover the whole span instead.
- **Declare capabilities completely.** This project hit the same class of bug twice: a missing key in `capabilities()` lets `None` impersonate `False`, and `None and x` silently downgrades "not tested" to "failed". **A test that does not exist reported as "failed" is worse than not testing — it sends readers to fix a bug that does not exist.**

**If you want to reproduce or extend this**: `redact-audit --adapter <name>`; add an engine via the `Adapter` protocol in `redact_audit/adapters/base.py`; vectors are generated into `vectors/positives.jsonl` and `vectors/traps.jsonl` by `redact_audit/data/gen_vectors.py` on first use (they are not committed — a positive sample has to contain something shaped like a real credential). Generation is deterministic, so re-running does not invalidate past results.

---

## Appendix: audit scale

The assertion count **differs per engine** — test families whose capability is declared false do not run, so a single hard-coded total would necessarily overstate.

| Family | cosy | mitm / mitmproxy | guard / guard-all | presidio / detect-secrets / scrubadub / cf-proxy |
|---|---|---|---|---|
| Detect | 64 | 64 | 64 | 64 |
| Integrity | 13 | 13 | 13 | 13 |
| Roundtrip | 8 | 8 | 8 | 8 |
| SPG-FRAG-1 | 303 | 303 | **0 (n/a)** | **0 (n/a)** |
| SPG-REHYDRATE-1 | 20 | 20 | 1 | 1 |
| EGRESS-1 | 0 (n/a) | 6 | 6 | 0 (n/a) |
| **Total** | **408** | **414** | **92** | **86** |

**Why the frag row is 0 rather than "ran and failed":** see §5. The guard family has no streaming restore; the presidio family never redacts at all. Neither reaches the "cut it" step. **Recording 0 with "not tested" is a completely different statement from recording "95 of 95 failed".**

**EGRESS-1 does not run on every engine.** A pure-function engine (CosyRedactGateway offline mode) has no upstream, so this cannot be observed on it; it declares `egress: False` and the report shows `n/a`. **Reading `n/a` as "0 leaked" is wrong — it means not tested.**

**The 1 vs 20 in the Rehydrate row** is explained by the same rule: rewrite resilience tests whether a placeholder can still be restored after the model rewrites it. Engines that keep no map (guard / presidio / detect-secrets / scrubadub / cf-proxy) get exactly one case, used to confirm they really lack the capability; engines that keep a map get 20.

*Every number here comes from `out/*.json` and is reproducible with `redact-audit --compare`; assertion counts are computed by `scripts/_count_assertions.py`, never typed by hand.*
