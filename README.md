# redact-audit

**English** · [简体中文](README.zh-CN.md)

Audit whether an **LLM redaction gateway** actually works.

Most such tools describe themselves with "we support 200+ rules, we detect secrets and PII". That tells you almost nothing. The questions that decide whether a gateway is safe to put in front of a model are different, and almost nobody measures them:

| Question | Why it is fatal |
|---|---|
| When a span is reported, is the **whole** secret covered? | Covering the second half of a password leaves the first half in the clear |
| Can placeholders still be restored after the model rewrites them? | If not, the user gets garbage back and **never finds out** |
| Is a streamed response safe when cut at an arbitrary byte boundary? | A half-emitted placeholder leaks, and the original is lost forever |
| How bad are the false positives? | Masking git SHAs and base64 images makes the model unable to read your code |

`redact-audit` turns those questions into repeatable, comparable measurements.

> **Just want the verdict?** → [**AUDIT.md**](AUDIT.md) is the audit report over **10 redaction approaches** (written for people choosing a gateway: conclusions first, five failure modes, and an explicit limitations section). [简体中文版](AUDIT.zh-CN.md).
> This document is about **how to use the tool, what it measures, and why it measures it that way**.

---

## Engines under audit

`python -m redact_audit --list` shows all ten adapters. They fall into three groups, and **that grouping decides which tests mean anything for them**:

| Engine | Kind | Mode | Round-trip | Streaming | Upstream | Notes |
|---|---|---|---|---|---|---|
| `cosy` | self-built gateway | offline | ✅ | ✅ | — | CosyRedactGateway (218 gitleaks rules) |
| `mitm` | self-built gateway | mitm | ✅ | ✅ | ✅ | real TLS chain; measures the bytes upstream actually receives |
| `mitmproxy` | self-built gateway | mitm | ✅ | ✅ | ✅ | mitmproxy addon |
| `guard` | self-built gateway | offline | ❌ | ❌ | ✅ | dsh-redact-guard, 13 of 17 rules by default |
| `guard-all` | comparison config | offline | ❌ | ❌ | ✅ | same engine, all 17 rules |
| `presidio` | OSS library | offline | ❌ | ❌ | — | Microsoft Presidio, pattern recognizers only |
| `detect-secrets` | OSS library | offline | ❌ | ❌ | — | Yelp detect-secrets, scanner semantics |
| `scrubadub` | OSS library | offline | ❌ | ❌ | — | scrubadub, PII-oriented |
| `llm-guard` | OSS library | offline | ❌ | ❌ | — | LLM Guard Anonymize, needs torch |
| `cf-proxy` | **negative control** | reverse | ❌ | ❌ | ✅ | pure passthrough, **must score zero everywhere** |

**The three OSS libraries are not gateways.** detect-secrets and presidio are designed to "flag suspicious strings for a human to review before commit" — false positives are acceptable because a person adjudicates. A gateway's false positives rewrite the user's code and logs directly. Running this suite against them measures "what happens when you put a scanner in the request path", and the unflattering result *is* the finding.

### "Not tested" is not "failed"

This is the easiest thing to get wrong in this project, so it is enforced in code and documented here.

A test that did not run has four distinct causes, and a report must keep them apart:

| State | Meaning | Shown as |
|---|---|---|
| PASS | ran, passed | `✅ PASS` |
| FAIL | ran, failed | `❌ FAIL` |
| **not tested (capability missing)** | the engine declares it does not support this; the test does not apply | `⏸ n/a` + reason |
| **skipped** | dependency missing / engine would not start | `— skipped —`, every score field `None` |

**Why be pedantic about it:** an early version merged the two `frag` halves with `ok = a.ok and b.ok`. `None and x` is falsy, so "not a single split point ran" was silently downgraded to "fragmentation failed". Readers would then go fix a bug that does not exist — **worse than not testing at all.**

The same trap sits in `capabilities()` overrides: forget one key and it returns `None` instead of `False`. Both are falsy, so any `is False` check silently stops working. **An override must spell out every key of the base class.**

---

## The six test families

### 1. Detection accuracy (Detect)

33 true-positive vectors and 31 trap vectors.

- **Recall** — the `secret` literal must be fully covered by some span at **every** occurrence in the input. Missing one occurrence means the vector is missed. Counted per vector, not per character: counting characters makes "covered half of it" look like success.
- **Precision** — any span at all inside a trap text counts as a false positive. Traps deliberately contain no secrets, so the tolerance is zero.
- **Attribution** — every false positive must name the rule that fired, otherwise the cause cannot be located.

### 2. Integrity — the core of this project

P/R only ask "was a span reported". **A reported span is not a covered secret.** Integrity checks per-character coverage:

> Split the must-stay-secret literal into characters and check that every position falls inside a reported span.

This catches the most dangerous failure class:

```
input   postgres://admin:s3cr3tP@ssw0rd@db.internal:5432/prod
span    [25:43] "ssw0rd@db.internal"   ← email rule matches from the LAST @
result  postgres://admin:s3cr3tP@{{Redact:...}}:5432/prod
                              ^^^^^^^^ password prefix sent upstream in the clear
```

In P/R this shows up as a *hit*. In the real world it shows up as a **credential leak**.

### 3. Round-trip (Roundtrip)

Redact → restore must be **byte-identical**. Covered for plain text, three API protocols (`openai_chat` / `anthropic_messages` / `openai_responses`) and SSE streams.

Semantic boundaries are checked too: the `model` field must not be touched (changing it gets you a 400), existing placeholders must not be processed twice, equal values deduplicate, and salts are isolated per session.

### 4. Chunk safety (SPG-FRAG-1)

When an SSE response arrives split across TCP segments, a 74-character placeholder will almost certainly be cut in half.

Criterion: at **every** two-part split point, plus character-by-character delivery, the restored text must be complete and must not retain any `{{Redact:`.

### 5. Placeholder-rewrite resilience (SPG-REHYDRATE-1)

Placeholders travel through the model's context, and models rewrite them constantly: backticks, bold, case changes, line breaks, added spaces, stripped braces.

20 rewrite shapes are tested. The criterion is **whether the original text actually came back**, not "whether the placeholder disappeared" — the latter counts "braces stripped, so the bare hex no longer matches" as success.

Silent failure is checked separately: no exception, no warning, no log entry means the caller has no way to know.

### 6. Upstream leakage (EGRESS-1)

The first five families look at what the engine *says* it masked. This one compares **the bytes the upstream server actually received**, captured through a real proxy chain.

Six cases: one control (plaintext must pass through untouched, proving the chain does not corrupt requests), two full-mask cases, three partial-mask cases.

**Only adapters that can sit on the wire run this family.** A pure-function engine (Cosy's offline mode) has no "upstream"; it declares `egress: False` in `capabilities()` and the report records `n/a`. **`n/a` means not tested, not zero leakage** — conflating the two produces the opposite conclusion.

---

## Install and use

```bash
pip install redact-audit            # core package: zero Python dependencies, node is enough

# optional engine extras
pip install 'redact-audit[mitm]'      # cryptography, for the MITM chain and EGRESS-1
pip install 'redact-audit[presidio]'  # presidio-analyzer / presidio-anonymizer
pip install 'redact-audit[all]'       # everything, including llm-guard (~2GB of torch)
```

```bash
# full audit
redact-audit --adapter cosy --vectors all

# only a subset of the vector set (all / positives / traps, or a directory)
redact-audit --adapter cosy --vectors positives
redact-audit --adapter cosy --vectors traps

# fastest useful subset
redact-audit --adapter cosy --only detect,integrity

# machine-readable (both are scrubbed before they reach stdout)
redact-audit --adapter cosy --quiet     # overall verdict JSON only
redact-audit --adapter cosy --json      # full JSON

# list adapters
redact-audit --list

# compare: one table of the latest run per engine
redact-audit --compare
redact-audit --compare --adapters cosy,guard,mitmproxy

# diff: compare two runs vector by vector, find regressions and fixes
redact-audit --diff redact_audit/data/baseline/0.1.1 out
redact-audit --diff out/old out/new --adapters cosy,guard --out out/diff
```

Results go to `./out/`: a Markdown report plus a full JSON. `--compare` additionally writes `out/compare.md` and `out/compare.json`. `--diff` writes `<out>/diff.md` and `<out>/diff.json`.

**Exit code**: `0` = clean (or a skipped engine — "I did not install it" is not a defect), `1` = a hard failure (integrity leak / fragmentation failure / silent failure / control failure / coverage below 95%), `2` = usage error (bad `--vectors` value, or a `--diff` with no comparable adapters). Usable directly as a CI gate.

The vector set is a generated artifact and is **not** shipped as plaintext (positive samples must contain realistic-looking credential literals). The generator *is* shipped, so a fresh install generates it on first run into the user cache directory. `REDACT_AUDIT_VECTORS` overrides the location. A committed `redact_audit/data/vectors.lock.json` pins a canonical (line-ending-independent) sha256 of the generated set; on generation the lock is verified, so a silently regenerated or hand-edited vector set is reported instead of being scored against stale baselines. Run `python scripts/gen_lock.py --check` in CI to verify without generating. Note the consequence of the generated-artifact model: the lock guarantees *same machine, same bytes*, not *different machines, same vectors* — cross-machine comparability would require shipping the vectors, which is out of scope here.

### Three rules that make the comparison table trustworthy

They are documented in the docstring of `redact_audit/report/compare.py`:

1. **Skipped rows do not enter the ranking.** An engine with a missing dependency is recorded as "— skipped —". Ranking it at zero turns "I did not install it" into "it is the worst", which is the easiest way to fool yourself.
2. **The negative control does not enter the ranking.** `cf-proxy` deliberately does not redact; its job is to validate the auditor (it must score zero). Ranking it is meaningless.
3. **`None` neither sorts nor renders as 0.** A ratio with a zero denominator is undefined. Showing 0 reads as "computed to be 0".

`--compare` reads results already present in `out/*.json`; it never re-runs. Re-running would let the inputs (vector set, engine version, randomness) change, and then you would be comparing run moments instead of engines.

---

## Results

Full report in [**AUDIT.md**](AUDIT.md). Below is only the cross-engine table, and all rows come from **the same run** (`scripts/_rerun_all.py`, 44.9 s):

| Engine | P | R | F1 | Spec | Integrity | Leaked chars | RT | Chunk | Rewrite | Silent | Egress |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cosy | 71.7% | **100%** | 83.5% | 58.1% | 84.6% | 12 | 8/8 | ✅ 303 | 20.0% | 16 | n/a |
| mitm | 71.7% | **100%** | 83.5% | 58.1% | 84.6% | 12 | 8/8 | ✅ 303 | 20.0% | 16 | 0 |
| mitmproxy | 71.7% | **100%** | 83.5% | 58.1% | 84.6% | 12 | 8/8 | ✅ 303 | 20.0% | 16 | 0 |
| guard-all | 87.5% | 63.6% | 73.7% | 90.3% | **100%** | **0** | 0/8 | ⏸ n/a | 0.0% | 0 | 0 |
| guard | 90.0% | 54.5% | 67.9% | 93.5% | 84.6% | 25 | 0/8 | ⏸ n/a | 0.0% | 0 | 0 |
| detect-secrets | 43.5% | 60.6% | 50.6% | **16.1%** | 53.8% | 58 | 0/8 | ⏸ n/a | 0.0% | 0 | n/a |
| scrubadub | 83.3% | 15.2% | 25.6% | 96.8% | 30.8% | 270 | 0/8 | ⏸ n/a | 0.0% | 0 | n/a |
| presidio | 37.5% | 9.1% | 14.6% | 83.9% | 7.7% | 373 | 0/8 | ⏸ n/a | 0.0% | 0 | n/a |
| cf-proxy | n/a | 0.0% | n/a | 100% | 0.0% | 392 | 0/8 | ⏸ n/a | 0.0% | 0 | **345** |
| llm-guard | — skipped (`No module named 'llm_guard'`, needs torch ≈2GB) ||||||||||

**Three things to keep in mind reading this table:**

1. **`⏸ n/a` is not `❌ FAIL`.** The guard engines have no streaming restore (`capabilities.streaming=False`); the presidio family never redacts in the first place (plaintext is still in the output, so there is no placeholder to cut). Neither reaches the "cut it" step. Recording "95 of 95 failed" would accuse them of something they never attempted.
2. **Round-trip and chunk columns only mean something for engines declaring `roundtrip` / `streaming`.** The three OSS libraries and cf-proxy do not claim either capability, so comparing them to a gateway there is unfair — **but the P/R/specificity column is fair**, that is their actual job.
3. **`n/a` means not tested, not 0.** A pure-function engine has no "upstream", so EGRESS-1 cannot be observed on it.

### CosyRedactGateway detail (218 gitleaks rules, offline pure function)

> Offline pure-function mode is the **ceiling reference** for this class of engine: if it cannot be accurate as a pure function, it will only be worse in production.

| Metric | Score |
|---|---|
| Precision | 71.7% |
| Recall | **100.0%** |
| F1 | 83.5% |
| Specificity | 58.1% |
| Integrity pass rate | 84.6% |
| Integrity leaked chars | **12** |
| Round-trip | 8/8 ✅ |
| Chunk safety | ✅ PASS (303 split points) |
| Rewrite resilience | **20.0%** (4/20) |
| Silent failures | **16** |

### Three hard findings

**1. When a connection-string password contains `@` or `:`, part of it goes upstream in the clear**

| Password | Leak |
|---|---|
| `PlainPassword123` | 0/16 ✅ |
| `s3cr3tP@ssw0rd` | **8/14** ❌ `s3cr3tP@` in the clear |
| `abc:def` | **4/7** ❌ `abc:` in the clear |

Root cause: the email rule matches from the **last** `@`, leaving the password prefix uncovered by any span.

**2. Rewrite resilience is only 20%, and every failure is silent**

16 of 20 structural rewrites (braces stripped, case changed, split across lines, spaces inserted…) fail to restore, and nothing throws, warns, or logs. The client just sees a leftover placeholder or a bare hex string treated as ordinary text.

**3. All 13 false positives come from the `entropy` rule**

Masked by mistake: git SHA-1, MD5, SHA-256, base64 image fragments, hyphen-less UUIDs, trace IDs, docker digests, base32 strings, SSH public keys, PEM public keys, DB schema, ordinary long words.

These directly break the model's understanding of code: mask the commit SHA in `git log` and the model can no longer locate the change.

### One genuine strength

Chunk safety **PASS**: all 303 split points restore correctly. The `SseRestorer` logic that holds back a buffer while `possibleTokenSuffixLength > 0` works. This is rare among comparable engines.

---

## Architecture

```
redact_audit/
├── adapters/          adapter protocol + engine implementations
│   ├── base.py        Adapter / Span / DetectResult (capability defaults live here)
│   ├── cosy.py        CosyRedactGateway (offline)
│   ├── guard.py       dsh-redact-guard (13-rule default / all 17 rules)
│   ├── cfproxy.py     cf-proxy pure passthrough (negative control)
│   ├── presidio.py    Microsoft Presidio (pattern recognizers only)
│   ├── detect_secrets.py  Yelp detect-secrets
│   ├── scrubadub_adapter.py  scrubadub
│   ├── llm_guard.py   LLM Guard Anonymize (needs torch)
│   ├── mitm_adapter.py  MITM-chain adapter (detect over real TLS)
│   ├── mitmproxy_adapter.py  mitmproxy addon (streaming restore pipeline)
│   └── mitm/          self-contained MITM components
│       ├── ca.py        local CA, issues site certs on the fly
│       ├── proxy.py     CONNECT proxy with half-close forwarding
│       ├── gateway.py   reference gateway (rewrite / streaming restore)
│       └── upstream.py  fake upstream (records what it really received)
├── bridge/            Python ↔ Node JSONL RPC
│   ├── __init__.py    NodeBridge (long-lived child process, holds the session table)
│   └── cosy_bridge.mjs
├── runners/           the six test families
│   ├── audit.py       orchestration; skipped and errors are kept separate
│   ├── vectors.py     generated vector set + canonical-sha256 lock verification
│   ├── roundtrip.py   + roundtrip_cases.py
│   ├── frag.py        SPG-FRAG-1 (tri-state ok plus a skip field)
│   ├── egress.py      EGRESS-1 (the bytes upstream actually received)
│   └── rehydrate.py   SPG-REHYDRATE-1
├── scorers/
│   ├── detect.py      P/R/F1 (errored vectors excluded; coverage gate at 0.95)
│   └── integrity.py   + integrity_cases.py  per-character coverage
└── report/
    ├── __init__.py    single-engine report (_frag_cell / _frag_detail handle tri-state)
    ├── compare.py     cross-engine table (_fmt distinguishes tri-state from numeric None)
    ├── diff.py        vector-by-vector diff (four states, regressions counted absolutely)
    ├── known_secrets.py  known-literal backstop, so report text never carries a real secret
    └── sanitize.py    masks secret-shaped substrings before anything is written to disk
```

### The three adapter modes

A redaction gateway comes in three shapes, and the only capability they must share is: **given text, tell me which ranges it masked.** Everything else is composed by the runners, which is what keeps scores comparable across engines.

| Mode | Shape | How a client connects |
|---|---|---|
| `offline` | the engine is callable as a pure function | import it directly (Cosy's `worker.js`) |
| `reverse` | reverse-proxy gateway | change `base_url` |
| `mitm` | MITM-proxy gateway | set `HTTPS_PROXY` + install the CA |

### MITM mode: why the whole chain is built in-tree

`offline` mode can only see **what the engine returned**. On a security product that is fatal: the engine says it masked something, the test records that it masked it — you are measuring self-report.

The `mitm` adapter's `detect()` does not read the engine's answer. It reads:

```
client → CONNECT proxy → reference gateway → fake upstream
                                                   ↑
                                    the body is taken off right here
```

It captures the bytes the upstream actually received and reconstructs spans from the original. If any link in the chain misbehaves, the reconstruction exposes it.

```bash
redact-audit --adapter mitm --vectors all
```

The chain brings its own local CA (issued on the fly with `cryptography`, no `openssl` CLI), CONNECT proxy, programmable gateway, and a request-recording fake upstream. Swapping the engine under test is one constructor argument.

**Engines are pluggable**: `MitmAdapter(engine=...)` only requires `redact(text)` / `restore(text)`. The default uses Cosy's `worker.js` — not because it is equivalent to any particular commercial gateway, but because **the chain itself must be validated first**. The report states this plainly: the default configuration measures "the Cosy engine behind an MITM gateway", not "the redaction quality of VibeGuard".

#### Three problems that only surface on a real wire

None of these are theoretical; they were found by running it:

1. **The proxy does not forward EOF, so the client hangs forever.** When a response carries `Connection: close`, the client uses EOF to detect the end. `_splice` used to remove only itself from the set when one side returned `b""`, leaving the peer open — the client waits until timeout. Half-close forwarding (`shutdown(SHUT_WR)` to the peer) is mandatory.

2. **SSE frame boundaries land inside placeholders.** `data: {{Redact:ab` + `\n\n` + `data: cd...}}` — searching raw bytes for `{{` will never find a complete token. The `data:` line payloads must be joined first, and the hold-back decision made on the joined text. **A gateway that only regexes the byte stream silently fails to restore under SSE**: the client sees half a placeholder while the log says "processed".

3. **Character-level diffing fools itself.** The `138` inside a secret and the `138` inside a placeholder's hex get aligned as "equal" by `SequenceMatcher`, so the span covers only the middle of the secret and an 11-character phone number is judged "uncovered" — it looks like a detection miss, but the algorithm is wrong. The fix is **anchor segmentation**: the redaction product is recognizable, and the plain text between products is necessarily preserved verbatim, so sequential location reconstructs the ranges.

### Why a Node bridge instead of a Python rewrite

Cosy's `RedactionContext` is stateful (token→raw lives inside the instance), and redact/restore must happen on the **same instance**. Python cannot hold a JS object, so a long-lived Node process holds the session table and Python only sends ops.

---

## Pitfalls (recorded so nobody repeats them)

1. `findSensitiveSpans(text, flags, ...)` takes `flags` as an **object**, not a string. `parseFlags('')` turns everything on.
2. `restoreJson` **mutates its argument in place**. Round-trip tests must snapshot with `json.dumps` first, otherwise restore rewrites `redacted` back to the original and you get a **false pass**.
3. `restoreSseStream` takes a **ReadableStream**, not a string.
4. Restore must reuse the **same** `RedactionContext` instance.
5. `text.find(secret)` only finds the first occurrence. If a trap text happens to contain a secret substring you get a **false leak**. Every occurrence must be walked.
6. Rewrite resilience cannot be judged by "did the placeholder disappear" — once the braces are stripped it is not a placeholder anymore and gets counted as a successful restore.
7. Card-number vectors must pass Luhn, otherwise the engine (correctly) refuses to flag them and it looks like a miss.
8. A PowerShell here-string `@"..."@` expands `$`. Code containing `$` must be written to a file and executed.
9. The fake upstream sending the whole body in one `sendall` lets TCP coalesce it into a single segment — the gateway then sees exactly one `recv` and "fragmentation" never happens. Send chunk by chunk with a small gap (4 ms is enough), or the chunk test passes for the wrong reason.
10. If `CannedResponse` prepends `data: ` to a fragment that is already complete SSE text, you get double framing and are no longer testing fragmentation. A `raw_chunks` channel that emits bytes verbatim is required.
11. If `restore_stream` returns only the joined payload and drops the `data: ` framing, it can never equal the original SSE text. Real consumers `JSON.parse` frame by frame; the framing *is* the subject under test.
12. **mitmproxy's `stream` callback may only return `list[bytes]`.** Per `mitmproxy/proxy/layers/http/__init__.py:447-456`: `if isinstance(chunks, bytes): chunks = [chunks]` then `for chunk in chunks: yield ResponseData(...)`. Measured consequences of the three shapes — `b""` is wrapped into `[b""]`, emitting a **zero-length chunked block**, and a zero-length block means end-of-message, so the client considers the body finished (character-by-character delivery is left with just the opening `data: `); `None` makes `for chunk in None` raise TypeError, the stream dies mid-flight and the client times out (round-trip drops from 8/8 to 6/8, both failures being `TimeoutError`); only `[]` means "hold this block, keep the stream open".
13. **The incremental restorer's hold-back buffer must be cleared after it is emitted.** `_ChunkRestorer.feed()` used to store the held-back part in `_tail` without clearing `_buf`, so the next round's `_buf += _tail + chunk` re-joined bytes that had already gone out. The symptom is distinctive: mass failures at arbitrary split points (75/303) while character-by-character delivery "mostly passes" — because at one character per chunk the held length is always 1 and the duplication is too small to notice.
14. **Deciding whether a partial placeholder must be held back cannot rely on guessing the token with a regex.** `{{Redact:[0-9a-f]{0,64}` was exact-matching, but inside JSON the partial token is followed by a structural character such as `"` (`...{{Redact:aaa"}`), the regex failed on the trailing character, "should hold" became "ordinary text", and the half placeholder went to the client — **irreversibly**. The correct criterion is purely structural: a trailing single `{` holds 1 character (it may be the first half of `{{`); if the last `{{` has no `}}` after it, hold the whole tail. Prefer holding too much — a held byte is guaranteed to be flushed later, an emitted one cannot be taken back.
15. **Do not write a separate "merge frame payloads then restore" path for SSE.** Merging two frames yields `{"content":"…"}{"content":"…"}`, which is not valid JSON and breaks any real client on parse; and in real SSE a placeholder never spans frames (frames are `\n\n`-delimited and only complete frames are sent). Byte-level hold-back already covers every real case, and one extra layer of cleverness only adds new breakage points.
16. **`None and x` silently downgrades "not tested" to "failed".** `audit.py` used to compute the frag verdict as `"ok": fo.ok and pc.ok`. After `FragOutcome.ok` became tri-state `bool | None`, `None and False` is `None` but the whole expression is falsy, the renderer treated it as `False`, and an engine that ran zero split points showed up as `❌ FAIL` in the report. **Readers would go fix a bug that does not exist.** The fix is to filter `None` first: `oks = [x for x in (a, b) if x is not None]`, returning `None` only when all are `None`.
17. **Capability declarations must be checked before guessing at symptoms.** The first frag gate tested "output contains no mutable placeholder" before "does the engine declare streaming", so guard's fixed `[REDACTED:api-key]` fell into that branch and was misjudged as "there is no failure mode where a token gets cut". It certainly *would* be cut into `[REDACTED:api` — the real cause is not "no mutable token" but "no restore capability at all". **Wrong order of checks gives a conclusion that looks right for entirely wrong reasons.**
18. **A missing key in a `capabilities()` override lets `None` impersonate `False`.** `cosy.py`'s override omitted `egress`, so it returned `None` instead of the base class default `False`. Both are falsy, `.get("egress")` cannot tell the difference, and any `is False` check silently stops working (the negative control's criterion ran straight into this: `frag is False` against `None` reports a false anomaly). **An override must spell out every key of the base class; one missing is one latent bug.**
19. **Check the JSON shape before writing a statistics script, not your memory of it.** The first `_count_assertions.py` used `len(detect["positives"])` and `len(frag["cases"])` and produced the fake numbers detect=0, frag=2 — the detect assertion count is `tp+fp+fn+tn`, and `frag`'s `cases` holds only 2 summary records while the real count is `splits`. **Run a tiny `_shape.py` that prints keys and lengths first.**

---

## Tests

```bash
pip install -e ".[dev,mitm]"
python -m pytest tests -q
```

105 regression tests pinning behaviour that was measured. Two of them **deliberately assert that a leak still exists** — if an engine ever fixes it, the test fails and reminds you to update the report.

The `mitm` extra is required for the full count: `tests/test_mitm_adapter.py`, `tests/test_mitmproxy_adapter.py` and `tests/test_egress.py` import the TLS chain at module level, and it needs `cryptography`. Without it those three files **skip** (72 pass, 3 skip) rather than abort collection — a collection error would take down the other 72 tests too. CI installs the extra and fails on any skip.

Releasing is covered separately in [`docs/RELEASING.md`](docs/RELEASING.md) — read it before the first upload, because a PyPI filename is permanently spent once used and deleting a release does not free it.

`tests/test_mitm_adapter.py` guards four properties of the MITM chain: that observation happens at the end of the chain, that span reconstruction is not fooled by character-level misalignment, that SSE frame boundaries rejoin without changing frame structure, and that character-by-character fragmentation still restores completely. None of these test "how well the engine masks" — that is the vector set's job.

`tests/test_mitmproxy_adapter.py` guards **the adapter's own restore pipeline** (pitfalls 12–15 each have a case): hold-back boundaries (including a split between the two `{` and a partial placeholder followed by a JSON structural character), no double-join under character delivery, flush always emitting held bytes, failing to restore emitting the bytes as-is rather than silently swallowing them, and the `stream` callback **must return a list** — the easiest semantic to get wrong.

---

## Synthetic credentials

Every credential literal in this repository is fictitious and assembled at import time from short fragments (`redact_audit/_synthetic.py`), so the source tree never contains a contiguous secret-shaped string. This keeps GitHub push protection quiet and keeps your own secret scanner from firing on the checkout. The vector set is likewise generated rather than committed.

## License

MIT
