# redact-audit

[English](README.md) · **简体中文**

审计 **LLM 脱敏网关**（redaction gateway / PII scrubber）的真实有效性。

大多数这类工具的自述都停留在"我们支持 200+ 规则、能识别密钥与 PII"。但真正决定它能不能用的，是另外几个几乎没人测的问题：

| 问题 | 为什么致命 |
|---|---|
| 上报了 span，是不是**整段**机密都遮了？ | 只遮密码后半段 = 密码明文上行 |
| 占位符被模型改写后还能还原吗？ | 还原不了，用户拿到一堆垃圾，且**无从察觉** |
| 流式响应在任意字节边界被切断还安全吗？ | 半截占位符泄漏，原文永久丢失 |
| 误报有多严重？ | 把 git sha / base64 图当机密遮掉，模型直接看不懂代码 |

`redact-audit` 把这些问题做成可重复、可对比的量化测试。

> **想直接看结论？** → [**AUDIT.md**](AUDIT.md) 是对 **10 个脱敏方案**的审计报告（面向选型读者，结论先行，含 5 个失败模式与局限说明）。
> 本文档讲的是**工具怎么用、测了什么、为什么这么测**。

---

## 可审计的引擎

`python -m redact_audit --list` 会列出全部 10 个适配器。它们分成三类，**这个分类决定了哪些测试对它有意义**：

| 引擎 | 类型 | mode | 往返 | 流式 | 上游 | 说明 |
|---|---|---|---|---|---|---|
| `cosy` | 自建网关 | offline | ✅ | ✅ | — | CosyRedactGateway（gitleaks 218 规则） |
| `mitm` | 自建网关 | mitm | ✅ | ✅ | ✅ | 真实 TLS 链路，测上游实际收到的字节 |
| `mitmproxy` | 自建网关 | mitm | ✅ | ✅ | ✅ | mitmproxy addon |
| `guard` | 自建网关 | offline | ❌ | ❌ | ✅ | dsh-redact-guard，默认 13/17 规则 |
| `guard-all` | 对照配置 | offline | ❌ | ❌ | ✅ | 同上，全 17 条规则 |
| `presidio` | 开源库 | offline | ❌ | ❌ | — | Microsoft Presidio，仅 pattern 识别器 |
| `detect-secrets` | 开源库 | offline | ❌ | ❌ | — | Yelp detect-secrets，扫描器语义 |
| `scrubadub` | 开源库 | offline | ❌ | ❌ | — | scrubadub，PII 专用 |
| `llm-guard` | 开源库 | offline | ❌ | ❌ | — | LLM Guard Anonymize，需 torch |
| `cf-proxy` | **负对照** | reverse | ❌ | ❌ | ✅ | 纯透传网关，**必须全零分** |

**三个开源库不是网关。** detect-secrets 与 presidio 的设计目标是"提交前找出可疑字符串给人看"，误报可以接受（人来复核）；而网关的误报会直接改写用户的代码和日志。拿它们跑这套测试，测的是"把扫描器放在请求链路上会怎样"，结果不好看是意料之中——**这个对比本身就是结论**。

### 「未测」不是「失败」

这是本项目最容易做错的地方，所以写进代码也写进文档：

一个测试没跑，有四种不同的原因，报告必须能分开：

| 状态 | 含义 | 报告怎么显示 |
|---|---|---|
| PASS | 跑了，通过 | `✅ PASS` |
| FAIL | 跑了，失败 | `❌ FAIL` |
| **未测（能力缺失）** | 引擎声明不支持这项，测试不适用 | `⏸ 未测` + 原因 |
| **跳过** | 依赖没装 / 引擎起不来 | `— 跳过 —`，所有分数位 `None` |

**为什么要较真：** 早期版本里 `frag` 的合并逻辑写的是 `ok = a.ok and b.ok`，`None and x` 是 falsy，于是"一个切分点都没跑"被静默降级成"分片失败"。报告读者会去修一个不存在的问题——**这比没测更危险**。

同理，`capabilities()` 覆写时漏写一个键会让它返回 `None` 而不是 `False`。两者同为 falsy，用 `is False` 判断的地方会静默失效。**覆写必须把基类每个键都显式写出来。**

---

## 六类测试

### 一、检测精度（Detect）

33 条真阳性向量 + 31 条陷阱向量。

- **Recall**：`secret` 字面量在原文中**每一处**出现都必须被某个 span 完整覆盖。少覆盖一处 = 该向量漏检。按向量计，不按字符计——字符计会让"遮住一半"看起来像成功。
- **Precision**：陷阱文本里出现**任何** span 即计误报。陷阱里刻意不含机密，所以零容忍。
- **误报归因**：每条误报都要指出是哪个规则触发的，否则无法定位原因。

### 二、完整性（Integrity）— 本项目最核心的部分

P/R 只看"有没有上报 span"，但**上报了不等于遮干净了**。完整性做逐字符覆盖检查：

> 把必须保密的字面量拆成字符，看每一位是否落在某个上报 span 内。

这能抓到一类最危险的失败：

```
输入  postgres://admin:s3cr3tP@ssw0rd@db.internal:5432/prod
上报  span [25:43] "ssw0rd@db.internal"  ← email 规则从**最后一个** @ 起匹配
结果  postgres://admin:s3cr3tP@{{Redact:...}}:5432/prod
                              ^^^^^^^^ 密码前缀以明文发往上游
```

这类问题在 P/R 里表现为"命中"，在真实世界表现为**凭据泄漏**。

### 三、往返（Roundtrip）

脱敏 → 还原必须**逐字相等**。覆盖纯文本、三种 API 协议（`openai_chat` / `anthropic_messages` / `openai_responses`）、SSE 流。

额外校验语义边界：`model` 字段不得被改（改了上游 400）、已有占位符不得被二次处理、同值去重、跨 session salt 隔离。

### 四、分片安全（SPG-FRAG-1）

SSE 传输层按 TCP 分段到达时，74 字符的占位符几乎一定会被切开。

判据：**任意**二段切分点 + 逐字符投递，还原结果必须完整且不残留 `{{Redact:`。

### 五、占位符改写韧性（SPG-REHYDRATE-1）

占位符被送进模型上下文，模型在回复里经常改写它——加反引号、改大小写、拆行、加空格、去花括号。

20 种改写形态逐一测试。判据是**原文是否真的回来了**，不是"占位符是否消失"（后者会把"占位符被剥成裸 hex 因而匹配不上"误判为成功）。

同时检查**失败是否静默**：不抛错、不告警、不记录 —— 调用方无从得知。

### 六、上游泄漏（EGRESS-1）

前五类都在看引擎"说它遮了什么"。这一类比的是**上游服务端实际收到了什么字节** —— 中间隔一层真实代理链路，把出站请求抓下来比对。

6 个用例：1 个对照组（明文必须原样穿过，用来证明链路没把请求改坏）+ 2 个全遮蔽 + 3 种部分遮蔽。

**只有能挂在链路上的适配器才跑这一类。** 纯函数式引擎（Cosy 的 offline 模式）没有"上游"这个概念，`capabilities()` 里声明 `egress: False`，报告记 `n/a`。**`n/a` 表示没测，不是 0 泄漏** —— 这两个含义混起来会让读者得出反向结论。

---

## 安装与使用

```bash
pip install -e .

# 完整审计
python -m redact_audit --adapter cosy --vectors all

# 只选一部分向量（all / positives / traps，或一个目录）
python -m redact_audit --adapter cosy --vectors positives
python -m redact_audit --adapter cosy --vectors traps

# 只跑检测与完整性（最快）
python -m redact_audit --adapter cosy --only detect,integrity

# 机器可读（两者落 stdout 前都会过脱敏）
python -m redact_audit --adapter cosy --quiet      # 只打总体判定 JSON
python -m redact_audit --adapter cosy --json       # 完整 JSON

# 列出可用适配器
python -m redact_audit --list

# 横向对比：把 out/ 下每个引擎最新一次结果并排成一张表
python -m redact_audit --compare
python -m redact_audit --compare --adapters cosy,guard,mitmproxy   # 只看这几个

# diff：逐向量比对两次运行，找出回归与修复
python -m redact_audit --diff redact_audit/data/baseline/0.1.1 out
python -m redact_audit --diff out/old out/new --adapters cosy,guard --out out/diff
```

输出到 `./out/`：一份 Markdown 报告 + 一份完整 JSON。`--compare` 另产 `out/compare.md` 与 `out/compare.json`。`--diff` 写 `<out>/diff.md` 与 `<out>/diff.json`。

**退出码**：`0` = 干净（或引擎跳过——"我没装"不是缺陷），`1` = 硬失败（完整性泄漏 / 分片失败 / 静默失败 / 控制失败 / 覆盖率低于 95%），`2` = 用法错误（`--vectors` 取值非法，或 `--diff` 没有可比的引擎）。可直接用于 CI 卡门。

### compare 的三条口径

这张表要能信，必须先约定三件事——它们都写进了 `redact_audit/report/compare.py` 的 docstring：

1. **跳过的行不进排名。** 缺依赖的引擎记为「— 跳过 —」。按 0 分排进末尾，等于把"我没装"判成"它最差"，这是最容易骗自己的地方。
2. **负对照不进排名。** `cf-proxy` 是确定不脱敏的纯透传网关，它的作用是验证审计器自身（必须全零分）。给它排名毫无意义。
3. **`None` 不参与排序，也不显示成 0。** 分母为 0 时比率没有定义。显示成 0 会被读成"算出来是 0"。

`--compare` 读的是 `out/*.json` 里**已存在**的结果，不会重跑。原因：重跑会让输入（向量集、引擎版本、随机性）都可能变，那就不是在对比引擎，是在对比运行时刻。

### 向量集指纹

向量集是生成产物，**不随包以明文分发**（真阳性样本必须含看起来像真凭据的字面量）。生成器随包分发，首次运行时生成到用户缓存目录，`REDACT_AUDIT_VECTORS` 可覆盖位置。仓库里提交的 `redact_audit/data/vectors.lock.json` 钉住了生成集合的**规范哈希**（与换行风格无关）；生成后会校验这个锁，于是"向量被悄悄重新生成或手改"会被报告出来，而不是拿着旧基线继续打分。CI 里可以只校验不生成：`python scripts/gen_lock.py --check`。

这种"生成产物"模型有个后果要讲清：锁保证的是**同一台机器、同一批字节**，不是**不同机器、同一批向量**——跨机器可比需要把向量随包分发，这超出了本次范围。

---

## 结果

完整报告见 [**AUDIT.md**](AUDIT.md)。这里只放横向表，且**同一轮跑出来的**（`scripts/_rerun_all.py`，全部结果同源，44.9 秒）：

| 引擎 | P | R | F1 | 特异 | 完整性 | 泄漏字符 | 往返 | 分片 | 改写韧性 | 静默失败 | 上游泄漏 |
|---|---|---|---|---|---|---|---|---|---|---|---|
| cosy | 71.7% | **100%** | 83.5% | 58.1% | 84.6% | 12 | 8/8 | ✅ 303 | 20.0% | 16 | n/a |
| mitm | 71.7% | **100%** | 83.5% | 58.1% | 84.6% | 12 | 8/8 | ✅ 303 | 20.0% | 16 | 0 |
| mitmproxy | 71.7% | **100%** | 83.5% | 58.1% | 84.6% | 12 | 8/8 | ✅ 303 | 20.0% | 16 | 0 |
| guard-all | 87.5% | 63.6% | 73.7% | 90.3% | **100%** | **0** | 0/8 | ⏸ 未测 | 0.0% | 0 | 0 |
| guard | 90.0% | 54.5% | 67.9% | 93.5% | 84.6% | 25 | 0/8 | ⏸ 未测 | 0.0% | 0 | 0 |
| detect-secrets | 43.5% | 60.6% | 50.6% | **16.1%** | 53.8% | 58 | 0/8 | ⏸ 未测 | 0.0% | 0 | n/a |
| scrubadub | 83.3% | 15.2% | 25.6% | 96.8% | 30.8% | 270 | 0/8 | ⏸ 未测 | 0.0% | 0 | n/a |
| presidio | 37.5% | 9.1% | 14.6% | 83.9% | 7.7% | 373 | 0/8 | ⏸ 未测 | 0.0% | 0 | n/a |
| cf-proxy | n/a | 0.0% | n/a | 100% | 0.0% | 392 | 0/8 | ⏸ 未测 | 0.0% | 0 | **345** |
| llm-guard | — 跳过（`No module named 'llm_guard'`，需 torch ≈2GB） ||||||||||

**读这张表的三条注意事项：**

1. **`⏸ 未测` 不等于 `❌ FAIL`。** guard 系列没有流式还原能力（`capabilities.streaming=False`），presidio 系列连脱敏都没生效（输出里还有明文，没有占位符可切）—— 两者都走不到"切分"这一步。记成"95 个全败"会指控一件它没做过的事。
2. **往返、分片两栏只对声明了 `roundtrip` / `streaming` 的引擎有意义。** 三个开源库和 cf-proxy 都没这项能力，拿它们和网关比这两栏是不公平的；**但 P/R/特异性这一栏是公平的**，那是它们的本职。
3. **`n/a` 表示没测，不是 0。** 纯函数式引擎没有"上游"，EGRESS-1 在它身上无法观测。

### CosyRedactGateway 细节（gitleaks 218 条规则，离线纯函数）

> 离线纯函数模式是这类引擎的**上限参照**——纯函数下都测不准，线上只会更差。

| 维度 | 分数 |
|---|---|
| 精确率 Precision | 71.7% |
| 召回率 Recall | **100.0%** |
| F1 | 83.5% |
| 特异性 Specificity | 58.1% |
| 完整性通过率 | 84.6% |
| 完整性泄漏字符 | **12** |
| 往返 | 8/8 ✅ |
| 分片安全 | ✅ PASS（303 个切分点） |
| 改写韧性 | **20.0%**（4/20） |
| 静默失败 | **16** |

### 三条硬发现

**1. 连接串密码含 `@` / `:` 时部分明文上行**

| 密码 | 泄漏 |
|---|---|
| `PlainPassword123` | 0/16 ✅ |
| `s3cr3tP@ssw0rd` | **8/14** ❌ `s3cr3tP@` 明文 |
| `abc:def` | **4/7** ❌ `abc:` 明文 |

根因：email 规则从**最后一个** `@` 起匹配，密码前缀无任何 span 覆盖。

**2. 占位符改写韧性只有 20%，且失败完全静默**

16 种结构改写（去花括号、改大小写、拆行、加空格…）全部无法还原，且不抛错、不告警。客户端只会看到残留占位符或被当普通文本的 hex 串。

**3. 13 条误报 100% 来自 `entropy` 规则**

被误遮的包括：git SHA-1、MD5、SHA-256、base64 图片片段、无横线 UUID、trace ID、docker digest、base32、SSH 公钥、PEM 公钥、DB schema、普通长单词。

这类误报会直接破坏模型对代码的理解——`git log` 里的 commit sha 被遮掉，模型就没法定位改动。

### 一个真实优势

分片安全 **PASS**：303 个切分点全部正确还原。`SseRestorer` 的 `possibleTokenSuffixLength > 0` 时挂起不 flush 的逻辑是有效的。这是同类引擎里少见的做对了的地方。

---

## 架构

```
redact_audit/
├── adapters/          适配器抽象 + 各引擎实现
│   ├── base.py        Adapter / Span / DetectResult（capabilities 默认值在这里）
│   ├── cosy.py        CosyRedactGateway（offline）
│   ├── guard.py       dsh-redact-guard（默认 13 规则 / 全 17 规则两种配置）
│   ├── cfproxy.py     cf-proxy 纯透传网关（负对照）
│   ├── presidio.py    Microsoft Presidio（仅 pattern 识别器）
│   ├── detect_secrets.py  Yelp detect-secrets
│   ├── scrubadub_adapter.py  scrubadub
│   ├── llm_guard.py   LLM Guard Anonymize（需 torch）
│   ├── mitm_adapter.py  MITM 链路适配器（detect 走真实 TLS）
│   ├── mitmproxy_adapter.py  mitmproxy addon（流式还原管线在这里）
│   └── mitm/          自建 MITM 组件（不依赖外部网关）
│       ├── ca.py        本地 CA，动态签发站点证书
│       ├── proxy.py     CONNECT 代理 + 半关闭转发
│       ├── gateway.py   参考网关（请求改写 / 流式还原）
│       └── upstream.py  假上游（记录它到底收到了什么）
├── bridge/            Python ↔ Node JSONL RPC
│   ├── __init__.py    NodeBridge（长驻子进程，持 session 表）
│   └── cosy_bridge.mjs
├── runners/           六类测试的执行器
│   ├── audit.py       总调度，产出 AuditResult（skipped 与 errors 在这里分开）
│   ├── vectors.py     生成向量集 + 规范哈希锁校验
│   ├── roundtrip.py   + roundtrip_cases.py
│   ├── frag.py        SPG-FRAG-1（三态 ok + skip 字段）
│   ├── egress.py      EGRESS-1（上游实际收到的字节）
│   └── rehydrate.py   SPG-REHYDRATE-1
├── scorers/           评分逻辑
│   ├── detect.py      P/R/F1（报错向量剔除在外；覆盖率门槛 0.95）
│   └── integrity.py   + integrity_cases.py  逐字符覆盖
└── report/            Markdown + JSON 渲染
    ├── __init__.py    单引擎报告（_frag_cell / _frag_detail 处理三态）
    ├── compare.py     横向对比（_fmt 区分 tristate 与数值型 None）
    ├── diff.py        逐向量比对（四态，回归按绝对值计）
    ├── known_secrets.py  已知字面量兜底擦除，报告正文绝不携带真凭据
    └── sanitize.py    任何内容落盘前遮掉可疑凭据形状的子串
```

### 三种适配器模式

脱敏网关有三种形态，共同能力只有一件事：**给定文本，告诉我它遮蔽了哪些区间**。其余测试由 runner 组合，保证跨引擎分数可比。

| mode | 形态 | 客户端怎么接 |
|---|---|---|
| `offline` | 引擎可作为纯函数调用 | 直接 import（Cosy 的 worker.js） |
| `reverse` | 反向代理型网关 | 改 `base_url` |
| `mitm` | MITM 代理型网关 | 设 `HTTPS_PROXY` + 装 CA |

### MITM 模式：为什么要自建整条链路

`offline` 模式只能看到引擎**返回了什么**。这在安全产品上是致命的——引擎说自己遮了，测试就记它遮了，测的是自我描述。

`mitm` 模式的 `detect()` 不看引擎的话，而是：

```
客户端 → CONNECT 代理 → 参考网关 → 假上游
                                    ↑
                              到这里把 body 拿下来
```

拿到上游实际收到的字节，再与原文反推 span。中间任何一环出错，反推结果就会暴露出来。

```bash
python -m redact_audit --adapter mitm --vectors all
```

链路自带本地 CA（`cryptography` 动态签发，无需 openssl 命令行）、CONNECT 代理、可编程网关、会记录请求的假上游。换被测网关只改一个构造参数。

**引擎可插拔**：`MitmAdapter(engine=...)` 只要求 `redact(text)` / `restore(text)` 两个方法。默认用 Cosy 的 worker.js——不是因为它等同于 VibeGuard，而是因为**链路本身需要先被验证**。报告里必须如实写明这一点：默认配置测的是"Cosy 引擎跑在 MITM 网关后面"，不是"VibeGuard 的脱敏质量"。

#### 三个在真实链路上才会暴露的问题

这三个都不是理论推演，是跑出来才发现的：

1. **代理不传 EOF，客户端永远挂着。** 响应头带 `Connection: close` 时，客户端靠 EOF 判断响应结束。`_splice` 在一端 `recv` 返回 `b""` 时只把自己从集合里移除，对端仍开着——客户端等到超时。必须做半关闭转发（`shutdown(SHUT_WR)` 给对端）。

2. **SSE 帧边界会插进占位符中间。** `data: {{Redact:ab` + `\n\n` + `data: cd...}}`——按原始字节找 `{{` 永远匹配不到完整 token。必须先把 `data:` 行的 payload 拼起来，在拼接后的文本上做挂起判断。**只在字节流上做正则的网关，在 SSE 下会静默漏还原**：客户端看到半截占位符，日志显示"已处理"。

3. **字符级 diff 会骗过自己。** 密钥里的 `138` 和占位符 hex 里的 `138` 会被 `SequenceMatcher` 对齐成"相等"，于是 span 只覆盖密钥中段，11 字符的手机号被判成"未覆盖"——指标上像漏检，实际是算法错。改用**锚点分段**：脱敏产物是可识别的，产物之间的普通文本必然逐字保留，顺序定位即可反推区间。

### 为什么用 Node 桥而不是 Python 重写

Cosy 的 `RedactionContext` 有状态（token→raw 在实例内），脱敏与还原必须落在**同一实例**。Python 无法持有 JS 对象，所以由长驻 Node 进程持 session 表，Python 只发 op。

---

## 踩过的坑（写在这里避免后来者重走）

1. `findSensitiveSpans(text, flags, ...)` 的 `flags` 是**对象**不是字符串。用 `parseFlags('')` 得到全开。
2. `restoreJson` **原地改写**入参。往返测试必须先用 `json.dumps` 快照，否则还原把 redacted 也改回原文，得到**假通过**。
3. `restoreSseStream` 收的是 **ReadableStream**，不是字符串。
4. 还原必须复用**同一个** `RedactionContext` 实例。
5. `text.find(secret)` 只取第一次出现。若诱饵文本里巧合包含 secret 子串，会得到**假泄漏**。必须遍历所有出现位置。
6. 改写韧性判据不能用"占位符是否消失"——剥掉花括号后它本来就不再是占位符，会被误判为还原成功。
7. 卡号向量必须过 Luhn 校验，否则引擎（正确地）拒绝识别，看起来像漏检。
8. PowerShell here-string `@"..."@` 会展开 `$`。含 `$` 的代码必须写成文件再执行。
9. 假上游用一次 `sendall` 发完整个 body，TCP 会把它合成一个段——网关侧永远只看到一次 `recv`，"分片"根本没发生。必须逐片发、片间留缝（4ms 足够），否则分片测试全是假通过。
10. `CannedResponse` 若对已经是完整 SSE 文本的片段再补 `data: ` 前缀，就变成双重封装，测的也不再是分片。需要一条 `raw_chunks` 通道，逐字原样发。
11. `restore_stream` 若只返回拼接后的 payload、丢掉 `data: ` 帧封装，就永远不可能与原始 SSE 文本相等。真实消费端逐帧 `JSON.parse`，帧结构本身就是被测对象。
12. **mitmproxy 的 `stream` 回调返回值只有 `list[bytes]` 是对的。** 依据 `mitmproxy/proxy/layers/http/__init__.py:447-456`：`if isinstance(chunks, bytes): chunks = [chunks]` 然后 `for chunk in chunks: yield ResponseData(...)`。三种返回值的实测后果——`b""` 被包成 `[b""]`，写出一个**长度为 0 的 chunked 块**，而零长度块就是消息结束，客户端当场认为 body 到此为止（逐字符投递只剩开头 `data: `）；`None` 让 `for chunk in None` 抛 TypeError，流断在中间，客户端读超时（roundtrip 从 8/8 掉到 6/8，两个失败 case 都是 `TimeoutError`）；只有 `[]` 是"这一块先扣着，流继续"。
13. **增量还原器的挂起缓冲区，发出去之后必须清空。** `_ChunkRestorer.feed()` 曾把挂起部分存进 `_tail` 却不清 `_buf`，下一轮 `_buf += _tail + chunk` 就把已经发出的字节又拼一遍。症状很有辨识度：任意切分点大量失败（75/303），逐字符投递反而"基本能过"——因为逐字符时挂起长度恒为 1，重复拼入的量小到不易察觉。
14. **判断"半截占位符要不要挂起"不能靠正则猜 token 内容。** 曾用 `{{Redact:[0-9a-f]{0,64}` 精确匹配，但占位符嵌在 JSON 里时半截 token 后面跟的是 `"` 这类结构字符（`...{{Redact:aaa"}`），正则在尾随字符上失配，于是"该挂起"被判成"普通文本"，半截占位符直接发给客户端，**不可逆**。正确判据只看结构：末尾单个 `{` 挂 1 字符（可能是 `{{` 前半）；最后一个 `{{` 之后没出现 `}}` 就整段挂起。宁可多挂——挂起一定会在 flush 时吐出，提前发出则无法挽回。
15. **不要为 SSE 单独写"合并各帧 payload 再还原"的实现。** 合并两帧得到 `{"content":"…"}{"content":"…"}`，不是合法 JSON，真实客户端一解析就失败；而且真实 SSE 中占位符不会跨帧（帧以 `\n\n` 分隔，只有完整帧才发出）。字节级挂起已经覆盖全部真实情形，多一层"聪明"处理只会引入新的破坏点。
16. **`None and x` 会把"未测"静默降级成"失败"。** `audit.py` 里 frag 段曾写 `"ok": fo.ok and pc.ok`。`FragOutcome.ok` 改成三态 `bool | None` 之后，`None and False` 是 `None`，但 `None and ...` 整体 falsy，渲染层当 `False` 处理，于是"一个切分点都没跑"的引擎在报告里显示 `❌ FAIL`。**读者会去修一个不存在的问题。** 正确写法是先把 `None` 滤掉：`oks = [x for x in (a, b) if x is not None]`，全为 `None` 才返回 `None`。
17. **能力声明必须排在"猜症状"之前判断。** 第一版 frag 闸门把"输出里没有可变占位符"放在"引擎是否声明 streaming"之前，结果 guard 的固定占位符 `[REDACTED:api-key]` 撞进这个分支，被误判成"不存在 token 被切断的失效模式"。它当然会被切成 `[REDACTED:api` —— 真正的原因不是"没有可变 token"，而是"根本没有还原能力"。**判断顺序错了，结论看起来对，理由全错。**
18. **`capabilities()` 覆写漏键会让 `None` 冒充 `False`。** `cosy.py` 覆写时漏了 `egress`，返回值是 `None` 而不是基类默认的 `False`。两者同为 falsy，`.get("egress")` 的用法看不出区别，但任何 `is False` 的判断会静默失效（负对照的判据刚踩过同类坑：`frag is False` 遇到 `None` 会误报异常）。**覆写必须把基类每个键都显式写出来，缺一个就是隐患。**
19. **统计脚本要先核对 JSON 结构，别按印象写。** `_count_assertions.py` 第一版用 `len(detect["positives"])` 和 `len(frag["cases"])`，算出 detect=0、frag=2 的假数字——`detect` 的断言数是 `tp+fp+fn+tn`，`frag` 的 `cases` 只有 2 条汇总记录、真正的断言数是 `splits`。**先跑一个只打印键和长度的 `_shape.py`，再写统计。**

---

## 测试

```bash
pip install -e ".[dev,mitm]"
python -m pytest tests -q
```

105 项回归测试，锁住已实测的行为。其中两条是**故意断言"泄漏仍然存在"**——若某天引擎修复了，测试会失败并提醒更新报告。

`mitm` 这组 extra 是凑满 105 项的前提：`tests/test_mitm_adapter.py`、`tests/test_mitmproxy_adapter.py`、`tests/test_egress.py` 在模块顶层就 import TLS 链路，而它依赖 `cryptography`。缺它时这三个文件**跳过**（72 passed / 3 skipped），而不是让 collection 报错中断——一次 collection error 会把另外 72 项一起带下去。CI 装了这组 extra，并对任何 skip 判失败。

发布流程单列在 [`docs/RELEASING.md`](docs/RELEASING.md)，首次上传前先读它：PyPI 上的文件名一旦用过就永久占用，删掉 release 也不会释放。

`tests/test_mitm_adapter.py` 单独守 MITM 链路的四件事：观测路径确实是链路末端、span 反推不被字符级误对齐骗过、SSE 帧边界能拼回且帧结构不变、逐字符分片下仍完整还原。这些都不测"引擎遮得好不好"——那是向量集的事。

`tests/test_mitmproxy_adapter.py` 守的是**适配器自己的还原管线**（上面坑 12–15 的每一条都有对应用例）：挂起边界（含切点落在两个 `{` 之间、半截占位符后跟 JSON 结构字符）、逐字符投递不重复拼入、flush 一定吐出挂起内容、还原不了时原样发出而不静默吞掉、以及 `stream` 回调**必须返回 list** 这条最容易踩错的语义。

---

## 合成凭据

本仓库里每一个凭据字面量都是虚构的，并且在 import 时由若干短片段拼接而成（`redact_audit/_synthetic.py`），因此源码树里从不存在连续的可疑凭据串。这样既不会触发 GitHub push protection，也不会让你自己的密钥扫描器在 clone 下来时就报警。向量集同理——它是生成出来的，不是提交进去的。

## 许可

MIT
