r"""dsh-redact-guard 适配器。

被测对象是 dsh-redact-guard 的 ``lib/redactor.js``——一个 17 条规则、
默认开 13 条的 JS 脱敏器。它和 Cosy 最大的区别是**不提供还原**：
``[REDACTED:api-key]`` 覆盖上去，原文就没了。所以这里 ``restore()`` 直接
抛 NotImplementedError，而不是编一个假的——往返测试该失败就失败。

三个必须如实记录的口径问题：

1. **默认 4 条规则是关的**（``email`` / ``user-home-path`` / ``bank-card`` /
   ``aws-secret-key``）。这不是我漏开，是它的 ``DEFAULT_ENABLED`` 就这样。
   想测全开的效果用 ``guard-all`` 这个对照适配器，两行数字并排放才说明问题。
2. **span 是反推的**，不是引擎原生给的。``redactText`` 只回 ``hits[].match``，
   而它是逐条规则串行替换的，后几条规则的 match 可能已经被前几条改过、
   在原文里找不到。bridge 会把这类记为 ``missing``，此时退回 ``_spans.spans_from_diff``
   用"原文 vs 改写后"反推。两条路都算不出时如实记 error。
3. **规则正则全 ``gi``**，大小写不敏感，所以它的 span 覆盖的是原文里实际
   命中的那一段，不是规则名对应的固定长度——这点和 Cosy 一致。
"""

from __future__ import annotations

import json
import os
from pathlib import Path

from ..bridge import BridgeError, NodeBridge
from ._spans import spans_from_diff
from .base import Adapter, DetectResult, Span

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
REPO = PKG.parent
DEFAULT_BRIDGE = PKG / "bridge" / "guard_bridge.mjs"

# 被测模块的默认位置。它是**被审计的第三方代码**，不该被复制进本项目——
# 复制之后就分不清"我改过的版本"和"原版"了。所以这里只做三级查找，找不到就
# 如实报 AdapterUnavailable，而不是把别人机器上的路径写死在源码里：
#   1. 环境变量 REDACT_AUDIT_GUARD_MODULE（指到任意位置的 redactor.js）
#   2. 仓库内 vendor/dsh-redact-guard/lib/redactor.js（可选：git submodule / 手动放置）
#   3. 都没有 → None，prepare() 抛 AdapterUnavailable，该行记为 SKIP
_ENV_MODULE = "REDACT_AUDIT_GUARD_MODULE"
_VENDORED = REPO / "vendor" / "dsh-redact-guard" / "lib" / "redactor.js"


def _default_module() -> Path | None:
    env = os.environ.get(_ENV_MODULE, "").strip()
    if env:
        return Path(env)
    if _VENDORED.exists():
        return _VENDORED
    return None


DEFAULT_MODULE = _default_module()


def read_package_version(module: Path | None) -> str:
    """从被测模块所在仓库读 ``package.json`` 的 version。

    ``redactor.js`` 在 ``<repo>/lib/`` 下，``package.json`` 在 ``<repo>/`` 根，
    所以上溯两级。读不到一律返回 ``"unknown"``，**不抛异常**：被测模块可能
    是被单独拷出来的（没有 package.json），也可能在 monorepo 里而最近的
    package.json 属于别的包 —— 这两种情况下"引擎版本未知"不该让整行审计
    变成 SKIP，那会把"我不知道它是什么版本"伪装成"这个引擎跑不了"。

    为什么非要版本号：结果 JSON 里的 ``version`` 是基线可比性的唯一凭据。
    没有它，"lib/ 逐字节相同所以旧基线仍然有效"这种判断只能靠人肉 diff
    复现，换台机器就断了 —— 审计工具自己的结论不可溯源，比漏检更难发现。
    """
    if module is None:
        return "unknown"
    pkg_json = Path(module).resolve().parent.parent / "package.json"
    try:
        data = json.loads(pkg_json.read_text(encoding="utf-8"))
    except (OSError, ValueError):  # 文件不存在 / 不是合法 JSON / 编码错
        return "unknown"
    if not isinstance(data, dict):
        return "unknown"
    ver = data.get("version")
    return str(ver) if ver else "unknown"


# 4 条默认关闭的规则。全开时用它们拼 enabled。
_OFF_BY_DEFAULT = ("email", "user-home-path", "bank-card", "aws-secret-key")


class GuardAdapter(Adapter):
    """dsh-redact-guard（13/17 规则默认开启）。"""

    name = "guard"
    mode = "offline"
    version = "dsh-redact-guard"

    def __init__(
        self,
        module: Path | str | None = None,
        bridge_script: Path | str | None = None,
        enabled: list[str] | None = None,
        name: str | None = None,
    ) -> None:
        self.module = Path(module) if module else DEFAULT_MODULE
        self.bridge_script = Path(bridge_script) if bridge_script else DEFAULT_BRIDGE
        # enabled=None 表示"用引擎自己的默认值"，不是"全关"。
        # 传空列表也归到 None，因为 redactText 把空数组当作"用默认"。
        self.enabled = list(enabled) if enabled else None
        self._bridge: NodeBridge | None = None
        self._meta: dict = {}
        self._missing_hits = 0
        if name:
            self.name = name

    # ── 生命周期 ────────────────────────────────────────────────
    def _require_module(self) -> Path:
        """确认 guard 模块可用，返回路径。

        单独抽出来是因为 ``guard-all`` 要**先**拿 rule id 才能拼 enabled，
        而拿 rule id 也得起一次 bridge —— 那次起 bridge 必须排在这道检查
        之后。否则缺依赖时会抛 ``BridgeError``（bridge 起不来），而
        ``run_audit`` 只把 ``FileNotFoundError`` 认成"跳过"，于是同一件事
        在 ``guard`` 行显示"跳过"、在 ``guard-all`` 行变成崩溃退出。
        """
        if self.module is None:
            raise FileNotFoundError(
                "guard module not configured: set REDACT_AUDIT_GUARD_MODULE to "
                "dsh-redact-guard/lib/redactor.js, or place the repo at "
                "vendor/dsh-redact-guard/"
            )
        if not self.module.exists():
            raise FileNotFoundError(f"guard module not found: {self.module}")
        return self.module

    def prepare(self) -> "GuardAdapter":
        if self._bridge is not None:
            return self
        self._require_module()
        self._bridge = NodeBridge(
            self.bridge_script,
            worker=self.module,
            module_env="GUARD_MODULE",
        ).start()
        self._meta = self._bridge.info()
        ver = read_package_version(self.module)
        self._meta["package_version"] = ver
        self.version = (
            f"dsh-redact-guard {ver} rules={self._meta.get('rules')}"
            f"/enabled={len(self.enabled) if self.enabled else self._meta.get('defaultEnabled')}"
        )
        return self

    def teardown(self) -> None:
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None

    # ── 核心 ────────────────────────────────────────────────────
    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        if self._bridge is None:
            return DetectResult(text=text, error="adapter not prepared; call prepare() first")
        try:
            res = self._bridge.call(
                "spans", text=text, enabled=self.enabled,
            )
        except BridgeError as e:
            return DetectResult(text=text, error=f"BridgeError: {e}")
        except Exception as e:  # noqa: BLE001 —— 引擎崩溃要如实记，不能当"没命中"
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")

        spans = [
            Span(int(s["start"]), int(s["end"]), s.get("kind") or "rewritten",
                 s.get("rule_id"))
            for s in res.get("spans") or []
        ]
        missing = int(res.get("missing") or 0)
        self._missing_hits += missing

        # 有 hit 在原文里定位失败 → 至少有一条改写算不出区间。
        # 这时不能只报算出来的那几条：漏掉的那条会让对应机密被判"未覆盖"，
        # 而实际上引擎遮住了它，等于凭空给引擎扣分。用 diff 反推补齐。
        if missing:
            observed = self.redact(text)
            if not observed.startswith("__GUARD_ERROR__"):
                diff_spans = spans_from_diff(text, observed)
                if len(diff_spans) > len(spans):
                    return DetectResult(text=text, spans=diff_spans, redacted=observed)
        return DetectResult(text=text, spans=spans)

    def redact(self, text: str, *, session: str | None = None) -> str:
        """直接调引擎的改写，不走 ``detect`` + ``_mask_by_spans``。

        基类默认实现会用 ``█`` 覆盖 span，但 guard 真实的产物是
        ``[REDACTED:api-key]``。测"上游收到什么"时必须用真实产物——
        否则 egress 测的是审计器自己的掩码，不是被测引擎的输出。
        """
        if self._bridge is None:
            raise RuntimeError("adapter not prepared; call prepare() first")
        res = self._bridge.call("redact", text=text, enabled=self.enabled)
        return res["text"]

    def restore(self, text: str, *, session: str | None = None) -> str:
        raise NotImplementedError(
            "dsh-redact-guard 用 [REDACTED:xxx] 覆盖原文，不保留 token→原文映射，"
            "因此没有还原能力。往返测试会如实失败。"
        )

    # ── 元信息 ──────────────────────────────────────────────────
    def capabilities(self) -> dict:
        caps = super().capabilities()
        caps.update({
            "roundtrip": False,     # 无还原
            "streaming": False,     # 无 SSE 感知，逐 chunk 处理会把 token 切断
            "json": False,          # 只有纯文本接口，JSON 由基类 dumps/loads 包
            "placeholder_mutation": False,
            "egress": True,         # 可以挂在真实链路上测上游收到什么
            "rules": self._meta.get("rules"),
            "default_enabled": self._meta.get("defaultEnabled"),
            # 注意 fallback 用 defaultEnabledIds 而不是 ruleIds：
            # 后者是全部 17 条，会让人以为 email / bank-card 这些默认关着的
            # 规则也开着。报告里这一项是"它到底按什么配置跑的"的唯一凭据。
            "enabled": self.enabled or self._meta.get("defaultEnabledIds"),
            "disabled_by_default": sorted(
                set(self._meta.get("ruleIds") or [])
                - set(self._meta.get("defaultEnabledIds") or [])
            ),
        })
        return caps

    def engine_meta(self) -> dict:
        return dict(self._meta)

    def stats(self) -> dict:
        """审计结束后可以读：有多少 hit 在原文里定位失败（走 diff 兜底）。"""
        return {"missing_hits": self._missing_hits}


class GuardAllAdapter(GuardAdapter):
    """guard 的 17 条规则全开版本，作对照行。

    存在的理由：默认 13 条里有 4 条关着（email / 家目录路径 / 银行卡 /
    AWS secret key）。若只看 ``guard`` 一行，会把"这条规则默认没开"
    误读成"它检测不到 email"。两行并排就能把"能力"和"配置"分开。
    """

    name = "guard-all"

    def __init__(self, **kwargs) -> None:
        kwargs.setdefault("name", "guard-all")
        super().__init__(**kwargs)
        # 先 prepare 拿 ruleIds 再全开；prepare 在基类 __init__ 之后才被调用，
        # 所以这里只能记下"要全开"，真正的 id 列表在 prepare 里补。
        self._want_all = True

    def prepare(self) -> "GuardAdapter":
        if self.enabled is None:
            # 先过模块检查：缺依赖要抛 FileNotFoundError（→ 记为跳过），
            # 不能让它变成 bridge 起不来导致的 BridgeError（→ 整个进程崩溃）。
            self._require_module()
            # 用一个空跑拿到全部 rule id。模块 import 后 RULES 是静态的，
            # 但这里不硬编码 17 个 id，避免上游加规则后本文件过期。
            tmp = NodeBridge(
                self.bridge_script, worker=self.module, module_env="GUARD_MODULE",
            ).start()
            try:
                ids = tmp.info().get("ruleIds") or []
            finally:
                tmp.close()
            self.enabled = list(ids)
        return super().prepare()
