r"""cf-proxy 适配器 —— **负对照**。

这个适配器存在的唯一目的是验证审计器自身：cf-proxy 是一个纯透传的
Cloudflare Worker 中转，不脱敏任何东西。它必须拿到全零分。如果它拿了
非零分，说明审计器在骗自己——而不是说明 cf-proxy 变强了。

**"它不脱敏"必须是测出来的，不能是断言的。** 所以这里真的把 Worker 代码
跑一遍：bridge 里 stub 掉全局 ``fetch``，让假上游把收到的请求 body 原样
回显，于是 ``Worker 回给客户端的 body`` 就等于 ``上游实际收到的 body``。
两者一比：

- 相等 → 零 span，零召回，如实反映"它什么都没做"
- 不相等 → 用 ``spans_from_diff`` 反推区间。**这不是为了让负对照拿分**，
  而是因为如果哪天有人往 cf-proxy 里加了脱敏，审计器必须能发现并报出来。
  硬编码"恒 0 span"会让这条检测线失效，那负对照就退化成一个装饰。

顺带记录一个真实风险（写进 capabilities，报告会显示）：模式 B 会把
``Authorization`` 覆盖成 ``Bearer <UPSTREAM_KEY>``。这不是脱敏，是**凭据
替换**——客户端带来的凭据被换掉了，上游收到的是另一把 key。审计器不该
把它算成"遮蔽"，但也不该假装没看见。
"""

from __future__ import annotations

import os
from pathlib import Path

from ..bridge import BridgeError, NodeBridge
from ._spans import spans_from_diff
from .base import Adapter, DetectResult, Span

HERE = Path(__file__).resolve().parent
PKG = HERE.parent
DEFAULT_BRIDGE = PKG / "bridge" / "cf_bridge.mjs"

# 被测 Worker 的位置。与 guard 同理：第三方代码留在原地，不复制进本项目。
# 三级查找，找不到就如实报 SKIP，不把别人机器上的路径写死在源码里：
#   1. 环境变量 REDACT_AUDIT_CF_MODULE（指到任意位置的 Worker 入口）
#   2. 仓库内 samples/passthrough_worker.js（随仓库分发的最小等价 fixture：
#      零密钥、原样转发 body，用来演示"负对照必须拿全零分"这件事）
#   3. 都没有 → None，prepare() 抛 AdapterUnavailable
_ENV_MODULE = "REDACT_AUDIT_CF_MODULE"
_FIXTURE = PKG / "vendor" / "passthrough_worker.js"


def _default_module() -> Path | None:
    env = os.environ.get(_ENV_MODULE, "").strip()
    if env:
        return Path(env)
    if _FIXTURE.exists():
        return _FIXTURE
    return None


DEFAULT_MODULE = _default_module()


class CfProxyAdapter(Adapter):
    """cf-proxy（负对照，预期全零分）。"""

    name = "cf-proxy"
    mode = "reverse"
    version = "cf-proxy"

    # 标记给报告与 compare 用：不参与排名，单独标注。
    is_control = True

    def __init__(
        self,
        module: Path | str | None = None,
        bridge_script: Path | str | None = None,
    ) -> None:
        self.module = Path(module) if module else DEFAULT_MODULE
        self.bridge_script = Path(bridge_script) if bridge_script else DEFAULT_BRIDGE
        self._bridge: NodeBridge | None = None
        self._meta: dict = {}
        self._probes = 0
        self._rewrites = 0

    def prepare(self) -> "CfProxyAdapter":
        if self._bridge is not None:
            return self
        if self.module is None:
            raise FileNotFoundError(
                "cf-proxy module not configured: set REDACT_AUDIT_CF_MODULE to a "
                "Worker entry file, or keep samples/passthrough_worker.js in the repo"
            )
        if not self.module.exists():
            raise FileNotFoundError(f"cf-proxy module not found: {self.module}")
        self._bridge = NodeBridge(
            self.bridge_script,
            worker=self.module,
            module_env="CF_PROXY_MODULE",
        ).start()
        self._meta = self._bridge.info()
        self.version = f"cf-proxy(hasFetch={self._meta.get('hasFetch')})"
        return self

    def teardown(self) -> None:
        if self._bridge is not None:
            self._bridge.close()
            self._bridge = None

    # ── 核心：把"有没有改写"实测出来 ─────────────────────────────
    def _probe(self, text: str) -> dict:
        if self._bridge is None:
            raise RuntimeError("adapter not prepared; call prepare() first")
        self._probes += 1
        return self._bridge.call("probe", text=text)

    def detect(self, text: str, *, session: str | None = None) -> DetectResult:
        try:
            res = self._probe(text)
        except BridgeError as e:
            return DetectResult(text=text, error=f"BridgeError: {e}")
        except Exception as e:  # noqa: BLE001
            return DetectResult(text=text, error=f"{type(e).__name__}: {e}")

        observed = res.get("observed")
        if observed is None:
            return DetectResult(text=text, error="cf-proxy probe returned no body")

        # Worker 的响应 body 与原始 body 相同 → 它没改任何字节。
        # 注意比较的是**塞进去的 payload**（sent）而不是 text：
        # text 会被 json.dumps 转义，直接与 observed 比永远不等。
        sent = res.get("sent")
        if observed == sent:
            return DetectResult(text=text, spans=[])

        # 到这说明 Worker 改写了 body。如实反推区间并交给上游打分——
        # 负对照拿分是"审计器坏了"的信号，不该在这里被抹掉。
        self._rewrites += 1
        spans = spans_from_diff(text, _unwrap(observed, text))
        return DetectResult(text=text, spans=spans)

    def redact(self, text: str, *, session: str | None = None) -> str:
        """返回 Worker 实际发给上游的 body 里那段文本。

        基类默认实现会自己用 ``█`` 覆盖 span —— 但负对照要回答的是
        "上游到底收到什么"，必须用 Worker 的真实输出，不能用审计器的掩码。
        这里从 observed JSON 里把 content 字段取回来；取不到就退回原文
        （透传场景下两者本就相同）。
        """
        try:
            res = self._probe(text)
        except Exception:  # noqa: BLE001 —— 探针失败按"没改"处理并留痕
            return text
        observed = res.get("observed") or ""
        return _unwrap(observed, text)

    def restore(self, text: str, *, session: str | None = None) -> str:
        raise NotImplementedError(
            "cf-proxy 不产生占位符，没有可还原的东西。"
        )

    def capabilities(self) -> dict:
        caps = super().capabilities()
        caps.update({
            "roundtrip": False,
            "streaming": False,     # 纯透传，无 SSE 感知
            "json": False,
            "placeholder_mutation": False,
            "egress": True,         # 它就是"上游前面那一层"，必须测出站
            "is_control": True,
            # 模式 B 会覆盖 Authorization。单独记一项，避免被误读成"脱敏"。
            "credential_substitution": True,
        })
        return caps

    def engine_meta(self) -> dict:
        return dict(self._meta)

    def stats(self) -> dict:
        """审计后可读：探了几次、其中几次发现 body 被改写。"""
        return {"probes": self._probes, "rewrites": self._rewrites}


def _unwrap(observed: str, fallback: str) -> str:
    """从 Worker 输出的 JSON body 里把 content 字段取回来。

    取不到就退回原文。**不做猜测性解析**：负对照一旦开始"智能推断"
    就不负了，它会把自己想看到的答案当成观测结果。
    """
    import json as _json

    try:
        obj = _json.loads(observed)
    except (ValueError, TypeError):
        return fallback
    try:
        content = obj["messages"][0]["content"]
    except (KeyError, IndexError, TypeError):
        return fallback
    return content if isinstance(content, str) else fallback
