"""适配器注册表。

新增引擎时只改这里：加一个 ``_SPECS`` 条目 + 在 ``_FACTORIES`` 里登记工厂。
runner / scorer / report 全部只依赖 ``Adapter`` 抽象，不需要改动。

三条设计约束，都是踩过坑才定下来的：

1. **缺依赖是 SKIP，不是 FAIL。** 八个引擎里有五个要装外部包（presidio 要
   spacy 模型、llm-guard 要 torch、mitmproxy 要整包）。如果 ``make_adapter``
   让 ``ImportError`` 直接冒出去，``compare`` 会在这里整段崩掉，一行结果都
   拿不到；如果退而记成"引擎跑挂了"，报告里会出现一排 0 分——那是在把
   "我没装" 说成 "它不行"。所以统一抛 ``AdapterUnavailable``，带上补装提示。
2. **负对照必须能被识别。** ``cf-proxy`` 是确定不脱敏的网关，它的作用是
   验证审计器自身：给它打非零分就说明审计器在骗自己。因此它带
   ``is_control=True``，报告与 compare 里单独标注、不参与排名。
3. **同一引擎可以有多个配置行。** ``guard`` 与 ``guard-all`` 是同一份代码、
   不同的规则开关。把"默认配置"和"全开配置"并排放，才能把"能力不足"与
   "默认没开"分开——这两件事在单行报告里长得一模一样。
"""
from __future__ import annotations

from .base import Adapter, DetectResult, EngineError, Span

__all__ = [
    "Adapter", "DetectResult", "EngineError", "Span",
    "AdapterUnavailable", "available_adapters", "make_adapter",
    "adapter_is_control", "unavailable",
]


class AdapterUnavailable(RuntimeError):
    """依赖没装 / 被测模块找不到。

    与 ``EngineError`` 的区别：``EngineError`` 是"引擎跑了但崩了"（算失败），
    ``AdapterUnavailable`` 是"根本没能开始跑"（算跳过）。混为一谈会让报告
    里出现一排假 0 分。
    """

    def __init__(self, name: str, hint: str, *, cause: str = "") -> None:
        self.name = name
        self.hint = hint
        self.cause = cause
        msg = f"{name} 不可用：{hint}"
        if cause:
            msg += f"（{cause}）"
        super().__init__(msg)


# 名字 → (一行说明, 是否负对照)
_SPECS: dict[str, tuple[str, bool]] = {
    "cosy": ("CosyRedactGateway（offline，Cloudflare Worker，可纯离线测）", False),
    "mitm": ("MITM 网关（真实 TLS 链路，可测上游实际收到的字节）", False),
    "guard": ("dsh-redact-guard（13/17 规则默认开启，无还原）", False),
    "guard-all": ("dsh-redact-guard 全 17 条规则（对照行，看配置差异）", False),
    "presidio": ("Microsoft Presidio（仅 pattern 类识别器，无 spaCy 模型）", False),
    "detect-secrets": ("Yelp detect-secrets（扫描器语义，粒度粗、误报多）", False),
    "scrubadub": ("scrubadub（原生 beg/end 区间，检测面窄）", False),
    "llm-guard": ("LLM Guard Anonymize（只给 sanitized 文本，需 torch）", False),
    "mitmproxy": ("mitmproxy addon（真实代理链路，需 mitmproxy）", False),
    "cf-proxy": ("cf-proxy 纯透传网关（**负对照**，预期全零分）", True),
}


def available_adapters() -> dict[str, str]:
    """名字 → 一行说明。保持旧签名（返回 dict[str, str]）。"""
    return {k: v[0] for k, v in _SPECS.items()}


def adapter_is_control(name: str) -> bool:
    return _SPECS.get(name.lower().strip(), ("", False))[1]


def _factory(name: str):
    """惰性 import：没装 presidio 不该导致连 cosy 都跑不了。

    这也是为什么这里不写成模块顶部的 import —— 八个引擎的依赖加起来
    好几 GB，全在 import 时加载会让 ``--list`` 慢到不可用。
    """
    key = name.lower().strip()

    if key == "cosy":
        from .cosy import CosyAdapter
        return CosyAdapter
    if key == "mitm":
        from .mitm_adapter import MitmAdapter
        return MitmAdapter
    if key == "guard":
        from .guard import GuardAdapter
        return GuardAdapter
    if key == "guard-all":
        from .guard import GuardAllAdapter
        return GuardAllAdapter
    if key == "cf-proxy":
        from .cfproxy import CfProxyAdapter
        return CfProxyAdapter
    if key == "presidio":
        from .presidio import PresidioAdapter
        return PresidioAdapter
    if key == "detect-secrets":
        from .detect_secrets import DetectSecretsAdapter
        return DetectSecretsAdapter
    if key == "scrubadub":
        from .scrubadub_adapter import ScrubadubAdapter
        return ScrubadubAdapter
    if key == "llm-guard":
        from .llm_guard import LlmGuardAdapter
        return LlmGuardAdapter
    if key == "mitmproxy":
        from .mitmproxy_adapter import MitmproxyAdapter
        return MitmproxyAdapter
    return None


def make_adapter(name: str, **kwargs) -> Adapter:
    key = name.lower().strip()
    cls = _factory(key)
    if cls is None:
        raise KeyError(
            f"unknown adapter {name!r}; available: {', '.join(available_adapters())}"
        )
    try:
        return cls(**kwargs)
    except ImportError as e:
        raise AdapterUnavailable(
            key,
            _hint_for(key),
            cause=f"ImportError: {e}",
        ) from e
    except FileNotFoundError as e:
        # guard / cf-proxy 的被测模块不在包内（它们是**被审计的第三方代码**，
        # 复制进来就分不清"我改过的版本"和"原版"了）。路径由环境变量或
        # 仓库内 vendor/ samples/ 的约定位置给出，找不到时走这里。
        raise AdapterUnavailable(
            key,
            _hint_for(key),
            cause=f"FileNotFoundError: {e}",
        ) from e


_HINTS = {
    "cosy": "需要 Node 可执行；redact_audit/vendor/cosy_worker.js 随包分发",
    "mitm": "需要 cryptography（pip install cryptography）",
    "guard": "需要 Node + 环境变量 REDACT_AUDIT_GUARD_MODULE 指向 dsh-redact-guard/lib/redactor.js",
    "guard-all": "需要 Node + 环境变量 REDACT_AUDIT_GUARD_MODULE 指向 dsh-redact-guard/lib/redactor.js",
    "cf-proxy": "需要 Node + 仓库内 samples/passthrough_worker.js（或用 REDACT_AUDIT_CF_MODULE 指定）",
    "presidio": "pip install presidio-analyzer presidio-anonymizer（spaCy 模型不下载，见 _presidio_nlp.py）",
    "detect-secrets": "pip install detect-secrets",
    "scrubadub": "pip install scrubadub",
    "llm-guard": "pip install llm-guard（拉 torch，约 2GB；未装时该行记为跳过）",
    "mitmproxy": "pip install mitmproxy",
}


def _hint_for(name: str) -> str:
    return _HINTS.get(name, "检查依赖与路径")


def unavailable(name: str, *, cause: str = "") -> AdapterUnavailable:
    """把**任意阶段**的依赖缺失统一转成 SKIP。

    为什么需要这个而不是只靠 ``make_adapter`` 里的 try：不少适配器是在
    ``prepare()`` 里才 import 重依赖的（llm-guard 要 torch、mitmproxy 要整包）。
    构造能成功、prepare 才炸 —— 只捕构造阶段的话，这些引擎会带着
    ``ModuleNotFoundError`` 一路冒到 CLI，整轮审计直接中止，一行结果都拿不到。
    """
    key = name.lower().strip()
    return AdapterUnavailable(key, _hint_for(key), cause=cause)


# ── 向后兼容的惰性再导出（PEP 562）─────────────────────────────
# `from redact_audit.adapters import CosyAdapter` 这类旧写法必须继续可用：
# tests/test_regression.py:15 就依赖它。但**不能在模块顶部 import**——
# 那样 `--list` 会连带加载 cryptography 等重依赖，而列个清单不该付这个代价。
# 模块级 __getattr__ 正好满足两者：名字被访问时才真的去 import。
_LAZY_EXPORTS = {
    "CosyAdapter": (".cosy", "CosyAdapter"),
    "MitmAdapter": (".mitm_adapter", "MitmAdapter"),
    "GuardAdapter": (".guard", "GuardAdapter"),
    "GuardAllAdapter": (".guard", "GuardAllAdapter"),
    "CfProxyAdapter": (".cfproxy", "CfProxyAdapter"),
    "PresidioAdapter": (".presidio", "PresidioAdapter"),
    "DetectSecretsAdapter": (".detect_secrets", "DetectSecretsAdapter"),
    "ScrubadubAdapter": (".scrubadub_adapter", "ScrubadubAdapter"),
    "LlmGuardAdapter": (".llm_guard", "LlmGuardAdapter"),
    "MitmproxyAdapter": (".mitmproxy_adapter", "MitmproxyAdapter"),
}


def __getattr__(name: str):
    target = _LAZY_EXPORTS.get(name)
    if target is None:
        raise AttributeError(f"module {__name__!r} has no attribute {name!r}")
    from importlib import import_module

    mod_name, attr = target
    return getattr(import_module(mod_name, __name__), attr)


def __dir__() -> list[str]:
    return sorted(list(globals()) + list(_LAZY_EXPORTS))
