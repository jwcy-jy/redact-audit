"""redact-audit — 脱敏网关横向审计工具。

版本号只有一个来源：``pyproject.toml`` 的 ``[project] version``。

早期这里写死 ``__version__ = '0.1.0'``，于是仓库里存在**两个**版本号来源：
构建产物按 ``pyproject.toml`` 走，而 ``--version`` 按这里的常量走。平时两者
一致所以看不出来，一旦为了 TestPyPI 排练临时改 ``pyproject.toml``，
``--version`` 仍然报旧号 —— 排练脚本的断言会失败，但你很难第一时间想到
是"版本号有两个家"。

现在按运行位置选来源：

* 源码树里（``pyproject.toml`` 在旁边）→ 读 ``pyproject.toml``，永远是最新的
* 装好的 wheel 里（没有 ``pyproject.toml``）→ 读安装元数据

任何一环失败都不抛异常：版本号拿不到不该让整个 CLI 起不来。
"""
from __future__ import annotations

import re
from pathlib import Path

_UNKNOWN = "0+unknown"


def _from_pyproject(pyproject: Path | None = None) -> str | None:
    """源码树：读同级的 pyproject.toml。

    ``pyproject`` 参数只为测试可注入（默认走真实路径）。不给它就没有办法
    用临时文件验证"改版本号 → 读到新号"这条行为。
    """
    candidate = pyproject or Path(__file__).resolve().parent.parent / "pyproject.toml"
    try:
        text = candidate.read_text(encoding="utf-8")
    except OSError:
        return None
    # 只认 [project] 段里的 version，避免撞上 [tool.*] 里的同名键
    start = text.find("[project]")
    if start < 0:
        return None
    nxt = text.find("\n[", start + 1)
    section = text[start:len(text) if nxt < 0 else nxt]
    m = re.search(r'^version\s*=\s*"([^"]+)"', section, re.M)
    return m.group(1) if m else None


def _from_metadata() -> str | None:
    """装好的包：读 dist-info 里的版本。"""
    try:
        from importlib.metadata import PackageNotFoundError, version
    except ImportError:  # pragma: no cover - py<3.8 不会走到
        return None
    try:
        return version("redact-audit")
    except PackageNotFoundError:
        return None


def _detect() -> str:
    return _from_pyproject() or _from_metadata() or _UNKNOWN


__version__ = _detect()

__all__ = ["__version__"]
