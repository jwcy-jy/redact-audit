"""测试公共设施：可选依赖的跳过开关。

`cryptography` 是 `[mitm]` extra 才装的。没有它时，`adapters/mitm/` 整包
在 import 阶段就会炸 —— 而 pytest 的 collection error 会让**整个**测试
套件中断，连不相关的用例都跑不了。

所以 mitm 相关的三个测试文件用 `pytest.importorskip` 挡在模块顶层：
缺依赖 → 这 3 个文件跳过，其余 55 项照常跑。CI 装了 `[mitm]`，它们会真跑。
"""
from __future__ import annotations

import pytest


def require_cryptography():
    """缺 `cryptography` 时跳过调用方的整个模块。

    返回模块对象，供测试直接引用（避免"跳过判断用了一次 import、
    测试里又 import 一次"这种两处不一致的写法）。
    """
    return pytest.importorskip(
        "cryptography",
        reason="需要 cryptography：pip install 'redact-audit[mitm]'",
    )
