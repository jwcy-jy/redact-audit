"""guard 适配器的引擎版本溯源。

背景：`GuardAdapter.version` 长期只写 `"dsh-redact-guard rules=17/enabled=13"`，
没有版本号。于是基线 JSON 无法自证是哪个 guard 版本跑出来的 —— 判断
"引擎升级后旧基线还能不能比"只能靠人肉 `git diff`，换台机器就复现不出来。

这三个用例锁住 `read_package_version()` 的三条降级路径。它们不启动 Node、
不依赖 dsh-redact-guard 仓库，纯文件系统行为，任何环境都跑。
"""
from __future__ import annotations

import json

from redact_audit.adapters.guard import read_package_version


def _make_tree(root, pkg_json: str | None):
    """造一个 npm 包目录树：<root>/lib/redactor.js + 可选 <root>/package.json。"""
    lib = root / "lib"
    lib.mkdir(parents=True)
    module = lib / "redactor.js"
    module.write_text("export const RULES = [];\n", encoding="utf-8")
    if pkg_json is not None:
        (root / "package.json").write_text(pkg_json, encoding="utf-8")
    return module


def test_reads_version_from_package_json(tmp_path):
    module = _make_tree(tmp_path / "pkg", json.dumps({"name": "dsh-redact-guard", "version": "0.1.2"}))
    assert read_package_version(module) == "0.1.2"


def test_missing_package_json_is_unknown_not_error(tmp_path):
    # 被测模块被单独拷出来（没有 package.json）——这是真实用法之一。
    module = _make_tree(tmp_path / "bare", None)
    assert read_package_version(module) == "unknown"


def test_broken_package_json_is_unknown_not_error(tmp_path):
    module = _make_tree(tmp_path / "broken", "{ not json at all")
    assert read_package_version(module) == "unknown"


def test_none_module_is_unknown():
    # prepare() 之前 module 可能是 None（REDACT_AUDIT_GUARD_MODULE 未设且无 vendored）。
    assert read_package_version(None) == "unknown"
