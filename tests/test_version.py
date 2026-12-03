"""版本号只有一个来源，且排练脚本真的能改到它。

这两个测试来自一次真实事故：`pyproject.toml` 是 0.1.1rc1，但 `--version`
仍报 0.1.0，因为 `redact_audit/__init__.py` 里另写死了一个 `__version__`。
构建按前者走、CLI 按后者走，两者平时一致所以看不出来 —— 只有做预发布
排练（临时改版本号）时才暴露。

测试分两层：

* `test_version_follows_pyproject` 直接喂临时 pyproject，证明"改文件 → 读到新号"
* `test_cli_version_matches_metadata` 走真实子进程，证明 CLI 那条线也通
"""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

import pytest

from redact_audit import __version__, _from_pyproject

REPO = Path(__file__).resolve().parent.parent


def _pyproject_with(tmp_path: Path, version: str) -> Path:
    """造一个最小 pyproject，只保留 [project] 段（外加一个诱饵段）。"""
    p = tmp_path / "pyproject.toml"
    p.write_text(
        "[build-system]\n"
        'requires = ["setuptools>=68"]\n'
        "\n"
        "[project]\n"
        'name = "redact-audit"\n'
        f'version = "{version}"\n'
        'description = "x"\n'
        "\n"
        "[tool.something]\n"
        'version = "9.9.9"\n',          # 诱饵：不能被当成项目版本
        encoding="utf-8",
    )
    return p


def test_version_follows_pyproject(tmp_path: Path) -> None:
    """改 pyproject 的 version，读出来必须跟着变，且不吃 [tool.*] 里的同名键。"""
    assert _from_pyproject(_pyproject_with(tmp_path, "0.1.1rc1")) == "0.1.1rc1"
    assert _from_pyproject(_pyproject_with(tmp_path, "2.0.0.dev3")) == "2.0.0.dev3"


def test_version_falls_back_when_pyproject_absent(tmp_path: Path) -> None:
    """没有 pyproject 时不能抛异常 —— 装好的 wheel 就是这种情况。"""
    assert _from_pyproject(tmp_path / "nope.toml") is None


def test_version_is_not_hardcoded() -> None:
    """源码树里的 __version__ 必须等于 pyproject 的 version。

    这条是防回退的关键：任何人再把版本号写死成字面量，这里立刻红。
    """
    import re

    text = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    m = re.search(r'^version\s*=\s*"([^"]+)"', text, re.M)
    assert m, "pyproject.toml 里读不到 version"
    assert __version__ == m.group(1), (
        f"__version__={__version__!r} 与 pyproject={m.group(1)!r} 不一致；"
        "版本号只允许有一个来源"
    )


def test_cli_version_matches_metadata() -> None:
    """真实子进程跑 --version，输出里的版本必须和 __version__ 一致。"""
    proc = subprocess.run(
        [sys.executable, "-m", "redact_audit", "--version"],
        cwd=str(REPO), capture_output=True, text=True,
        encoding="utf-8", errors="replace", timeout=120,
    )
    assert proc.returncode == 0, proc.stderr
    assert __version__ in proc.stdout, (
        f"--version 输出 {proc.stdout.strip()!r} 里没有 {__version__!r}"
    )


def test_rehearsal_script_patches_and_restores() -> None:
    """排练脚本的改/还原必须是逐字节可逆的。

    直接调用脚本里的函数，不跑完整构建（那要几十秒）。

    这里**不写死当前版本号**：原来的写法把 ``0.1.0`` 当成字面量，于是每次
    bump 版本都要回来改测试 —— 而改测试的人往往会顺手把断言改成新号，
    测试就从"验证可逆性"退化成"验证我刚改的那个号"。真实版本从 pyproject
    读，改回去时用它，升级版本号就不用动这个文件。
    """
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        from pypi_rehearse import is_prerelease, set_version
    finally:
        sys.path.pop(0)

    original = (REPO / "pyproject.toml").read_text(encoding="utf-8")
    real = _from_pyproject()
    assert real, "读不到仓库当前版本号，后面没法验证还原"

    patched = set_version(original, "9.9.9rc1")
    assert 'version = "9.9.9rc1"' in patched
    assert f'version = "{real}"' not in patched, "旧版本号没被替换掉"
    # 再改回去必须与原文逐字节相同
    assert set_version(patched, real) == original

    assert is_prerelease("0.1.1rc1") is True
    assert is_prerelease("0.1.1.dev1") is True
    assert is_prerelease("0.1.1") is False


@pytest.mark.parametrize("bad", ["0.1.1", "1.0.0"])
def test_rehearsal_rejects_plain_versions(bad: str) -> None:
    """正式版号必须被守卫拒绝 —— 否则会把号浪费在 TestPyPI 上。"""
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        from pypi_rehearse import RehearsalError, rehearse
    finally:
        sys.path.pop(0)

    with pytest.raises(RehearsalError, match="正式版号"):
        rehearse(bad, upload=False, allow_plain=False)
