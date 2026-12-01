"""CLI 在非 UTF-8 控制台下不能崩。

Windows 的 stdout 编码来自 locale：英文系统是 cp1252，中文说明文字里的全角
括号 `（` 在那里没有映射，`print` 直接抛 UnicodeEncodeError。用户看到的不是
乱码而是 traceback —— 真实发生在 GitHub Actions 的 windows-latest 上，
ubuntu-latest 全绿，所以只在本机跑测试根本发现不了。

这里用真实子进程 + `PYTHONIOENCODING=cp1252` 复现那个环境。不用 monkeypatch
替 stdout：被替换过的流没有 reconfigure，而崩溃恰恰出在**真实流**上。
"""
from __future__ import annotations

import os
import subprocess
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent


def _run(args: list[str], encoding: str) -> subprocess.CompletedProcess[bytes]:
    env = dict(os.environ)
    env["PYTHONIOENCODING"] = encoding
    # 别让子进程读到用户的 PYTHONPATH / 已装版本，跑的就是这棵树
    env["PYTHONPATH"] = str(REPO)
    return subprocess.run(
        [sys.executable, "-m", "redact_audit", *args],
        cwd=str(REPO),
        env=env,
        capture_output=True,
        timeout=180,
    )


def test_list_survives_cp1252_stdout() -> None:
    """--list 的说明文字含全角括号，cp1252 下不能炸。"""
    p = _run(["--list"], "cp1252")
    assert p.returncode == 0, (
        f"exit={p.returncode}\n"
        f"stderr:\n{p.stderr.decode('utf-8', 'replace')}"
    )
    assert b"Traceback" not in p.stderr
    out = p.stdout.decode("utf-8", "replace")
    assert "cosy" in out and "guard" in out


def test_compare_survives_cp1252_stdout(tmp_path: Path) -> None:
    """--compare 的表格是中文表头，同一条路径也得撑住。"""
    p = _run(["--compare", "--out", str(tmp_path / "out")], "cp1252")
    assert p.returncode == 0, (
        f"exit={p.returncode}\n"
        f"stderr:\n{p.stderr.decode('utf-8', 'replace')}"
    )
    assert b"Traceback" not in p.stderr
    out = p.stdout.decode("utf-8", "replace")
    # 回退到随包基线，说明表格真的渲染出来了
    assert "baseline" in out or "引擎" in out
