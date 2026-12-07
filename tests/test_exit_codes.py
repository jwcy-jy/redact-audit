"""退出码与 CLI 参数接线。

三件事在这里被钉住，都是"数字/行为不骗人"这条线的一部分：

1. **三态退出码**：通过 = 0、不通过 = 1、用法/环境错误 = 2。
   特别地，**"引擎没装"返回 0 而不是 1** —— 它不是测出来有问题，是没测。
   混成一个非零码，CI 上最省事的修法就变成"把依赖装上让 CI 变绿"，
   引擎真正的问题被埋掉。
2. **覆盖率门槛**：崩掉的向量已从 P/R 分母剔除，所以"测得少"必须单独
   判不合格，否则一个只跑成一半的引擎会拿着漂亮的 P/R 排在第一位。
3. **`--json` 也过 scrub**：落盘的 out/*.json 早就脱敏了，stdout 这条路
   以前直出 `as_dict()`，`--json > result.json` 会把明文凭据写进终端、
   CI 日志、以及用户随手贴出去的 gist。
"""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

import pytest

from redact_audit.__main__ import _exit_code
from redact_audit.scorers.detect import COVERAGE_MIN

REPO = Path(__file__).resolve().parent.parent


def _h(**kw) -> dict:
    """一个"全部正常"的 headline，测试只覆盖关心的那一位。"""
    base = {
        "skipped": None,
        "precision": 0.9, "recall": 0.9, "f1": 0.9, "specificity": 0.9,
        "errored": 0, "evaluated": 64, "coverage": 1.0,
        "integrity_pass_rate": 1.0, "integrity_leaked_chars": 0,
        "roundtrip_pass": "8/8", "frag_ok": True, "frag_splits_tested": 303,
        "frag_skips": [], "rehydrate_rate": 1.0,
        "rehydrate_silent_failures": 0,
        "egress_pass": "5/5", "egress_control_ok": True, "egress_leaked_chars": 0,
    }
    base.update(kw)
    return base


# ── 通过 = 0 ────────────────────────────────────────────────────

def test_clean_run_passes() -> None:
    assert _exit_code(_h()) == 0


def test_skipped_engine_is_not_a_failure() -> None:
    """缺依赖 → 跳过 → 0。

    跳过的 headline 里所有分数位都是 None，此时任何"分数"判断都不该执行。
    如果这里返回 1，"引擎没装"和"引擎有缺陷"就分不开了。
    """
    assert _exit_code(_h(skipped="llm-guard 未安装", precision=None,
                         recall=None, f1=None, specificity=None,
                         coverage=None, errored=None, evaluated=None)) == 0


def test_unmeasured_ratio_is_not_a_failure() -> None:
    """分母为 0 → 比率是 None（未定义），不是 0 分。"""
    assert _exit_code(_h(precision=None, recall=None, f1=None,
                         specificity=None)) == 0


# ── 不通过 = 1 ──────────────────────────────────────────────────

@pytest.mark.parametrize("patch", [
    {"integrity_leaked_chars": 12},
    {"frag_ok": False},
    {"rehydrate_silent_failures": 16},
    {"egress_control_ok": False},
    {"egress_leaked_chars": 7},
])
def test_each_hard_failure_returns_1(patch: dict) -> None:
    assert _exit_code(_h(**patch)) == 1


def test_coverage_below_threshold_returns_1() -> None:
    """崩掉太多 → 覆盖率不足 → 不合格。

    这条是"剔除 errored"这个修法的配套：剔除让 P/R 只描述真正测到的部分，
    于是"测得少"不再自动拉低 P/R。少了这道门槛，一个 40% 入参抛异常的引擎
    只要在剩下 60% 上全对，就能拿着 100% 的 P/R 排第一。
    """
    assert _exit_code(_h(coverage=COVERAGE_MIN - 0.01)) == 1


def test_coverage_exactly_at_threshold_passes() -> None:
    """边界取闭区间：恰好达标不算不合格。"""
    assert _exit_code(_h(coverage=COVERAGE_MIN)) == 0


def test_zero_coverage_returns_1() -> None:
    """全崩：coverage=0.0 是"测了但一条都没成"，不是"没测"（后者是 None）。"""
    assert _exit_code(_h(coverage=0.0, errored=64, evaluated=0)) == 1


# ── CLI 层：--vectors 接线 ──────────────────────────────────────

def _run(args: list[str], tmp: Path) -> subprocess.CompletedProcess[bytes]:
    import os
    env = dict(os.environ)
    env["PYTHONPATH"] = str(REPO)
    env["PYTHONIOENCODING"] = "utf-8"
    return subprocess.run(
        [sys.executable, "-m", "redact_audit", *args, "--out", str(tmp)],
        cwd=str(REPO), env=env, capture_output=True, timeout=300,
    )


@pytest.mark.parametrize("mode,expect_evaluated", [
    ("all", 64),
    ("positives", 33),
    ("traps", 31),
])
def test_vectors_filter_changes_denominator(mode: str, expect_evaluated: int,
                                            tmp_path: Path) -> None:
    """`--vectors` 以前声明了却完全没传下去：`--vectors traps` 照样跑全套。

    报告上的数字与用户以为的完全不同，而且不报任何错 —— 这正是本项目
    最反对的那种"看起来测了"。这里按 evaluated 条数钉死三种形态。
    """
    p = _run(["--adapter", "cosy", "--only", "detect", "--quiet",
              "--vectors", mode], tmp_path)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    h = json.loads(p.stdout.decode("utf-8"))
    assert h["evaluated"] == expect_evaluated


def test_unknown_vectors_value_is_usage_error(tmp_path: Path) -> None:
    """不是 all/positives/traps、也不是存在的目录 → 2。

    静默当成 all 是最坏的处理：用户以为只跑了陷阱，实际跑了全套，
    而报告里没有任何一处能看出这个偏差。
    """
    p = _run(["--adapter", "cosy", "--only", "detect", "--quiet",
              "--vectors", "definitely-not-a-dir"], tmp_path)
    assert p.returncode == 2
    assert b"all/positives/traps" in p.stderr


# ── CLI 层：--json 必须脱敏 ─────────────────────────────────────

def test_json_stdout_has_no_plaintext_secret(tmp_path: Path) -> None:
    """`--json > result.json` 不能写出明文凭据。

    取几条确定会出现在 `detect.failures[].missed[]` 里的向量样本
    （cosy 检不出它们），断言 stdout 里找不到原文。落盘路径早就过 scrub 了，
    stdout 这条以前漏着 —— 同一个漏洞的另一半。
    """
    p = _run(["--adapter", "cosy", "--only", "detect", "--json"], tmp_path)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    out = p.stdout.decode("utf-8")

    # 先确认这份 JSON 里**确实**有失败项，否则"找不到明文"是空的
    data = json.loads(out)
    assert data["detect"]["failures"], "cosy 在 detect 上应当有失败项，测试前提不成立"

    from redact_audit.runners.vectors import load_positives
    leaked = [v["secret"] for v in load_positives()
              if len(v["secret"]) >= 12 and v["secret"] in out]
    assert leaked == [], f"--json 输出里仍有明文：{leaked}"


def test_written_report_ends_with_newline(tmp_path: Path) -> None:
    """落盘报告以 \\n 结尾且是 LF。

    没有结尾换行时 git 每次 diff 都显示 "\\ No newline at end of file"，
    下一次追加还会把最后一行和第一行粘在一起。
    """
    p = _run(["--adapter", "cosy", "--only", "detect"], tmp_path)
    assert p.returncode == 0, p.stderr.decode("utf-8", "replace")
    files = list(tmp_path.glob("*.md")) + list(tmp_path.glob("*.json"))
    assert files, "报告没落盘"
    for f in files:
        raw = f.read_bytes()
        assert raw.endswith(b"\n"), f"{f.name} 缺结尾换行"
        assert b"\r\n" not in raw, f"{f.name} 含 CRLF"
