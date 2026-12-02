"""`install_from_testpypi` 的重试：不联网，只验"什么时候该重试、什么时候该放弃"。

来自一次真实的排练失败。上传成功后立刻从 TestPyPI 装，pip 报

    ERROR: Could not find a version that satisfies the requirement
    redact-audit==0.1.1rc4 (from versions: 0.1.0, 0.1.1rc1, 0.1.1rc2, 0.1.1rc3)

第一反应是"pip 的 HTTP 缓存"，加了 `--no-cache-dir` 之后成功。但紧接着做的
对照实验（**不加**该参数）也成功 —— 说明起作用的是"时间又过去了"，不是那个
参数。真正的结论是：从外部预测索引状态不可靠，只能把重试放在 pip 自己身上。

这些测试锁住三件事：
1. 第一次就成功时不重试（不浪费 10 秒）；
2. 中途成功时重试，且失败次数正确；
3. 跑满次数仍失败时，报错里带版本号、项目主页链接和最后一次的原始错误。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture
def R():
    """导入排练脚本，用完把 scripts/ 从 sys.path 摘掉。"""
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import pypi_rehearse
    finally:
        sys.path.pop(0)
    return pypi_rehearse


@pytest.fixture
def no_sleep(monkeypatch, R):
    """把等待换成记账，测试不该真的睡 10 秒。"""
    slept: list[float] = []
    monkeypatch.setattr(R.time, "sleep", lambda s: slept.append(s))
    return slept


def test_succeeds_first_time_without_retry(R, no_sleep, monkeypatch) -> None:
    calls: list[list[str]] = []

    def fake_run(cmd, **kw):
        calls.append(cmd)
        return None

    monkeypatch.setattr(R, "run", fake_run)
    R.install_from_testpypi(Path("python.exe"), "0.1.1rc5")

    assert len(calls) == 1
    assert no_sleep == [], "第一次就成功时不该有任何等待"
    assert "redact-audit==0.1.1rc5" in calls[0]


def test_retries_until_it_succeeds(R, no_sleep, monkeypatch) -> None:
    """前两次 pip 看不到新版本，第三次才装上 —— 这正是索引传播延迟的形状。"""
    state = {"n": 0}

    def fake_run(cmd, **kw):
        state["n"] += 1
        if state["n"] < 3:
            raise R.RehearsalError("命令失败（rc=1）：pip install ...")
        return None

    monkeypatch.setattr(R, "run", fake_run)
    R.install_from_testpypi(Path("python.exe"), "0.1.1rc5", attempts=5, interval=10)

    assert state["n"] == 3
    assert no_sleep == [10, 10], "两次失败之间各等一次"


def test_gives_up_with_actionable_message(R, no_sleep, monkeypatch) -> None:
    """跑满次数仍失败 —— 报错必须能让人立刻知道下一步查什么。"""

    def always_fail(cmd, **kw):
        raise R.RehearsalError("命令失败（rc=1）：pip install ...")

    monkeypatch.setattr(R, "run", always_fail)

    with pytest.raises(R.RehearsalError) as exc:
        R.install_from_testpypi(Path("python.exe"), "9.9.9rc9", attempts=2, interval=1)

    msg = str(exc.value)
    assert "9.9.9rc9" in msg, "要带上版本号，否则不知道是哪个号装不上"
    assert "test.pypi.org/project/redact-audit/9.9.9rc9/" in msg, (
        "要给出项目主页，让人能一眼确认上传到底成没成"
    )
    assert "最后一次错误" in msg, "要把 pip 的原始报错留下来，别只留一句自定义文案"
    assert no_sleep == [1], "attempts=2 时只该在两次之间等一次"


def test_no_cache_dir_is_always_passed(R, no_sleep, monkeypatch) -> None:
    """`--no-cache-dir` 与"索引延迟"无关，但它保证排练装的是干净环境。

    这条锁住意图：后来的人看到上面那段注释，别顺手把它删了以为是"没用的
    缓存开关"—— 排练的意义就在于不复用上一次的 wheel 缓存。
    """
    calls: list[list[str]] = []
    monkeypatch.setattr(R, "run", lambda cmd, **kw: calls.append(cmd))
    R.install_from_testpypi(Path("python.exe"), "0.1.1rc5")

    assert "--no-cache-dir" in calls[0]
    assert "--extra-index-url" in calls[0], "TestPyPI 不镜像构建依赖，必须回退到 PyPI"
