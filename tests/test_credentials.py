"""凭据解析：环境变量 → Windows 凭据管理器，两级回退。

这些测试锁的是"排练在动工之前就知道凭据能不能用"这件事。它容易悄悄退化：
只要有人在 `check_credentials()` 前面插一句别的，缺凭据的表现就会从
"0 秒报错"变回"跑完两分钟构建才报错"——而那正是第一版踩过的坑。

真正的 Windows 凭据管理器不碰。测试里 monkeypatch 掉 keyring 的读写，
否则跑一次测试就会在你的凭据库里留下一条假条目。
"""
from __future__ import annotations

import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture()
def R():
    """导入排练脚本（它在 scripts/ 下，不在包里）。"""
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import pypi_rehearse
    finally:
        sys.path.pop(0)
    return pypi_rehearse


@pytest.fixture()
def clean_env(monkeypatch):
    """清掉环境变量，保证每个测试从"什么都没有"开始。"""
    monkeypatch.delenv("TWINE_USERNAME", raising=False)
    monkeypatch.delenv("TWINE_PASSWORD", raising=False)
    return monkeypatch


def _fake_keyring(monkeypatch, *, stored: str | None = None,
                  raises: bool = False):
    """装一个假的 keyring：get_password 返回 stored，或按需抛异常。"""
    import keyring

    def fake_get(service, user):
        if raises:
            raise RuntimeError("DPAPI 解密失败")
        assert service == "https://test.pypi.org/legacy/"
        assert user == "__token__"
        return stored

    monkeypatch.setattr(keyring, "get_password", fake_get)
    return keyring


# ── 第一级：环境变量 ────────────────────────────────────────────
def test_env_vars_take_precedence(R, clean_env):
    """环境变量在场时不查凭据管理器 —— 让临时覆盖成为可能。"""
    clean_env.setenv("TWINE_USERNAME", "__token__")
    clean_env.setenv("TWINE_PASSWORD", "pypi-env-token")

    called = []
    import keyring
    clean_env.setattr(keyring, "get_password",
                      lambda s, u: called.append(1) or "pypi-keyring-token")

    R.check_credentials()
    assert called == [], "环境变量已给足，不该再查凭据管理器"


# ── 第二级：凭据管理器 ──────────────────────────────────────────
def test_falls_back_to_keyring(R, clean_env):
    """环境变量缺席时从凭据管理器取，且**不把密码搬进环境变量**。"""
    _fake_keyring(clean_env, stored="pypi-keyring-token")

    R.check_credentials()

    assert R.os.environ.get("TWINE_USERNAME") == "__token__"
    # 密码不进环境变量：twine 是我们 fork 出去的子进程，环境变量会被继承，
    # 而它自己会去凭据管理器取。少一处泄漏面。
    assert "TWINE_PASSWORD" not in R.os.environ


def test_keyring_token_is_read_from_twine_service_name(R, clean_env):
    """键名必须与 twine 内部一致，否则 twine 上传时自己查不到。"""
    from twine import utils

    assert R.KEYRING_SERVICE == utils.TEST_REPOSITORY, (
        "KEYRING_SERVICE 与 twine.utils.TEST_REPOSITORY 不一致 —— "
        "twine 会用后者查凭据管理器，改了前者它就读不到"
    )
    assert R.KEYRING_USER == "__token__"


# ── 两级都没有 ──────────────────────────────────────────────────
def test_raises_when_nothing_available(R, clean_env):
    """报错必须**指向修法**，而不只是说"缺凭据"。"""
    _fake_keyring(clean_env, stored=None)

    with pytest.raises(R.RehearsalError) as ei:
        R.check_credentials()

    msg = str(ei.value)
    assert "pypi_login.py" in msg, "报错里没给出修复命令"
    assert "test.pypi.org" in msg, "报错里没给出建 token 的地址"


def test_keyring_failure_is_treated_as_absent(R, clean_env):
    """凭据库坏了（DPAPI 解密失败等）等价于"没有"，不能抛栈给用户。"""
    _fake_keyring(clean_env, raises=True)

    assert R._keyring_token() is None
    with pytest.raises(R.RehearsalError):
        R.check_credentials()


# ── token 形态粗筛 ──────────────────────────────────────────────
def test_warns_on_non_pypi_token_shape(R, clean_env, capsys):
    """前缀不对只警告、不拦截 —— 真判定永远是服务端收不收。"""
    clean_env.setenv("TWINE_USERNAME", "__token__")
    clean_env.setenv("TWINE_PASSWORD", "not-a-pypi-token")

    R.check_credentials()   # 不抛
    assert "不像 PyPI token" in capsys.readouterr().err


def test_accepts_pypi_prefixed_token(R, clean_env, capsys):
    clean_env.setenv("TWINE_USERNAME", "__token__")
    # 刻意做成明显合成的形态：只要 pypi- 前缀 + 非 base64 macaroon 结构，
    # 粗筛就应放行。不要写成可解码的真 macaroon 片段。
    clean_env.setenv("TWINE_PASSWORD", "pypi-SYNTHETIC-NOT-A-REAL-TOKEN")

    R.check_credentials()
    assert "不像 PyPI token" not in capsys.readouterr().err


# ── 契约：twine 自己能按同一组键取到密码 ────────────────────────
def test_twine_resolver_finds_password_from_same_keyring_entry(R, clean_env):
    """只设 TWINE_USERNAME、不设 TWINE_PASSWORD 时，twine 必须能自己取到密码。

    这是整个"存一次永久复用"的地基：排练脚本只把用户名放进环境变量，
    密码留在凭据管理器里。如果 twine 的键名约定变了（它确实改过），
    这条会红 —— 而不是等到真正上传时才发现"缺少凭据"。
    """
    from twine import auth, utils

    fake = "pypi-SYNTHETIC-plumbing-check"
    _fake_keyring(clean_env, stored=fake)
    clean_env.setenv("TWINE_USERNAME", R.KEYRING_USER)

    cfg = {"repository": utils.TEST_REPOSITORY}
    r = auth.Resolver(cfg, auth.CredentialInput())

    assert r.system == R.KEYRING_SERVICE, "service 必须与脚本里的常量一致"
    assert r.username == "__token__"
    assert r.password == fake, "twine 没能从凭据管理器取到密码"
