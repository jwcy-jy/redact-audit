"""`scripts/pypi_login.py` 的索引选择。

这个脚本原来只能存 TestPyPI token（service 写死）。发正式版时才发现它存不了
PyPI 的 token —— 而那时已经在跑发布流程了。这里锁三件事：

* 默认值仍是 `testpypi`（老用法不变）
* `--index` 对 `--check` / `--forget` 同样生效，不是只对存 token 生效
* 两个 service 字符串与 twine 内部的常量逐字一致（否则 twine 查不到）

不碰真的凭据管理器：所有 keyring 调用都 monkeypatch 掉。
"""
from __future__ import annotations

import base64
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent


@pytest.fixture()
def L():
    """导入登录脚本（它在 scripts/ 下，不在包里）。"""
    sys.path.insert(0, str(REPO / "scripts"))
    try:
        import pypi_login
    finally:
        sys.path.pop(0)
    return pypi_login


# ── 键名契约 ────────────────────────────────────────────────────
def test_services_match_twine_repository_constants(L) -> None:
    """service 必须与 twine 内部的仓库 URL 一致，否则 twine 自己查不到。

    不在这里抄字符串做比较 —— 抄一遍只能证明"两份手抄一致"，
    twine 升级改了常量这边照样绿。
    """
    from twine import utils

    assert L.SERVICES["testpypi"] == utils.TEST_REPOSITORY
    assert L.SERVICES["pypi"] == utils.DEFAULT_REPOSITORY
    assert L.KEYRING_USER == "__token__"


def test_token_urls_point_at_the_right_site(L) -> None:
    """建 token 的链接不能指错站 —— 指错的话人会建错 token 再被拒一次。"""
    assert "test.pypi.org" in L.TOKEN_URLS["testpypi"]
    assert "test." not in L.TOKEN_URLS["pypi"]
    assert "pypi.org" in L.TOKEN_URLS["pypi"]


# ── 参数解析 ────────────────────────────────────────────────────
def test_index_defaults_to_testpypi(L) -> None:
    """不带 --index 时行为与改版前完全一致。"""
    args = L._build_parser().parse_args([])
    assert args.index == "testpypi"
    assert args.check is False
    assert args.forget is False


def test_index_accepts_pypi(L) -> None:
    assert L._build_parser().parse_args(["--index", "pypi"]).index == "pypi"


def test_index_combines_with_check_and_forget(L) -> None:
    """--index 不是只能配存 token 用；检查/删除也要能指定站。"""
    assert L._build_parser().parse_args(["--index", "pypi", "--check"]).check is True
    assert L._build_parser().parse_args(["--index", "pypi", "--forget"]).forget is True


def test_index_rejects_unknown_site(L) -> None:
    """拼错站点名必须当场报错，不能静默回退到默认值。"""
    with pytest.raises(SystemExit):
        L._build_parser().parse_args(["--index", "prod"])


# ── main() 必须把 index 透传下去 ────────────────────────────────
def test_main_passes_index_to_check(L, monkeypatch) -> None:
    """`--index pypi --check` 必须查正式站。

    解析器单测证明不了这件事：`main()` 里写成 `return _check()`（漏传参）
    时解析器照样正确，而 `--index pypi --check` 会静默去查 TestPyPI，
    报"已找到"—— 你以为是正式站有凭据了。
    """
    seen: list[str] = []
    monkeypatch.setattr(L, "_check", lambda index=L.DEFAULT_INDEX: seen.append(index) or 0)

    assert L.main(["--index", "pypi", "--check"]) == 0
    assert seen == ["pypi"]


def test_main_passes_index_to_forget(L, monkeypatch) -> None:
    """`--forget` 同理：删错站的条目比查错站更疼（正式站凭据被删了）。"""
    seen: list[str] = []
    monkeypatch.setattr(L, "_forget", lambda index=L.DEFAULT_INDEX: seen.append(index) or 0)

    assert L.main(["--index", "pypi", "--forget"]) == 0
    assert seen == ["pypi"]


def test_main_defaults_to_testpypi_everywhere(L, monkeypatch) -> None:
    """不带 --index 时，三个分支都必须落到 testpypi。"""
    seen: list[str] = []
    monkeypatch.setattr(L, "_check", lambda index="?": seen.append(index) or 0)
    monkeypatch.setattr(L, "_forget", lambda index="?": seen.append(index) or 0)

    L.main(["--check"])
    L.main(["--forget"])
    assert seen == ["testpypi", "testpypi"]


# ── token 归属粗筛 ──────────────────────────────────────────────
def _fake_macaroon(caveat: str) -> str:
    """造一个只有 caveat 明文的合成 token（不是真 macaroon，解码也不完整）。

    运行时用 base64 生成，仓库里不留任何形似真凭据的字面量。
    """
    blob = base64.urlsafe_b64encode(caveat.encode()).decode().rstrip("=")
    return "pypi-" + blob


def test_token_site_detects_testpypi(L) -> None:
    assert L._token_site(_fake_macaroon("caveat: test.pypi.org")) == "testpypi"


def test_token_site_detects_prod_pypi(L) -> None:
    assert L._token_site(_fake_macaroon("caveat: pypi.org")) == "pypi"


def test_token_site_prefers_test_over_prod(L) -> None:
    """TestPyPI 的 caveat 里也含 "pypi.org" 子串 —— 判定顺序错了会把测试站的当成正式站。"""
    assert L._token_site(_fake_macaroon("test.pypi.org then pypi.org")) == "testpypi"


def test_token_site_returns_none_when_unreadable(L) -> None:
    """读不出来就返回 None（只警告不拦截），不能瞎猜一个站。"""
    assert L._token_site("pypi-%%%not-base64%%%") is None


# ── 存错站要被拦住 ──────────────────────────────────────────────
def test_store_rejects_token_from_the_other_site(L, monkeypatch, capsys) -> None:
    """把正式站 token 往 TestPyPI 里存必须拦下，且不写进凭据管理器。"""
    written = []
    import keyring
    monkeypatch.setattr(keyring, "set_password", lambda s, u, t: written.append((s, u, t)))

    rc = L._store(_fake_macaroon("caveat: pypi.org"), "testpypi")

    assert rc == 2, "站点不符应返回 2，不是 1（1 是环境问题，2 是拿错了东西）"
    assert written == [], "判定不符时不该写进凭据管理器"
    assert "TestPyPI" in capsys.readouterr().err


def test_store_accepts_matching_site(L, monkeypatch) -> None:
    """站对得上就正常写入，并回读校验。"""
    token = _fake_macaroon("caveat: pypi.org")
    store: dict[tuple[str, str], str] = {}

    import keyring
    monkeypatch.setattr(keyring, "set_password",
                        lambda s, u, t: store.__setitem__((s, u), t))
    monkeypatch.setattr(keyring, "get_password",
                        lambda s, u: store.get((s, u)))

    rc = L._store(token, "pypi")

    assert rc == 0
    assert store[("https://upload.pypi.org/legacy/", "__token__")] == token


def test_store_writes_to_the_selected_service(L, monkeypatch) -> None:
    """选 testpypi 时不能写到正式站的键上去 —— 那会让 twine 拿错凭据。"""
    token = _fake_macaroon("caveat: test.pypi.org")
    store: dict[tuple[str, str], str] = {}

    import keyring
    monkeypatch.setattr(keyring, "set_password",
                        lambda s, u, t: store.__setitem__((s, u), t))
    monkeypatch.setattr(keyring, "get_password",
                        lambda s, u: store.get((s, u)))

    assert L._store(token, "testpypi") == 0
    assert list(store) == [("https://test.pypi.org/legacy/", "__token__")]


# ── 读写删都必须落在所选索引的键上 ────────────────────────────────
# 下面三条是一组：_store / _check / _forget 三个入口都要跟着 --index 走。
# 只测其中一个方向（比如只测 testpypi）会漏掉"写死某个站"的变异 ——
# 写死 testpypi 时 testpypi 方向照样绿，只有 pypi 方向才炸。
def test_check_reads_from_the_selected_service(L, monkeypatch, capsys) -> None:
    """`--index pypi --check` 必须去查正式站的键，不能去查 TestPyPI 的。"""
    asked: list[tuple[str, str]] = []

    import keyring
    monkeypatch.delenv("TWINE_USERNAME", raising=False)
    monkeypatch.delenv("TWINE_PASSWORD", raising=False)
    monkeypatch.setattr(keyring, "get_password",
                        lambda s, u: asked.append((s, u)) or "pypi-fake")

    assert L._check("pypi") == 0
    assert L._check("testpypi") == 0
    assert asked == [
        ("https://upload.pypi.org/legacy/", "__token__"),
        ("https://test.pypi.org/legacy/", "__token__"),
    ]
    err = capsys.readouterr().out
    assert "PyPI 已找到" in err
    assert "TestPyPI 已找到" in err


def test_forget_deletes_from_the_selected_service(L, monkeypatch) -> None:
    """`--index pypi --forget` 删的必须是正式站那条，删错等于没删还骗人。"""
    deleted: list[tuple[str, str]] = []

    import keyring
    monkeypatch.setattr(keyring, "delete_password",
                        lambda s, u: deleted.append((s, u)))

    assert L._forget("pypi") == 0
    assert L._forget("testpypi") == 0
    assert deleted == [
        ("https://upload.pypi.org/legacy/", "__token__"),
        ("https://test.pypi.org/legacy/", "__token__"),
    ]


def test_check_without_credential_points_at_the_right_site(L, monkeypatch, capsys) -> None:
    """没存凭据时的提示必须给出对应索引的修复命令与建 token 页面。"""
    import keyring
    monkeypatch.delenv("TWINE_USERNAME", raising=False)
    monkeypatch.delenv("TWINE_PASSWORD", raising=False)
    monkeypatch.setattr(keyring, "get_password", lambda s, u: None)

    assert L._check("pypi") == 1
    out = capsys.readouterr().out
    assert "https://upload.pypi.org/legacy/" in out
    assert "pypi_login.py --index pypi" in out
    assert "https://pypi.org/manage/account/token/" in out


# 环境变量那一支也要查站点。twine 不分站，`TWINE_PASSWORD` 是全局的：
# 窗口里留着 TestPyPI 的 token 时，`--index pypi --check` 若照样报"能用"，
# 人就放心地去发正式版了，然后在 upload 那一步吃 403。


def test_check_rejects_env_token_from_the_other_site(L, monkeypatch, capsys) -> None:
    """环境变量里是 TestPyPI 的 token，就别替正式站背书。"""
    import keyring
    monkeypatch.setenv("TWINE_USERNAME", "__token__")
    monkeypatch.setenv("TWINE_PASSWORD", _fake_macaroon("caveat: test.pypi.org"))
    # 凭据库里就算有对的，也不该被拿来掩盖环境变量是错的这件事
    monkeypatch.setattr(keyring, "get_password", lambda s, u: "pypi-good")

    assert L._check("pypi") == 2
    err = capsys.readouterr().err
    assert "TestPyPI 签发的" in err
    assert "PyPI" in err


def test_check_accepts_env_token_for_the_right_site(L, monkeypatch, capsys) -> None:
    """站点对得上就正常放行，别把对的环境变量也拦了。"""
    import keyring
    monkeypatch.setenv("TWINE_USERNAME", "__token__")
    monkeypatch.setenv("TWINE_PASSWORD", _fake_macaroon("caveat: pypi.org"))
    monkeypatch.setattr(keyring, "get_password", lambda s, u: None)

    assert L._check("pypi") == 0
    out = capsys.readouterr().out
    assert "[env]" in out
    assert "环境变量优先" in out


def test_check_does_not_consult_keyring_when_env_is_set(L, monkeypatch) -> None:
    """环境变量在就先用它 —— 查凭据库会让人误以为"存了就能覆盖环境变量"。"""
    import keyring
    asked: list[str] = []
    monkeypatch.setenv("TWINE_USERNAME", "__token__")
    monkeypatch.setenv("TWINE_PASSWORD", _fake_macaroon("caveat: pypi.org"))
    monkeypatch.setattr(keyring, "get_password", lambda s, u: asked.append(s))

    assert L._check("pypi") == 0
    assert asked == []
