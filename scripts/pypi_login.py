#!/usr/bin/env python3
"""把 TestPyPI token 存进 Windows 凭据管理器，之后排练不再需要手输。

用法：

    python scripts/pypi_login.py            # 交互输入，存进凭据管理器（只做一次）
    python scripts/pypi_login.py --check    # 只检查现在能不能拿到凭据
    python scripts/pypi_login.py --forget   # 删掉已存的条目

为什么用凭据管理器而不是环境变量或文件：

* 环境变量只在当前窗口活着。每开一个新终端都要重新设一次，忘记设的表现是
  "排练跑到一半报缺凭据"，而真正的原因在十分钟前的另一个窗口里。
* 存成 `.pypirc` 或 txt 是明文落盘：会被 `git add -A` 带进提交，会被目录
  备份带走，会在 `Get-ChildItem -Recurse | Select-String` 里现形。
* Windows 凭据管理器按当前用户账户用 DPAPI 加密。换个账户读不到，文件系统
  里也没有一份可复制的明文。这是三者里唯一"存下来但不落盘"的选项。

存的键名不是随便定的：`service` 用 `https://test.pypi.org/legacy/`，这正是
twine 内部 `utils.TEST_REPOSITORY` 的值，也是它调用
`keyring.get_password(system, username)` 时传的 `system`。用同一个键，
twine 就能自己查到凭据，不需要我们把密码塞进环境变量再让它去读。
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys

# 与 twine.utils.TEST_REPOSITORY 保持一致。改这里就等于让 twine 找不到。
KEYRING_SERVICE = "https://test.pypi.org/legacy/"
KEYRING_USER = "__token__"
TOKEN_URL = "https://test.pypi.org/manage/account/token/"


def _keyring():
    """拿到 keyring 模块，拿不到就返回 None（不抛异常，让调用方决定怎么办）。"""
    try:
        import keyring
    except ModuleNotFoundError:
        return None
    return keyring


def _looks_like_prod(token: str) -> bool | None:
    """从 token 里读出它属于哪个站。

    PyPI 的 token 是 macaroon：`pypi-` 前缀 + base64url 编码的二进制，
    里面有一层 caveat 写着签发站点。这不是公开规范，是会变的东西 ——
    所以这里**只用来警告，不用来拦截**。真正的判定永远是"服务端收不收"。
    """
    body = token[5:] if token.startswith("pypi-") else token
    try:
        blob = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except Exception:
        return None
    is_test = b"test.pypi.org" in blob
    is_prod = b"pypi.org" in blob and not is_test
    if is_prod:
        return False   # 明确是正式站的
    if is_test:
        return True    # 明确是 TestPyPI 的
    return None        # 读不出来


def _store(token: str) -> int:
    kr = _keyring()
    if kr is None:
        print("[FAIL] 没有 keyring 模块。装它：python -m pip install keyring", file=sys.stderr)
        return 1

    verdict = _looks_like_prod(token)
    if verdict is False:
        print(
            "[FAIL] 这串 token 里写着 pypi.org —— 它是正式站的，TestPyPI 不认。\n"
            f"       去 {TOKEN_URL} 重新建一个（注意页面标题是 TestPyPI）。",
            file=sys.stderr,
        )
        return 2
    if verdict is None:
        print("!! 读不出这串 token 属于哪个站，继续存。如果上传报 403，多半是拿错了站的。",
              file=sys.stderr)

    kr.set_password(KEYRING_SERVICE, KEYRING_USER, token)

    # 写完立刻读回来比对。写成功 ≠ 读得到：凭据管理器有大小上限，
    # 超长会被截断或静默失败，而 set_password 不报错。
    back = kr.get_password(KEYRING_SERVICE, KEYRING_USER)
    if back != token:
        print("[FAIL] 写进去了但读回来不一致 —— 可能被截断了。"
              f"原始长度 {len(token)}，读回长度 {len(back) if back else 0}",
              file=sys.stderr)
        return 1

    print(f"[OK] 已存入 Windows 凭据管理器")
    print(f"     service  : {KEYRING_SERVICE}")
    print(f"     account  : {KEYRING_USER}")
    print(f"     token    : {token[:9]}…（长度 {len(token)}，已回读校验）")
    print()
    print("     以后直接跑：")
    print("       python scripts/pypi_rehearse.py --version 0.1.1rc1 --upload")
    return 0


def _check() -> int:
    """报告凭据现在从哪来。不打印 token 内容。"""
    env_user = os.environ.get("TWINE_USERNAME")
    env_pass = os.environ.get("TWINE_PASSWORD")
    if env_user and env_pass:
        print(f"[env] TWINE_USERNAME={env_user}  TWINE_PASSWORD=长度 {len(env_pass)}")
        print("      环境变量优先于凭据管理器，这一轮会用环境变量里的。")
        return 0

    kr = _keyring()
    if kr is None:
        print("[none] 没有 keyring 模块，也没有环境变量。")
        return 1

    token = kr.get_password(KEYRING_SERVICE, KEYRING_USER)
    if not token:
        print("[none] 凭据管理器里没有 TestPyPI 条目，环境变量也没设。")
        print(f"       存一次：python scripts/pypi_login.py")
        print(f"       建 token：{TOKEN_URL}")
        return 1

    print(f"[keyring] 已找到，长度 {len(token)}，前缀 {token[:9]}…")
    return 0


def _forget() -> int:
    kr = _keyring()
    if kr is None:
        print("[FAIL] 没有 keyring 模块。", file=sys.stderr)
        return 1
    try:
        kr.delete_password(KEYRING_SERVICE, KEYRING_USER)
    except Exception as e:
        print(f"[none] 没删成，可能本来就没有：{type(e).__name__}")
        return 1
    print("[OK] 已从凭据管理器删除。")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="管理 TestPyPI token 在凭据管理器里的条目")
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="只检查现在能不能拿到凭据")
    g.add_argument("--forget", action="store_true", help="删除已存的条目")
    args = ap.parse_args(argv)

    if args.check:
        return _check()
    if args.forget:
        return _forget()

    print(f"建 token：{TOKEN_URL}")
    print("  · Token name 随便填，如 redact-audit-rehearse")
    print("  · Scope 选 Entire account（包还不存在时选项目级会建不出来）")
    print("  · 建完只显示一次，直接粘下面\n")

    # getpass 不回显，也不进 shell 历史。
    token = getpass.getpass("TestPyPI token（粘贴后回车，不显示）：").strip()
    if not token:
        print("[FAIL] 空输入。", file=sys.stderr)
        return 1
    if not token.startswith("pypi-"):
        print(f"[FAIL] 不像 PyPI token（应以 pypi- 开头，实际 {token[:4]!r}…）。",
              file=sys.stderr)
        return 1
    return _store(token)


if __name__ == "__main__":
    raise SystemExit(main())
