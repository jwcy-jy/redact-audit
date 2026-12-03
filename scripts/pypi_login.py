#!/usr/bin/env python3
"""把 PyPI / TestPyPI token 存进 Windows 凭据管理器，之后发布不再需要手输。

用法：

    python scripts/pypi_login.py                 # 存 TestPyPI token（默认）
    python scripts/pypi_login.py --index pypi    # 存正式站 PyPI token
    python scripts/pypi_login.py --check         # 只检查现在能不能拿到凭据
    python scripts/pypi_login.py --forget        # 删掉已存的条目

`--index` 对 `--check` / `--forget` 同样生效。默认值保持 `testpypi`，所以
老用法（不带参数）行为不变。

为什么用凭据管理器而不是环境变量或文件：

* 环境变量只在当前窗口活着。每开一个新终端都要重新设一次，忘记设的表现是
  "排练跑到一半报缺凭据"，而真正的原因在十分钟前的另一个窗口里。
* 存成 `.pypirc` 或 txt 是明文落盘：会被 `git add -A` 带进提交，会被目录
  备份带走，会在 `Get-ChildItem -Recurse | Select-String` 里现形。
* Windows 凭据管理器按当前用户账户用 DPAPI 加密。换个账户读不到，文件系统
  里也没有一份可复制的明文。这是三者里唯一"存下来但不落盘"的选项。

存的键名不是随便定的：`service` 用 twine 内部的仓库 URL —— TestPyPI 是
`twine.utils.TEST_REPOSITORY`，正式站是 `twine.utils.DEFAULT_REPOSITORY` ——
`account` 统一用 `__token__`。用同一组键，twine 上传时能自己查到凭据，
我们就不用把 token 塞进环境变量再让它去读。
"""
from __future__ import annotations

import argparse
import base64
import getpass
import os
import sys

# 索引名 → twine 内部使用的仓库 URL（也就是 keyring 的 service）。
# 这两个值必须与 twine.utils 里的常量逐字一致，改这里就等于让 twine 找不到。
# 测试用 twine 自己的常量做断言（见 tests/test_credentials.py），
# 不是在这里再抄一遍字符串 —— 抄一遍就只能证明"两份手抄一致"。
SERVICES = {
    "testpypi": "https://test.pypi.org/legacy/",
    "pypi": "https://upload.pypi.org/legacy/",
}

# 索引名 → 建 token 的页面
TOKEN_URLS = {
    "testpypi": "https://test.pypi.org/manage/account/token/",
    "pypi": "https://pypi.org/manage/account/token/",
}

# 索引名 → 打印给人看的名字
LABELS = {
    "testpypi": "TestPyPI",
    "pypi": "PyPI",
}

INDEXES = tuple(SERVICES)
DEFAULT_INDEX = "testpypi"
KEYRING_USER = "__token__"


def _keyring():
    """拿到 keyring 模块，拿不到就返回 None（不抛异常，让调用方决定怎么办）。"""
    try:
        import keyring
    except ModuleNotFoundError:
        return None
    return keyring


def _token_site(token: str) -> str | None:
    """从 token 里读出它属于哪个站：`'testpypi'` / `'pypi'` / `None`（读不出）。

    PyPI 的 token 是 macaroon：`pypi-` 前缀 + base64url 编码的二进制，
    里面有一层 caveat 写着签发站点。这不是公开规范，是会变的东西 ——
    所以这里**只用来警告，不用来拦截**。真正的判定永远是"服务端收不收"。
    """
    body = token[5:] if token.startswith("pypi-") else token
    try:
        blob = base64.urlsafe_b64decode(body + "=" * (-len(body) % 4))
    except Exception:
        return None
    # 先判 test：TestPyPI 的 caveat 里也含 "pypi.org" 这个子串
    if b"test.pypi.org" in blob:
        return "testpypi"
    if b"pypi.org" in blob:
        return "pypi"
    return None


def _store(token: str, index: str = DEFAULT_INDEX) -> int:
    kr = _keyring()
    if kr is None:
        print("[FAIL] 没有 keyring 模块。装它：python -m pip install keyring", file=sys.stderr)
        return 1

    service = SERVICES[index]
    token_url = TOKEN_URLS[index]

    site = _token_site(token)
    if site is not None and site != index:
        print(
            f"[FAIL] 这串 token 是 {LABELS[site]} 签发的，但你要存进 {LABELS[index]}。\n"
            f"       去 {token_url} 重新建一个（注意页面标题是 {LABELS[index]}）。",
            file=sys.stderr,
        )
        return 2
    if site is None:
        print("!! 读不出这串 token 属于哪个站，继续存。如果上传报 403，多半是拿错了站的。",
              file=sys.stderr)

    kr.set_password(service, KEYRING_USER, token)

    # 写完立刻读回来比对。写成功 ≠ 读得到：凭据管理器有大小上限，
    # 超长会被截断或静默失败，而 set_password 不报错。
    back = kr.get_password(service, KEYRING_USER)
    if back != token:
        print("[FAIL] 写进去了但读回来不一致 —— 可能被截断了。"
              f"原始长度 {len(token)}，读回长度 {len(back) if back else 0}",
              file=sys.stderr)
        return 1

    print("[OK] 已存入 Windows 凭据管理器")
    print(f"     index    : {index}（{LABELS[index]}）")
    print(f"     service  : {service}")
    print(f"     account  : {KEYRING_USER}")
    print(f"     token    : {token[:9]}…（长度 {len(token)}，已回读校验）")
    print()
    if index == "testpypi":
        print("     以后直接跑：")
        print("       python scripts/pypi_rehearse.py --version 0.1.1rc1 --upload")
    else:
        print("     以后直接跑：")
        print("       twine upload dist/*        # 正式发布，不会再有交互提示")
    return 0


def _check(index: str = DEFAULT_INDEX) -> int:
    """报告凭据现在从哪来。不打印 token 内容。"""
    service = SERVICES[index]
    token_url = TOKEN_URLS[index]

    env_user = os.environ.get("TWINE_USERNAME")
    env_pass = os.environ.get("TWINE_PASSWORD")
    if env_user and env_pass:
        print(f"[env] TWINE_USERNAME={env_user}  TWINE_PASSWORD=长度 {len(env_pass)}")
        # 环境变量是"全局"的：twine 不管往哪个站传都用同一对。所以这里必须
        # 检查它是不是这个站的 token —— 否则 --index pypi --check 会在
        # 只设了 TestPyPI token 的窗口里报"能用"，然后上传时 403。
        site = _token_site(env_pass)
        if site is not None and site != index:
            print(f"[FAIL] 但环境变量里这串是 {LABELS[site]} 签发的，"
                  f"要发的是 {LABELS[index]}。", file=sys.stderr)
            print(f"       清掉它再重跑：Remove-Item Env:TWINE_PASSWORD", file=sys.stderr)
            return 2
        if site is None:
            print("!! 读不出环境变量里这串属于哪个站，按原样用。")
        print("      环境变量优先于凭据管理器，这一轮会用环境变量里的。")
        return 0

    kr = _keyring()
    if kr is None:
        print("[none] 没有 keyring 模块，也没有环境变量。")
        return 1

    token = kr.get_password(service, KEYRING_USER)
    if not token:
        print(f"[none] 凭据管理器里没有 {LABELS[index]} 条目，环境变量也没设。")
        print(f"       service：{service}")
        print(f"       存一次：python scripts/pypi_login.py --index {index}")
        print(f"       建 token：{token_url}")
        return 1

    print(f"[keyring] {LABELS[index]} 已找到，长度 {len(token)}，前缀 {token[:9]}…")
    return 0


def _forget(index: str = DEFAULT_INDEX) -> int:
    kr = _keyring()
    if kr is None:
        print("[FAIL] 没有 keyring 模块。", file=sys.stderr)
        return 1
    try:
        kr.delete_password(SERVICES[index], KEYRING_USER)
    except Exception as e:
        print(f"[none] 没删成，可能本来就没有：{type(e).__name__}")
        return 1
    print(f"[OK] 已从凭据管理器删除 {LABELS[index]} 条目。")
    return 0


def _build_parser() -> argparse.ArgumentParser:
    """单独拆出来，测试才能不跑交互就检查默认值。"""
    ap = argparse.ArgumentParser(
        description="管理 PyPI / TestPyPI token 在凭据管理器里的条目",
    )
    ap.add_argument(
        "--index", choices=INDEXES, default=DEFAULT_INDEX,
        help=f"存到哪个站（默认 {DEFAULT_INDEX}，对 --check/--forget 同样生效）",
    )
    g = ap.add_mutually_exclusive_group()
    g.add_argument("--check", action="store_true", help="只检查现在能不能拿到凭据")
    g.add_argument("--forget", action="store_true", help="删除已存的条目")
    return ap


def main(argv: list[str] | None = None) -> int:
    args = _build_parser().parse_args(argv)

    if args.check:
        return _check(args.index)
    if args.forget:
        return _forget(args.index)

    label = LABELS[args.index]
    print(f"建 token：{TOKEN_URLS[args.index]}")
    print(f"  · Token name 随便填，如 redact-audit-{args.index}")
    if args.index == "testpypi":
        print("  · Scope 选 Entire account（包还不存在时选项目级会建不出来）")
    else:
        print("  · Scope 选 Project: redact-audit（正式站只给这一个包权限，泄露面最小）")
    print("  · 建完只显示一次，直接粘下面\n")

    # getpass 不回显，也不进 shell 历史。
    token = getpass.getpass(f"{label} token（粘贴后回车，不显示）：").strip()
    if not token:
        print("[FAIL] 空输入。", file=sys.stderr)
        return 1
    if not token.startswith("pypi-"):
        print(f"[FAIL] 不像 PyPI token（应以 pypi- 开头，实际 {token[:4]!r}…）。",
              file=sys.stderr)
        return 1
    return _store(token, args.index)


if __name__ == "__main__":
    raise SystemExit(main())
