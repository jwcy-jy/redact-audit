#!/usr/bin/env python3
"""TestPyPI 排练：把 docs/RELEASING.md 的 checklist 变成一条命令。

存在的理由：v0.1.0 发布时这份 checklist 是一段散文，人读完之后**跳过了第 4 步**
（TestPyPI 预演），直接发了正式版。散文形式的门禁等于没有门禁。

用法：

    # 阶段 A —— 只在本机：改 rc 版本号 → 构建 → twine check → 干净 venv 装 wheel → 跑 CLI
    python scripts/pypi_rehearse.py --version 0.1.1rc1

    # 阶段 B —— 加上真上传到 TestPyPI，再从 TestPyPI 装回来验
    $env:TWINE_USERNAME = '__token__'
    $env:TWINE_PASSWORD = (Get-Content "$env:TEMP\testpypi-token.txt" -Raw).Trim()
    python scripts/pypi_rehearse.py --version 0.1.1rc1 --upload

退出码：0 全过；1 任一步失败；2 参数被守卫拒绝（比如给了正式版号）。

设计约束（每条都对应一次真踩过的坑）：

* **`pyproject.toml` 必须逐字节还原。** 用 `finally` + sha256 复验，不是"我记得改回来"。
  （教训 R5：.NET/PowerShell 的写入可能静默落到别的路径，所以复验读的是同一个绝对路径。）
* **拒绝正式版号。** `0.1.1` 这种没有 `rc`/`dev`/`a`/`b` 后缀的版本会被直接拒绝——
  TestPyPI 的槽位和 PyPI 一样不可复用，拿正式号排练等于把那个号浪费在测试站上。
  确实要用正式号时显式加 `--allow-plain`，并且脚本会把后果打出来。
* **token 只从环境变量读。** 命令行参数会进 shell 历史和进程列表。
* **每一步都要断言内容，不只看返回码。** `rc=0` 不等于"跑对了"。
"""
from __future__ import annotations

import argparse
import hashlib
import os
import re
import shutil
import subprocess
import sys
import tempfile
import venv
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
PYPROJECT = REPO / "pyproject.toml"
DIST = REPO / "dist"
TESTPYPI_INDEX = "https://test.pypi.org/simple/"
PYPI_INDEX = "https://pypi.org/simple/"

# 凭据管理器的键名。必须与 twine 内部一致：
# twine 用 `utils.TEST_REPOSITORY`（= 下面这个 URL）作为 keyring 的 service，
# 用 `__token__` 作为 account。用同一组键，twine 上传时能自己查到密码，
# 我们就不用把 token 搬进环境变量（那会被 fork 出去的子进程继承）。
KEYRING_SERVICE = "https://test.pypi.org/legacy/"
KEYRING_USER = "__token__"
TOKEN_URL = "https://test.pypi.org/manage/account/token/"

# 这些是 CLI 输出里必须出现的东西。缺一个就说明装出来的包是坏的/是旧的。
EXPECT_LIST_MARKERS = ("cosy", "guard", "detect-secrets")
EXPECT_COMPARE_MARKERS = ("负对照自检", "cf-proxy", "guard-all")


class RehearsalError(RuntimeError):
    """排练失败。带一句人话原因，不打 traceback。"""


# ── 小工具 ────────────────────────────────────────────────────────
def say(msg: str) -> None:
    print(f"\n=== {msg} ===", flush=True)


def run(cmd: list[str], *, cwd: Path | None = None, env: dict | None = None,
        check: bool = True) -> subprocess.CompletedProcess:
    """跑一条命令并把输出原样打出来（排查时你需要原文，不是摘要）。"""
    print(f"$ {' '.join(cmd)}", flush=True)
    proc = subprocess.run(
        cmd, cwd=str(cwd or REPO), env=env,
        capture_output=True, text=True, encoding="utf-8", errors="replace",
    )
    if proc.stdout:
        print(proc.stdout.rstrip(), flush=True)
    if proc.stderr:
        print(proc.stderr.rstrip(), file=sys.stderr, flush=True)
    if check and proc.returncode != 0:
        raise RehearsalError(
            f"命令失败（rc={proc.returncode}）：{' '.join(cmd)}"
        )
    return proc


def sha256(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def is_prerelease(version: str) -> bool:
    """PEP 440 预发布判定。优先用 packaging（twine 的依赖，基本一定在）。"""
    try:
        from packaging.version import InvalidVersion, Version
    except ImportError:
        return bool(re.search(r"(?:a|b|c|rc|\.dev)\d+$", version, re.I))
    try:
        return Version(version).is_prerelease
    except InvalidVersion:
        return False


# ── 版本号改写（必须可还原）────────────────────────────────────────
_VERSION_LINE = re.compile(r'^version\s*=\s*"[^"]*"\s*$', re.M)


def set_version(text: str, version: str) -> str:
    """只改 [project] 段里的 version 行，别碰别处的 version =。"""
    start = text.find("[project]")
    if start < 0:
        raise RehearsalError("pyproject.toml 里找不到 [project] 段")
    nxt = text.find("\n[", start + 1)
    end = len(text) if nxt < 0 else nxt
    section = text[start:end]
    if not _VERSION_LINE.search(section):
        raise RehearsalError("[project] 段里找不到 version = \"...\"")
    patched = _VERSION_LINE.sub(f'version = "{version}"', section, count=1)
    return text[:start] + patched + text[end:]


# ── 各阶段 ────────────────────────────────────────────────────────
def clean_artifacts() -> None:
    """dist/build/egg-info 必须清干净，否则旧版本的 wheel 会跟着上传。"""
    say("清理构建产物")
    for p in (DIST, REPO / "build"):
        if p.exists():
            shutil.rmtree(p)
            print(f"removed {p.name}/")
    for egg in REPO.glob("*.egg-info"):
        shutil.rmtree(egg)
        print(f"removed {egg.name}/")


def build(version: str) -> tuple[Path, Path]:
    say(f"构建 {version}")
    run([sys.executable, "-m", "build"])
    wheels = sorted(DIST.glob("*.whl"))
    sdists = sorted(DIST.glob("*.tar.gz"))
    if len(wheels) != 1 or len(sdists) != 1:
        raise RehearsalError(
            f"dist/ 里应恰好 1 个 wheel + 1 个 sdist，实际 {len(wheels)} + {len(sdists)}"
        )
    wheel, sdist = wheels[0], sdists[0]
    # 文件名必须带目标版本 —— 否则说明版本号没改成功
    expect = version.replace("-", "_")
    if expect not in wheel.name:
        raise RehearsalError(f"wheel 文件名不含 {version}：{wheel.name}")
    print(f"wheel  {wheel.name}  {wheel.stat().st_size:,} B")
    print(f"sdist  {sdist.name}  {sdist.stat().st_size:,} B")
    return wheel, sdist


def twine_check() -> None:
    say("twine check（元数据闸）")
    proc = run([sys.executable, "-m", "twine", "check", *map(str, DIST.iterdir())])
    passed = proc.stdout.count("PASSED")
    if passed < 2:
        raise RehearsalError(f"twine check 只 PASSED {passed} 项，应为 2")
    print(f"→ {passed} 项 PASSED")


def make_venv() -> Path:
    """全新 venv，不继承任何已装的包 —— 这样才能证明 wheel 自带齐了。"""
    path = Path(tempfile.mkdtemp(prefix="ra-rehearse-"))
    venv.create(path, with_pip=True)
    return path


def venv_python(venv_dir: Path) -> Path:
    return venv_dir / ("Scripts" if os.name == "nt" else "bin") / "python"


def assert_installed_version(py: Path, version: str) -> None:
    proc = run([str(py), "-c",
                "import importlib.metadata as m; print(m.version('redact-audit'))"])
    got = proc.stdout.strip().splitlines()[-1]
    if got != version:
        raise RehearsalError(f"装到的版本是 {got!r}，期望 {version!r}")


def exercise_cli(py: Path, version: str, *, label: str) -> None:
    """跑三条 CLI 并断言**内容**，不只看返回码。

    在临时目录里跑，不是仓库目录：``--compare`` 会往 ``./out/`` 写
    ``compare.md``/``compare.json``，在仓库里跑就污染工作区（虽然 ``out/``
    已被 .gitignore 覆盖，但"排练会改工作树"本身就是个坏性质）。
    """
    say(f"CLI 冒烟（{label}）")
    workdir = Path(tempfile.mkdtemp(prefix="ra-cli-"))
    try:
        listing = run([str(py), "-m", "redact_audit", "--list"], cwd=workdir).stdout
        missing = [m for m in EXPECT_LIST_MARKERS if m not in listing]
        if missing:
            raise RehearsalError(f"--list 输出缺 {missing}")
        print(f"→ --list 命中 {len(EXPECT_LIST_MARKERS)} 个标记")

        compare = run([str(py), "-m", "redact_audit", "--compare"], cwd=workdir).stdout
        missing = [m for m in EXPECT_COMPARE_MARKERS if m not in compare]
        if missing:
            raise RehearsalError(f"--compare 输出缺 {missing}")
        print(f"→ --compare 命中 {len(EXPECT_COMPARE_MARKERS)} 个标记")

        ver = run([str(py), "-m", "redact_audit", "--version"], cwd=workdir).stdout
        if version not in ver:
            raise RehearsalError(f"--version 输出里没有 {version}：{ver.strip()!r}")
        print(f"→ --version 报 {ver.strip()!r}")
    finally:
        shutil.rmtree(workdir, ignore_errors=True)


def stage_a_local(wheel: Path, version: str) -> None:
    """装本地 wheel。证明构建产物本身是完整的。"""
    v = make_venv()
    try:
        py = venv_python(v)
        say("干净 venv 装本地 wheel")
        run([str(py), "-m", "pip", "install", "--quiet", str(wheel)])
        run([str(py), "-m", "pip", "list"])
        assert_installed_version(py, version)
        exercise_cli(py, version, label="本地 wheel")
    finally:
        shutil.rmtree(v, ignore_errors=True)


def stage_b_testpypi(version: str) -> None:
    """真上传到 TestPyPI，再从 TestPyPI 装回来。这才是排练的价值所在。"""
    say(f"上传到 TestPyPI（{version}）")
    run([sys.executable, "-m", "twine", "upload", "--repository", "testpypi",
         *map(str, DIST.iterdir())])

    v = make_venv()
    try:
        py = venv_python(v)
        say("干净 venv 从 TestPyPI 装回来")
        # --extra-index-url 必须给：pip 自己也要解析构建依赖，TestPyPI 不镜像它们。
        run([str(py), "-m", "pip", "install", "--quiet",
             "--index-url", TESTPYPI_INDEX,
             "--extra-index-url", PYPI_INDEX,
             f"redact-audit=={version}"])
        assert_installed_version(py, version)
        exercise_cli(py, version, label="TestPyPI")
    finally:
        shutil.rmtree(v, ignore_errors=True)


def _keyring_token() -> str | None:
    """从 Windows 凭据管理器取 TestPyPI token。取不到返回 None。

    键名与 twine 内部一致（`twine.utils.TEST_REPOSITORY` + `__token__`），
    所以这里读到的东西 twine 自己也能读到 —— 我们其实不需要把它塞进
    环境变量，只是**先取出来检查一遍**，好在构建之前就发现凭据是坏的。
    """
    try:
        import keyring
    except ModuleNotFoundError:
        return None
    try:
        return keyring.get_password(KEYRING_SERVICE, KEYRING_USER)
    except Exception:
        # 后端缺失、凭据库损坏、DPAPI 解密失败……都当作"没有"，
        # 由下面的报错统一告诉用户怎么补。在这里抛栈没人看得懂。
        return None


def check_credentials() -> None:
    """凭据在**动工之前**就要检查。

    第一版把这段放在 stage_b 里，结果没给 token 时要先等两分钟构建、
    装 wheel、跑三条 CLI，才在最后一行告诉你缺凭据。等待是成本，
    而且它会把"没准备 token"这个一目了然的问题伪装成"跑了很久然后失败"。

    第二版（现在）：读不到环境变量就查凭据管理器。twine 上传时自己也会
    按同样的键去查，所以只要这里过了，上传就不需要我们再传密码。
    """
    user = os.environ.get("TWINE_USERNAME")
    password = os.environ.get("TWINE_PASSWORD")

    if not user or not password:
        stored = _keyring_token()
        if stored:
            # 让 twine 自己从凭据管理器取，不要把密码搬进环境变量 ——
            # 环境变量会被子进程继承，而 twine 是我们 fork 出去的。
            os.environ["TWINE_USERNAME"] = KEYRING_USER
            print(f"→ 凭据来自 Windows 凭据管理器（{KEYRING_SERVICE}）", flush=True)
            password = stored
        else:
            raise RehearsalError(
                "缺少 TestPyPI 凭据，环境变量和凭据管理器里都没有。\n"
                "       存一次就永久复用：python scripts/pypi_login.py\n"
                f"       建 token：{TOKEN_URL}\n"
                "       注意：TestPyPI 的 token 与 pypi.org 的 token 互不通用。"
            )

    # PyPI token 形如 "pypi-<base64url macaroon>"。这里只做前缀粗筛，不解析
    # macaroon 内容 —— 那是内部格式，会变。粗筛能在上传前挡掉"拿错站点的 token"。
    if not password.startswith("pypi-"):
        print(
            f"!! token 不像 PyPI token（应为 'pypi-' 开头，实际 "
            f"{password[:4]!r}…）。继续执行，但上传大概率会被拒。",
            file=sys.stderr, flush=True,
        )


# ── 主流程 ────────────────────────────────────────────────────────
def rehearse(version: str, *, upload: bool, allow_plain: bool) -> None:
    if not is_prerelease(version) and not allow_plain:
        raise RehearsalError(
            f"{version} 是正式版号。TestPyPI 的槽位同样不可复用，拿正式号排练"
            f"会把 {version} 浪费在测试站上。请改用 {version}rc1 / {version}.dev1，"
            f"或显式加 --allow-plain 承担后果。"
        )
    if not is_prerelease(version):
        print(f"!! {version} 不是预发布号 —— 这一轮会把 {version} 的 TestPyPI 槽位用掉。",
              file=sys.stderr, flush=True)
    # 凭据先查：没 token 就不该开始构建。
    if upload:
        check_credentials()

    original = PYPROJECT.read_bytes()
    before = hashlib.sha256(original).hexdigest()
    text = original.decode("utf-8")
    if f'version = "{version}"' in text and not upload:
        print(f"（pyproject.toml 已经是 {version}，跳过改写）", flush=True)
        patched = False
    else:
        PYPROJECT.write_bytes(set_version(text, version).encode("utf-8"))
        patched = True
        print(f"pyproject.toml: version → {version}", flush=True)

    try:
        clean_artifacts()
        wheel, _sdist = build(version)
        twine_check()
        stage_a_local(wheel, version)
        if upload:
            stage_b_testpypi(version)
        else:
            say("阶段 B 未执行")
            print("加 --upload 才会真上传到 TestPyPI。当前只验证了构建产物本身。")
    finally:
        # 逐字节还原 + 复验。不信任"我记得改回来"。
        PYPROJECT.write_bytes(original)
        after = sha256(PYPROJECT)
        if after != before:
            raise RehearsalError(
                f"pyproject.toml 未能还原（{before[:12]} → {after[:12]}）—— 立刻手工检查！"
            )
        print(f"\npyproject.toml 已还原（sha256 {after[:12]}…）", flush=True)

    # 还原后再建一次真实版本号，免得 dist/ 里躺着 rc 产物被误发。
    say("还原版本号后重建（防 dist/ 里残留 rc 产物被误发）")
    real = re.search(r'^version\s*=\s*"([^"]+)"', PYPROJECT.read_text("utf-8"), re.M)
    if not real:
        raise RehearsalError("还原后读不到版本号")
    clean_artifacts()
    build(real.group(1))
    twine_check()


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(
        description="TestPyPI 排练：改 rc 版本号 → 构建 → 校验 → 干净 venv 真装 →（可选）上传排练",
    )
    ap.add_argument("--version", required=True,
                    help="排练用的预发布版本号，如 0.1.1rc1")
    ap.add_argument("--upload", action="store_true",
                    help="真上传到 TestPyPI 并从 TestPyPI 装回来验证")
    ap.add_argument("--allow-plain", action="store_true",
                    help="允许用正式版号排练（会永久占用该号的 TestPyPI 槽位）")
    args = ap.parse_args(argv)

    try:
        rehearse(args.version, upload=args.upload, allow_plain=args.allow_plain)
    except RehearsalError as e:
        print(f"\n[FAIL] {e}", file=sys.stderr, flush=True)
        return 2 if "正式版号" in str(e) or "TestPyPI 凭据" in str(e) else 1
    print("\n[OK] 排练通过。", flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
