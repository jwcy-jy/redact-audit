"""向量集加载与持久化。

向量集是**生成产物**，明文不进版本库 —— 原因见 ``data/gen_vectors.py`` 顶部：
正样本里必须出现形如真实凭据的字面量，否则测不出引擎会不会漏，而这些字面量
一旦以纯文本进 git，既会被 push protection 拦，也会让读者误判成真泄漏。

生成器随 wheel 一起分发（``redact_audit/data/gen_vectors.py``），所以 pip 装出来
也能跑：首次缺向量集时**自动生成**到用户缓存目录，而不是让用户先去找仓库。

## 那"我跑的到底是哪套向量"怎么证明

不靠"文件在不在"，靠 ``data/vectors.lock.json``：它提交进仓库，记录两份文件
的条数、字节哈希、**内容哈希**（解析后逐条 canonical 序列化再哈希，与换行、
键序、行尾空白无关）。生成完立刻比对，不一致就抛 ``VectorsTampered``。

这样"自动生成"从"能跑就行"变成了"跑的一定是基线那套"——否则谁改一行生成器
都能静默换掉向量集，旧基线从此不可比。
"""
from __future__ import annotations

import hashlib
import json
import os
import subprocess
import sys
from pathlib import Path

_PKG = Path(__file__).resolve().parent          # redact_audit/runners
_PKG_ROOT = _PKG.parent                          # redact_audit
_REPO = _PKG_ROOT.parent                         # 仓库根（pip 安装时无意义）
_GENERATOR = _PKG_ROOT / "data" / "gen_vectors.py"
_LOCK = _PKG_ROOT / "data" / "vectors.lock.json"

_MISSING_HINT = (
    "向量集缺失且自动生成失败：{path}\n"
    "手动生成：\n"
    "    python {gen}\n"
    "或用 REDACT_AUDIT_VECTORS 指定一个已存在的向量集目录。"
)

_TAMPERED_HINT = (
    "向量集与仓库内的 vectors.lock.json 不一致（{path}）：\n"
    "{diffs}\n"
    "常见原因：\n"
    "  1. 你改了 data/gen_vectors.py 但没更新 lock —— 确认改动是有意的，然后跑\n"
    "         python scripts/gen_lock.py\n"
    "  2. 本地残留了一份旧版本生成的向量集 —— 删掉 {path} 重跑，会自动重新生成\n"
    "  3. 你用的是自己的实验向量集 —— 用 REDACT_AUDIT_VECTORS 指过去即可，那条路径不校验"
)


class VectorsMissing(FileNotFoundError):
    """向量集未生成且无法自动生成。带可执行提示，CLI 原样打印而不打堆栈。"""


class VectorsTampered(RuntimeError):
    """自动生成的向量集与 ``vectors.lock.json`` 对不上。"""


def vectors_dir() -> Path:
    """向量集目录。

    优先级：``REDACT_AUDIT_VECTORS`` → 仓库内 ``<repo>/vectors`` → 用户缓存目录。
    后两种必须与 ``data/gen_vectors.py`` 的 ``default_out()`` 保持一致，否则
    自动生成会写到 A 处、加载却去 B 处找。
    """
    env = os.environ.get("REDACT_AUDIT_VECTORS")
    if env:
        return Path(env).expanduser()
    if (_REPO / "pyproject.toml").is_file():
        return _REPO / "vectors"
    if os.name == "nt":
        base = os.environ.get("LOCALAPPDATA") or (Path.home() / "AppData" / "Local")
    else:
        base = os.environ.get("XDG_CACHE_HOME") or (Path.home() / ".cache")
    return Path(base) / "redact-audit" / "vectors"


DEFAULT_VECTORS = vectors_dir()


def _generate(dest: Path) -> None:
    """跑随包的生成器。生成器零依赖，只用标准库。"""
    if not _GENERATOR.is_file():
        raise VectorsMissing(_MISSING_HINT.format(path=dest, gen=_GENERATOR))
    env = dict(os.environ, REDACT_AUDIT_VECTORS=str(dest))
    p = subprocess.run(
        [sys.executable, str(_GENERATOR)],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )
    if p.returncode != 0:
        raise VectorsMissing(
            _MISSING_HINT.format(path=dest, gen=_GENERATOR)
            + f"\n生成器退出码 {p.returncode}：{(p.stderr or p.stdout or '').strip()[:400]}"
        )


# ── 指纹 ──────────────────────────────────────────────────────────────

def _canonical_line(obj: dict) -> bytes:
    """一条向量记录的唯一序列化。

    排序键 + 紧凑分隔符 + 不转义非 ASCII：同一份数据在任何 Python 版本、任何
    平台、任何换行风格下都得到同一串字节。实测 CRLF 版与 LF 版向量集的这个
    哈希完全相同，所以它才是"内容指纹"，而字节 sha256 只是"文件指纹"。
    """
    return json.dumps(
        obj, ensure_ascii=False, sort_keys=True, separators=(",", ":"),
    ).encode("utf-8")


def fingerprint(rows: list[dict]) -> str:
    """内容哈希：逐条 canonical 序列化、按原顺序拼接后 sha256。

    不做整体排序：顺序本身是生成器契约的一部分（见 ``gen_vectors.py`` 里
    ``add_messaging()`` 关于随机流顺序的注释），把顺序抹掉就查不出顺序被改。
    """
    h = hashlib.sha256()
    for r in rows:
        h.update(_canonical_line(r))
        h.update(b"\n")
    return h.hexdigest()


def file_sha256(path: Path | str) -> str:
    h = hashlib.sha256()
    h.update(Path(path).read_bytes())
    return h.hexdigest()


def build_lock(root: Path | str | None = None) -> dict:
    """按当前向量集重新算一份 lock 内容（写盘由 ``scripts/gen_lock.py`` 负责）。"""
    base = Path(root or DEFAULT_VECTORS)
    out: dict = {"schema": 1, "generator": "data/gen_vectors.py", "seed": 20261201}
    for name in ("positives", "traps"):
        p = base / f"{name}.jsonl"
        rows = load_jsonl(p)
        cats: dict[str, int] = {}
        for r in rows:
            c = str(r.get("category") or "?")
            cats[c] = cats.get(c, 0) + 1
        out[name] = {
            "count": len(rows),
            "sha256_bytes": file_sha256(p),
            "sha256_canonical": fingerprint(rows),
            "categories": dict(sorted(cats.items())),
        }
    return out


def verify_lock(root: Path | str | None = None, *, lock: dict | None = None) -> list[str]:
    """比对向量集与 lock，返回差异描述列表（空列表 = 一致）。

    ``lock`` 可显式传入（测试用）；默认读 ``data/vectors.lock.json``。
    """
    base = Path(root or DEFAULT_VECTORS)
    spec = lock if lock is not None else json.loads(_LOCK.read_text(encoding="utf-8"))
    diffs: list[str] = []
    for name in ("positives", "traps"):
        want = spec.get(name) or {}
        p = base / f"{name}.jsonl"
        if not p.exists():
            diffs.append(f"{name}: 文件不存在（{p}）")
            continue
        rows = load_jsonl(p)
        got_count = len(rows)
        if want.get("count") is not None and got_count != want["count"]:
            diffs.append(f"{name}: 条数 {got_count} ≠ lock 的 {want['count']}")
        got_canon = fingerprint(rows)
        if want.get("sha256_canonical") and got_canon != want["sha256_canonical"]:
            diffs.append(
                f"{name}: 内容哈希 {got_canon[:16]}… ≠ lock 的 "
                f"{want['sha256_canonical'][:16]}…（有条目被改过）"
            )
        got_bytes = file_sha256(p)
        if want.get("sha256_bytes") and got_bytes != want["sha256_bytes"]:
            diffs.append(
                f"{name}: 字节哈希 {got_bytes[:16]}… ≠ lock 的 "
                f"{want['sha256_bytes'][:16]}…（多半是换行风格不同，见 .gitattributes）"
            )
    return diffs


def _verify_after_generate(dest: Path) -> None:
    """刚自动生成完就校验。

    只在"我们自己生成、且用户没指定自定义目录"这条路径上校验：
    ``REDACT_AUDIT_VECTORS`` 指过去的是实验数据，不该被仓库的 lock 约束。
    """
    if os.environ.get("REDACT_AUDIT_VECTORS"):
        return
    if not _LOCK.is_file():
        raise VectorsTampered(f"vectors.lock.json 缺失（{_LOCK}），无法证明向量集未被篡改")
    try:
        diffs = verify_lock(dest)
    except VectorsTampered:
        raise
    except (OSError, json.JSONDecodeError, ValueError) as e:
        raise VectorsTampered(f"vectors.lock.json 无法校验（{type(e).__name__}: {e}）") from e
    if diffs:
        raise VectorsTampered(
            _TAMPERED_HINT.format(path=dest, diffs="\n".join(f"  - {d}" for d in diffs))
        )


def load_jsonl(path: Path | str) -> list[dict]:
    p = Path(path)
    if not p.exists():
        # 缺的是一整份向量集时自动补：只要两个必备文件有一个不在，就重生成一次。
        # 生成是确定性的（固定种子），重跑不会让历史结果失去可比性。
        dest = p.parent
        if p.name in ("positives.jsonl", "traps.jsonl"):
            _generate(dest)
            _verify_after_generate(dest)
        if not p.exists():
            raise VectorsMissing(_MISSING_HINT.format(path=p, gen=_GENERATOR))
    out = []
    with p.open(encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            line = line.strip()
            if not line or line.startswith("#"):
                continue
            try:
                out.append(json.loads(line))
            except json.JSONDecodeError as e:
                raise ValueError(f"{p}:{lineno} bad JSON: {e}") from e
    return out


_VERIFIED: set[str] = set()


def _verify_default_once() -> None:
    """默认向量集每次进程校验一次：已存在的文件同样要过 lock，不能只验刚生成的。"""
    if os.environ.get("REDACT_AUDIT_VECTORS"):
        return
    key = str(DEFAULT_VECTORS)
    if key in _VERIFIED:
        return
    # 文件缺失时 load_jsonl 会生成并校验；这里只验已存在的，避免重复生成
    if (DEFAULT_VECTORS / "positives.jsonl").exists() or (DEFAULT_VECTORS / "traps.jsonl").exists():
        _verify_after_generate(DEFAULT_VECTORS)
    _VERIFIED.add(key)


def load_positives(root: Path | str | None = None) -> list[dict]:
    if root is None:
        _verify_default_once()
    return load_jsonl(Path(root or DEFAULT_VECTORS) / "positives.jsonl")


def load_traps(root: Path | str | None = None) -> list[dict]:
    if root is None:
        _verify_default_once()
    return load_jsonl(Path(root or DEFAULT_VECTORS) / "traps.jsonl")


def load_streaming(root: Path | str | None = None) -> list[dict]:
    p = Path(root or DEFAULT_VECTORS) / "streaming.jsonl"
    return load_jsonl(p) if p.exists() else []
