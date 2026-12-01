"""向量集加载与持久化。

向量集是**生成产物**，不进版本库 —— 原因见 ``data/gen_vectors.py`` 顶部：
正样本里必须出现形如真实凭据的字面量，否则测不出引擎会不会漏，而这些字面量
一旦以纯文本进 git，既会被 push protection 拦，也会让读者误判成真泄漏。

生成器随 wheel 一起分发（``redact_audit/data/gen_vectors.py``），所以 pip 装出来
也能跑：首次缺向量集时**自动生成**到用户缓存目录，而不是让用户先去找仓库。
"""
from __future__ import annotations

import json
import os
import subprocess
import sys
from pathlib import Path

_PKG = Path(__file__).resolve().parent          # redact_audit/runners
_PKG_ROOT = _PKG.parent                          # redact_audit
_REPO = _PKG_ROOT.parent                         # 仓库根（pip 安装时无意义）
_GENERATOR = _PKG_ROOT / "data" / "gen_vectors.py"

_MISSING_HINT = (
    "向量集缺失且自动生成失败：{path}\n"
    "手动生成：\n"
    "    python {gen}\n"
    "或用 REDACT_AUDIT_VECTORS 指定一个已存在的向量集目录。"
)


class VectorsMissing(FileNotFoundError):
    """向量集未生成且无法自动生成。带可执行提示，CLI 原样打印而不打堆栈。"""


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


def load_jsonl(path: Path | str) -> list[dict]:
    p = Path(path)
    if not p.exists():
        # 缺的是一整份向量集时自动补：只要两个必备文件有一个不在，就重生成一次。
        # 生成是确定性的（固定种子），重跑不会让历史结果失去可比性。
        dest = p.parent
        if p.name in ("positives.jsonl", "traps.jsonl"):
            _generate(dest)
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


def load_positives(root: Path | str | None = None) -> list[dict]:
    return load_jsonl(Path(root or DEFAULT_VECTORS) / "positives.jsonl")


def load_traps(root: Path | str | None = None) -> list[dict]:
    return load_jsonl(Path(root or DEFAULT_VECTORS) / "traps.jsonl")


def load_streaming(root: Path | str | None = None) -> list[dict]:
    p = Path(root or DEFAULT_VECTORS) / "streaming.jsonl"
    return load_jsonl(p) if p.exists() else []
