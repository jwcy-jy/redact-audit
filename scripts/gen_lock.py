r"""重新生成向量集并刷新 ``redact_audit/data/vectors.lock.json``。

用法：
    python scripts/gen_lock.py            # 生成 + 写 lock
    python scripts/gen_lock.py --check    # 只校验，不改文件（CI 用）

改了 ``redact_audit/data/gen_vectors.py`` 之后必须跑一次，否则下一次审计会在
自动生成后发现内容哈希对不上、抛 ``VectorsTampered``。
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from redact_audit.runners import vectors  # noqa: E402

LOCK = ROOT / "redact_audit" / "data" / "vectors.lock.json"


def _regen(dest: Path) -> None:
    """强制重新生成（不走 load_jsonl 的"缺了才生成"分支）。"""
    import subprocess

    env = dict(__import__("os").environ, REDACT_AUDIT_VECTORS=str(dest))
    p = subprocess.run(
        [sys.executable, str(ROOT / "redact_audit" / "data" / "gen_vectors.py")],
        capture_output=True, text=True, encoding="utf-8", errors="replace", env=env,
    )
    if p.returncode != 0:
        sys.exit(f"生成器失败（{p.returncode}）：{(p.stderr or p.stdout).strip()[:600]}")


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="gen_lock.py", description=__doc__)
    ap.add_argument("--check", action="store_true", help="只校验，不改任何文件")
    args = ap.parse_args(argv)

    dest = vectors.vectors_dir()
    if not args.check:
        _regen(dest)
        print(f"[gen] {dest}")

    lock = vectors.build_lock(dest)
    text = json.dumps(lock, ensure_ascii=False, indent=2, sort_keys=False) + "\n"

    if args.check:
        if not LOCK.is_file():
            print(f"error: {LOCK} 不存在，先跑 python scripts/gen_lock.py", file=sys.stderr)
            return 2
        diffs = vectors.verify_lock(dest)
        if diffs:
            print("向量集与 lock 不一致：", file=sys.stderr)
            for d in diffs:
                print(f"  - {d}", file=sys.stderr)
            print("\n如果这是有意的改动：python scripts/gen_lock.py", file=sys.stderr)
            return 1
        print(f"[ok] {lock['positives']['count']} positives / "
              f"{lock['traps']['count']} traps 与 lock 一致")
        return 0

    LOCK.write_text(text, encoding="utf-8", newline="\n")
    print(f"[lock] {LOCK}")
    print(f"       positives {lock['positives']['count']}  "
          f"canonical {lock['positives']['sha256_canonical'][:16]}…")
    print(f"       traps     {lock['traps']['count']}  "
          f"canonical {lock['traps']['sha256_canonical'][:16]}…")
    return 0


if __name__ == "__main__":
    sys.exit(main())
