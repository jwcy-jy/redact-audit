r"""把 `out/` 里的最新结果刷进 `redact_audit/data/baseline/`。

用法：
    python scripts/update_baseline.py            # 预演，只打印要做什么
    python scripts/update_baseline.py --write    # 真的写

## 一条硬规则：跳过（skipped）的结果不许覆盖已有基线

缺依赖的引擎会写出一份 `"skipped": "..."` 的结果。它**不含任何测量**：
`detect.failures` 是空的、所有比率是 null。

如果让它按"取最新一份"的规则顶掉基线里那份真实测量，后果是：
以后再 `--diff` 时这个引擎被判定为"before 侧是跳过，已排除"，
于是**这个引擎从此永远不参与回归比对** —— 一次没装依赖，静悄悄地
废掉一个引擎的回归保护。

所以：某引擎本次 skipped、而基线里已有它的真实结果 → 保留旧基线并提示。
某引擎本次 skipped、基线里也没有 → 照样写（至少记下"这台机器上跑不了"）。
"""
from __future__ import annotations

import glob
import json
import re
import sys
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(REPO))
from redact_audit.report.sanitize import scrub_text  # noqa: E402
OUT = REPO / "out"
BASE = REPO / "redact_audit" / "data" / "baseline"

# adapter 名会拼进删除旧基线的 glob。只允许普通标识符字符，拒绝
# `*` / `?` / `[...]` 元字符、路径分隔符与 `..`，避免扩大删除范围。
_ADAPTER_NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.-]*$")


def _adapter_name(data: object, path: Path) -> str:
    if not isinstance(data, dict):
        raise ValueError(f"{path.name}: 结果 JSON 顶层不是对象")
    name = data.get("adapter")
    if (not isinstance(name, str) or ".." in name
            or not _ADAPTER_NAME_RE.fullmatch(name)):
        raise ValueError(f"{path.name}: adapter 名不安全：{name!r}")
    return name


def _started_at(data: dict) -> str:
    stamp = data.get("started_at")
    return stamp if isinstance(stamp, str) else ""


def _latest(out: Path) -> dict[str, Path]:
    """每个引擎取最新一份结果（与 --compare / --diff 口径一致）。"""
    seen: dict[str, tuple[str, Path]] = {}
    for p in sorted(out.glob("*.json")):
        if p.name in ("compare.json", "diff.json", "vectors.lock.json"):
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        name = _adapter_name(data, p)
        stamp = _started_at(data)
        if name not in seen or stamp >= seen[name][0]:
            seen[name] = (stamp, p)
    return {k: v[1] for k, v in seen.items()}


def _existing(base: Path) -> dict[str, Path]:
    """基线目录里每个引擎的现有文件（取最新一份）。"""
    seen: dict[str, tuple[str, Path]] = {}
    for p in sorted(base.glob("*.json")):
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (OSError, json.JSONDecodeError):
            continue
        name = _adapter_name(data, p)
        stamp = _started_at(data)
        if name not in seen or stamp >= seen[name][0]:
            seen[name] = (stamp, p)
    return {k: v[1] for k, v in seen.items()}


def main(argv: list[str]) -> int:
    write = "--write" in argv
    if not OUT.is_dir():
        print(f"error: {OUT} 不存在，先跑 scripts/_rerun_all.py", file=sys.stderr)
        return 2

    try:
        fresh = _latest(OUT)
        old = _existing(BASE)
    except ValueError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2
    if not fresh:
        print(f"error: {OUT} 下没有结果 JSON", file=sys.stderr)
        return 2

    plan: list[tuple[str, str, Path | None]] = []
    for name in sorted(fresh):
        src = fresh[name]
        data = json.loads(src.read_text(encoding="utf-8"))
        try:
            if _adapter_name(data, src) != name:
                raise ValueError(f"{src.name}: adapter 名与索引不一致")
        except ValueError as e:
            print(f"error: {e}", file=sys.stderr)
            return 2
        skipped = data.get("skipped")
        if skipped and name in old:
            plan.append((name, "keep", old[name]))
        elif skipped:
            plan.append((name, "add-skipped", src))
        else:
            plan.append((name, "update", src))

    width = max(len(n) for n in fresh)
    for name, action, path in plan:
        mark = {"keep": "保留旧基线", "add-skipped": "写入(跳过)",
                "update": "更新"}[action]
        print(f"{name:{width}s}  {mark:10s}  {path.name if path else ''}")

    kept = [n for n, a, _ in plan if a == "keep"]
    if kept:
        print(f"\n{len(kept)} 个引擎本次跳过、保留旧基线：{', '.join(kept)}")
        print("（跳过 = 没测量；让它顶掉真实测量等于永久废掉该引擎的回归比对）")

    if not write:
        print("\n[预演] 加 --write 才会落盘")
        return 0

    BASE.mkdir(parents=True, exist_ok=True)
    for name, action, path in plan:
        if action == "keep" or path is None:
            continue
        # 基线随包分发、进版本库：复制前必须脱敏并校验仍是合法 JSON，
        # 旧版未脱敏产物或被污染的 out/ 文件不能原样进仓库。
        # scrub_text 已包含形状规则与已知样本反查，不再外包一层 scrub_known。
        text = scrub_text(path.read_text(encoding="utf-8"))
        try:
            json.loads(text)
        except json.JSONDecodeError as e:
            print(f"error: {path.name} 脱敏后不是合法 JSON，拒绝写入基线：{e}",
                  file=sys.stderr)
            return 2
        # 先删同引擎的旧文件，避免 baseline 里堆同名不同期的多份
        for stale in BASE.glob(f"{glob.escape(name)}-*.json"):
            stale.unlink()
        dest = BASE / path.name
        dest.write_text(text, encoding="utf-8")
        print(f"[written] {dest.relative_to(REPO) if dest.is_relative_to(REPO) else dest}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main(sys.argv[1:]))
