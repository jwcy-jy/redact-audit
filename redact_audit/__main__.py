"""``python -m redact_audit`` 入口。

用法::

    python -m redact_audit --adapter cosy --vectors all
    python -m redact_audit --adapter cosy --only detect,integrity
    python -m redact_audit --list
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from . import __version__
from .adapters import available_adapters, make_adapter
from .report import render_markdown, write_reports
from .runners.audit import run_audit

ALL_TESTS = ["detect", "integrity", "roundtrip", "frag", "rehydrate", "egress"]

# 随包分发的基线结果。全新 clone 或刚 pip install 时 out/ 是空的，
# --compare 读这里而不是报错 —— 详见 compare 分支的注释。
# 放在包内（而不是仓库根的 docs/）是为了 pip 装出来的 wheel 也带着它。
_BASELINE_DIR = Path(__file__).resolve().parent / "data" / "baseline"


def _ensure_utf8_stdio() -> None:
    """把 stdout/stderr 切到 UTF-8 —— 否则 Windows 上打中文直接崩。

    控制台不是唯一出口：`redact-audit --list > out.txt`、CI 的日志采集、
    subprocess 抓走 —— 这些情况下 stdout 的编码来自 locale（英文 Windows 上是
    cp1252），而本工具的说明文字里有全角括号和中文，一写就 UnicodeEncodeError。
    这是**崩溃**不是乱码：用户看到的是 traceback，不是适配器列表。真实案例：
    GitHub Actions 的 windows-latest 上 `--list` 失败、ubuntu-latest 全绿。

    被 pytest capsys 之类替换过的流没有 reconfigure，静默跳过 —— 那些环境本来
    就能吃 str，硬改反而会打断捕获。
    """
    for stream in (sys.stdout, sys.stderr):
        reconf = getattr(stream, "reconfigure", None)
        if reconf is None:
            continue
        try:
            reconf(encoding="utf-8", errors="replace")
        except (ValueError, OSError):
            continue


def _parse_only(s: str | None) -> set[str] | None:
    """None 表示"由 run_audit 按 capabilities 决定"。

    这里**不能**返回全集：`run_audit(adapter, include=全集)` 会让 include 非 None，
    从而绕过 `if include is None:` 里的 `capabilities()["egress"]` 判断。结果是
    纯函数式引擎（Cosy）也会被塞进 EGRESS-1，而那段用的是写死参考网关 ——
    报告上那行分数属于参考网关，不属于被测引擎。踩过这个坑（见 README 踩坑 12）。
    """
    if not s or s == "all":
        return None
    wanted = {x.strip() for x in s.split(",") if x.strip()}
    unknown = wanted - set(ALL_TESTS)
    if unknown:
        raise SystemExit(f"unknown test(s): {', '.join(sorted(unknown))}\n"
                         f"available: {', '.join(ALL_TESTS)}")
    return wanted


def _collect_results(outdir: Path, only: str | None = None) -> list[Path]:
    """挑每个引擎**最新**那份结果，供 compare 用。

    为什么取最新而不是全取：同一引擎跑过多次时（改了向量集、升了依赖），
    把旧结果也放进来会让同一行出现两次，排名看着像"这个引擎不稳定"，
    其实只是把不同时间的快照混在了一起。
    """
    if not outdir.is_dir():
        return []
    wanted = (
        {x.strip().lower() for x in only.split(",") if x.strip()} if only else None
    )
    latest: dict[str, tuple[str, Path]] = {}
    for p in outdir.glob("*.json"):
        if p.name == "compare.json":
            continue
        try:
            data = json.loads(p.read_text(encoding="utf-8"))
        except (json.JSONDecodeError, OSError):
            # 半截文件（上次跑到一半被打断）不该让 compare 整体失败
            continue
        name = str(data.get("adapter") or "").lower()
        if not name:
            continue
        if wanted and name not in wanted:
            continue
        started = str(data.get("started_at") or "")
        prev = latest.get(name)
        if prev is None or started > prev[0]:
            latest[name] = (started, p)
    return [p for _name, (_s, p) in sorted(latest.items())]


def build_parser() -> argparse.ArgumentParser:
    p = argparse.ArgumentParser(
        prog="python -m redact_audit",
        description="审计脱敏网关：检测精度 / 完整性 / 往返 / 分片 / 改写韧性",
    )
    p.add_argument("--adapter", default="cosy",
                   help="被测适配器（默认 cosy）")
    p.add_argument("--vectors", default="all",
                   help="向量集：all / positives / traps / 路径")
    p.add_argument("--only", default=None,
                   help=f"只跑这些测试，逗号分隔：{','.join(ALL_TESTS)}")
    p.add_argument("--out", default="out", help="输出目录（默认 ./out）")
    p.add_argument("--json", action="store_true", help="把完整 JSON 打到 stdout")
    p.add_argument("--quiet", action="store_true", help="只打印总体判定")
    p.add_argument("--list", action="store_true", help="列出可用适配器")
    p.add_argument("--compare", action="store_true",
                   help="从 --out 下的历史结果横向对比（不重新跑）")
    p.add_argument("--adapters", default=None,
                   help="配合 --compare：只对比这些引擎，逗号分隔")
    p.add_argument("--version", action="version", version=f"redact_audit {__version__}")
    return p


def main(argv: list[str] | None = None) -> int:
    _ensure_utf8_stdio()
    args = build_parser().parse_args(argv)

    if args.list:
        for name, desc in available_adapters().items():
            print(f"{name:12s} {desc}")
        return 0

    # ── compare：从历史结果横向对比，不重新跑 ──────────────────
    if args.compare:
        from .report.compare import load_results, render_compare, write_compare
        outdir = Path(args.out)
        paths = _collect_results(outdir, args.adapters)
        fallback = False
        if not paths:
            # 全新 clone / 刚 pip install 时 out/ 是空的。此时 --compare 直接
            # 报错会让人以为装坏了，所以回退读随仓库分发的基线结果。
            paths = _collect_results(_BASELINE_DIR, args.adapters)
            fallback = bool(paths)
        if not paths:
            print(
                f"error: {outdir} 下没有可用的结果 JSON，"
                f"随仓库分发的基线（{_BASELINE_DIR}）也没有。\n"
                f"先跑一次审计：redact-audit --adapter cosy",
                file=sys.stderr,
            )
            return 2
        results = load_results(paths)
        out = write_compare(results, outdir)
        print(render_compare(results))
        print()
        if fallback:
            print(
                f"[note] {outdir} 下没有结果，以上表格读的是随仓库分发的基线快照"
                f"（{_BASELINE_DIR.name}/）。跑一次审计即可换成你自己的数据。"
            )
        print(f"[written] {out['markdown']}")
        print(f"[written] {out['json']}")
        return 0

    try:
        adapter = make_adapter(args.adapter)
    except KeyError as e:
        print(f"error: {e}", file=sys.stderr)
        return 2

    only = _parse_only(args.only)
    res = run_audit(adapter, include=only)

    paths = write_reports(res, args.out)

    if args.json:
        print(json.dumps(res.as_dict(), ensure_ascii=False, indent=2))
        return 0

    h = res.headline()
    if args.quiet:
        print(json.dumps(h, ensure_ascii=False))
    else:
        print(render_markdown(res))
        print()
        print(f"[written] {paths['markdown']}")
        print(f"[written] {paths['json']}")

    # 退出码：有完整性泄漏 / 分片失败 / 静默失败 / 上游泄漏 → 非零，便于 CI 卡门
    hard_fail = (
        (h.get("integrity_leaked_chars") or 0) > 0
        or h.get("frag_ok") is False
        or (h.get("rehydrate_silent_failures") or 0) > 0
        or h.get("egress_control_ok") is False
        or (h.get("egress_leaked_chars") or 0) > 0
    )
    return 1 if hard_fail else 0


if __name__ == "__main__":
    raise SystemExit(main())
