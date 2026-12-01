r"""按当前 out/*.json 实算每个引擎的断言点数。

不手写数字：frag 的 splits 会因「未测」变成 0，rehydrate 的用例数也随引擎能力
变化，硬编码必然过期。这里直接读结构字段：

- detect：tp + fp + fn + tn（正样本 33 + 诱饵 31）
- integrity / roundtrip / rehydrate：cases 数组长度（也等于 total 字段）
- frag：splits（cases 只有 2 条汇总记录，splits 才是真实切分点数）
- egress：cases 数组长度；该引擎未跑 egress 时整段为空 dict

用法：python scripts/_count_assertions.py
"""
import glob
import json
import os

latest: dict[str, tuple[float, str]] = {}
for path in glob.glob(os.path.join("out", "*.json")):
    if os.path.basename(path) == "compare.json":
        continue
    try:
        with open(path, encoding="utf-8") as f:
            d = json.load(f)
    except Exception:
        continue
    if isinstance(d, list) or "adapter" not in d:
        continue
    name = d["adapter"]
    mt = os.path.getmtime(path)
    if name not in latest or mt > latest[name][0]:
        latest[name] = (mt, path)


def cases_n(block) -> int:
    return len((block or {}).get("cases") or [])


rows = []
for name in sorted(latest):
    _, path = latest[name]
    with open(path, encoding="utf-8") as f:
        d = json.load(f)
    if d.get("skipped"):
        rows.append((name, None))
        continue
    det = d.get("detect") or {}
    det_n = sum(det.get(k, 0) for k in ("tp", "fp", "fn", "tn")) if det else 0
    integ = cases_n(d.get("integrity"))
    rt = cases_n(d.get("roundtrip"))
    frag_block = d.get("frag") or {}
    frag = frag_block.get("splits", 0) or 0
    rehy = cases_n(d.get("rehydrate"))
    egress = cases_n(d.get("egress"))
    total = det_n + integ + rt + frag + rehy + egress
    frag_skipped = sum(
        1 for c in (frag_block.get("cases") or [])
        if c.get("ok") is None and c.get("skip")
    )
    rows.append((name, (det_n, integ, rt, frag, rehy, egress, total, frag_skipped)))

print(f"{'引擎':16s} {'detect':>6s} {'integ':>5s} {'rt':>4s} {'frag':>5s} "
      f"{'rehy':>4s} {'egress':>6s}  合计")
for name, v in rows:
    if v is None:
        print(f"{name:16s}  — 跳过 —")
        continue
    det_n, integ, rt, frag, rehy, egress, total, fs = v
    note = f"  (frag 未测 {fs} 段)" if fs else ""
    print(f"{name:16s} {det_n:6d} {integ:5d} {rt:4d} {frag:5d} {rehy:4d} "
          f"{egress:6d}  {total}{note}")
