r"""复跑全部引擎，让 out/ 下每个引擎都有一份同一时刻的快照。

用法：python scripts/_rerun_all.py
逐个串行跑（不并发）：mitm/mitmproxy 会真起代理链路，并发会互相抢端口。
llm-guard 缺依赖会自然 skipped，不算失败。
"""
import subprocess
import sys
import time

ADAPTERS = [
    "cosy",
    "mitm",
    "guard",
    "guard-all",
    "presidio",
    "detect-secrets",
    "scrubadub",
    "llm-guard",
    "mitmproxy",
    "cf-proxy",
]

started = time.time()
results = []
for name in ADAPTERS:
    t0 = time.time()
    p = subprocess.run(
        [sys.executable, "-m", "redact_audit", "--adapter", name, "--quiet"],
        capture_output=True,
        text=True,
        encoding="utf-8",
        errors="replace",
    )
    dt = time.time() - t0
    out = (p.stdout or "").strip()
    err = (p.stderr or "").strip()
    tail = out.splitlines()[-1] if out else ""
    results.append((name, p.returncode, dt, tail, err[:200]))

print(f"{'引擎':16s} {'rc':>3s} {'秒':>6s}  摘要")
for name, rc, dt, tail, err in results:
    print(f"{name:16s} {rc:3d} {dt:6.1f}  {tail}")
    if err:
        print(f"{'':16s}      stderr: {err}")
print(f"\n总耗时 {time.time() - started:.1f}s")
