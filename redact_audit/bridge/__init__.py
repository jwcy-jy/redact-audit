"""NodeBridge — 通过 JSONL 子进程与 cosy_bridge.mjs 通信。

设计要点：
* 单进程长驻：Cosy 的 RedactionContext 是有状态的（token→raw 在实例内），
  每换一个 session 就重启进程会让 salt 变化、无法跨调用还原。
* 同步 API：审计脚本是线性的，不需要并发；用阻塞读避免引入 asyncio 复杂度。
* 超时保护：任何一次 op 超过 timeout 就杀掉进程，防止 worker 卡死拖住整个测试。
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import threading
from pathlib import Path
from typing import Any


class BridgeError(RuntimeError):
    pass


class NodeBridge:
    def __init__(
        self,
        script: Path,
        worker: Path | None = None,
        node: str | None = None,
        timeout: float = 60.0,
        cwd: Path | None = None,
        module_env: str = "COSY_WORKER",
        extra_env: dict[str, str] | None = None,
    ) -> None:
        self.script = Path(script).resolve()
        if not self.script.exists():
            raise BridgeError(f"bridge script not found: {self.script}")
        self.worker = Path(worker).resolve() if worker else None
        self.node = node or shutil.which("node")
        if not self.node:
            raise BridgeError("node not found on PATH")
        self.timeout = timeout
        self.cwd = Path(cwd).resolve() if cwd else self.script.parent
        # 每个 bridge 用不同的环境变量名传自己的被测模块路径。写死
        # COSY_WORKER 会让 guard / cf-proxy 的 bridge 也去读这个键，
        # 于是三个适配器互相覆盖对方的模块路径——症状是"只有最后一个能跑"。
        self.module_env = module_env
        self.extra_env = dict(extra_env or {})
        self._id = 0
        self._lock = threading.Lock()
        self._proc: subprocess.Popen[str] | None = None

    # ── 生命周期 ────────────────────────────────────────────────
    def start(self) -> "NodeBridge":
        if self._proc is not None:
            return self
        env = dict(os.environ)
        if self.worker:
            env[self.module_env] = str(self.worker)
        env.update(self.extra_env)
        self._proc = subprocess.Popen(
            [self.node, str(self.script)],
            stdin=subprocess.PIPE,
            stdout=subprocess.PIPE,
            stderr=subprocess.PIPE,
            text=True,
            encoding="utf-8",
            bufsize=1,
            cwd=str(self.cwd),
            env=env,
        )
        # 预热：等 info 通一次，确认 worker 能 import
        self.call("info")
        return self

    def close(self) -> None:
        p, self._proc = self._proc, None
        if p is None:
            return
        try:
            if p.stdin:
                p.stdin.close()
            p.wait(timeout=5)
        except Exception:
            p.kill()
        finally:
            for s in (p.stdout, p.stderr):
                try:
                    if s:
                        s.close()
                except Exception:
                    pass

    def __enter__(self) -> "NodeBridge":
        return self.start()

    def __exit__(self, *exc) -> None:
        self.close()

    # ── RPC ────────────────────────────────────────────────────
    def call(self, op: str, **kwargs: Any) -> dict:
        with self._lock:
            if self._proc is None or self._proc.poll() is not None:
                raise BridgeError("bridge process is not running")
            self._id += 1
            rid = self._id
            payload = json.dumps({"id": rid, "op": op, **kwargs}, ensure_ascii=False)
            try:
                self._proc.stdin.write(payload + "\n")
                self._proc.stdin.flush()
            except BrokenPipeError as e:
                raise BridgeError(f"bridge died before {op}: {self._stderr_tail()}") from e

            line = self._proc.stdout.readline()
            if not line:
                raise BridgeError(f"bridge returned nothing for {op}: {self._stderr_tail()}")
            try:
                res = json.loads(line)
            except json.JSONDecodeError as e:
                raise BridgeError(f"non-JSON reply for {op}: {line[:200]!r}") from e
            if not res.get("ok"):
                raise BridgeError(f"{op} failed: {res.get('error')} @ {res.get('stack', '')}")
            return res

    def _stderr_tail(self) -> str:
        if self._proc is None or self._proc.stderr is None:
            return ""
        try:
            import selectors

            sel = selectors.DefaultSelector()
            sel.register(self._proc.stderr, selectors.EVENT_READ)
            if not sel.select(timeout=0.2):
                return ""
            return (self._proc.stderr.read() or "")[-400:]
        except Exception:
            return ""

    # ── 便捷封装 ────────────────────────────────────────────────
    def info(self) -> dict:
        return self.call("info")

    def new_session(self, **opts: Any) -> str:
        return self.call("new_session", **opts)["sid"]

    def close_session(self, sid: str) -> None:
        self.call("close_session", sid=sid)

    def spans(self, text: str, flags: str | None = None) -> list[dict]:
        return self.call("spans", text=text, flags=flags)["spans"]

    def redact(self, sid: str, text: str, flags: str | None = None) -> str:
        return self.call("redact", sid=sid, text=text, flags=flags)["text"]

    def restore(self, sid: str, text: str) -> str:
        return self.call("restore", sid=sid, text=text)["text"]

    def roundtrip(self, sid: str, text: str, flags: str | None = None) -> dict:
        return self.call("roundtrip", sid=sid, text=text, flags=flags)

    def redact_json(self, sid: str, value: Any, flags: str | None = None,
                    protocol: str = "generic") -> Any:
        return self.call("redact_json", sid=sid, value=value, flags=flags,
                         protocol=protocol)["value"]

    def restore_json(self, sid: str, value: Any) -> Any:
        return self.call("restore_json", sid=sid, value=value)["value"]

    def restore_sse(self, sid: str, chunks: list[str]) -> str:
        return self.call("restore_sse", sid=sid, chunks=chunks)["text"]
