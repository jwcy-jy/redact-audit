"""2026-12-19 security-audit findings 的回归测试（修 4 条）。"""
from __future__ import annotations

import importlib.util
import json
from pathlib import Path

import pytest

from redact_audit import __main__ as cli
from redact_audit.report import known_secrets
from redact_audit.runners import vectors

REPO = Path(__file__).resolve().parent.parent


def test_lock_missing_fails_closed(tmp_path, monkeypatch):
    monkeypatch.setattr(vectors, "_LOCK", tmp_path / "nope.lock.json")
    monkeypatch.delenv("REDACT_AUDIT_VECTORS", raising=False)
    with pytest.raises(vectors.VectorsTampered):
        vectors._verify_after_generate(tmp_path)


def test_lock_corrupt_fails_closed(tmp_path, monkeypatch):
    bad = tmp_path / "vectors.lock.json"
    bad.write_text("{not json", encoding="utf-8")
    monkeypatch.setattr(vectors, "_LOCK", bad)
    monkeypatch.delenv("REDACT_AUDIT_VECTORS", raising=False)
    with pytest.raises(vectors.VectorsTampered):
        vectors._verify_after_generate(tmp_path)


def test_update_baseline_scrubs_before_write(tmp_path, monkeypatch):
    spec = importlib.util.spec_from_file_location(
        "update_baseline", REPO / "scripts" / "update_baseline.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out, base = tmp_path / "out", tmp_path / "baseline"
    out.mkdir()
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    (out / "cosy-2026-01-01T000000.json").write_text(json.dumps({
        "adapter": "cosy", "started_at": "2026-01-01T00:00:00",
        "detect": {"failures": [{"id": "x", "detail": f"leaked {secret}"}]},
    }), encoding="utf-8")
    monkeypatch.setattr(mod, "OUT", out)
    monkeypatch.setattr(mod, "BASE", base)
    assert mod.main(["--write"]) == 0
    written = next(base.glob("*.json")).read_text(encoding="utf-8")
    assert secret not in written
    json.loads(written)


def _failure(vid, *, detail="leaked", error=None):
    return {
        "id": vid,
        "kind": "positive",
        "category": "cloud",
        "detail": detail,
        "missed": [],
        "spans": 0,
        "false_rules": [],
        "error": error,
    }


def _write_result(directory, failures):
    directory.mkdir(parents=True)
    (directory / "eng.json").write_text(json.dumps({
        "adapter": "eng",
        "mode": "offline",
        "version": "1.0",
        "started_at": "2026-12-01T10:00:00",
        "detect": {"failures": failures},
        "skipped": "",
    }), encoding="utf-8")


def _run_diff(tmp_path, monkeypatch, capsys, *, before, after, known_ids):
    before_dir, after_dir = tmp_path / "before", tmp_path / "after"
    _write_result(before_dir, before)
    _write_result(after_dir, after)
    if known_ids is None:
        def _raise():
            raise RuntimeError("vectors unavailable")
        monkeypatch.setattr(vectors, "load_positives", _raise)
    else:
        monkeypatch.setattr(
            vectors, "load_positives",
            lambda: [{"id": vid} for vid in sorted(known_ids)],
        )
    monkeypatch.setattr(vectors, "load_traps", lambda: [])
    # 本组只验 CLI 出口；已知样本表固定为空，避免依赖本机向量集状态。
    monkeypatch.setattr(known_secrets, "known_secrets", lambda: ())
    code = cli.main([
        "--diff", str(before_dir), str(after_dir),
        "--out", str(tmp_path / "out"),
    ])
    return code, capsys.readouterr()


def test_diff_stdout_is_scrubbed(tmp_path, monkeypatch, capsys):
    secret = "AKIA" + "IOSFODNN7EXAMPLE"
    code, captured = _run_diff(
        tmp_path, monkeypatch, capsys,
        before=[],
        after=[_failure("tp-x", detail=f"leaked {secret}")],
        known_ids={"tp-x"},
    )
    assert code == 1
    assert secret not in captured.out
    assert "<redacted:aws:" in captured.out


@pytest.mark.parametrize(
    ("before", "after", "known_ids"),
    [
        # regressions: MASKED -> LEAK
        ([], [_failure("tp-x")], {"tp-x"}),
        # new_errors: MASKED -> ERROR
        ([], [_failure("tp-x", detail="", error="ValueError: bad")], {"tp-x"}),
        # vanished: LEAK -> MISSING
        ([_failure("tp-gone")], [], {"tp-x"}),
        # unresolved: LEAK -> UNKNOWN（拿不到向量全集）
        ([_failure("tp-x")], [], None),
    ],
    ids=["regression", "new-error", "vanished", "unresolved"],
)
def test_diff_blocking_categories_exit_1(
        tmp_path, monkeypatch, capsys, before, after, known_ids):
    code, _captured = _run_diff(
        tmp_path, monkeypatch, capsys,
        before=before, after=after, known_ids=known_ids,
    )
    assert code == 1


def test_diff_fix_only_exits_0(tmp_path, monkeypatch, capsys):
    code, _captured = _run_diff(
        tmp_path, monkeypatch, capsys,
        before=[_failure("tp-x")], after=[], known_ids={"tp-x"},
    )
    assert code == 0


def test_existing_default_vectors_are_verified(tmp_path, monkeypatch):
    positives = tmp_path / "positives.jsonl"
    traps = tmp_path / "traps.jsonl"
    positives.write_text(
        json.dumps({"id": "tp-x", "category": "cloud", "secret": "before"})
        + "\n",
        encoding="utf-8",
    )
    traps.write_text(
        json.dumps({"id": "tr-x", "category": "cloud"}) + "\n",
        encoding="utf-8",
    )
    lock = tmp_path / "vectors.lock.json"
    lock.write_text(json.dumps(vectors.build_lock(tmp_path)), encoding="utf-8")

    # 文件预先存在且内容已被改：不能因为不是本次生成就跳过 lock。
    positives.write_text(
        json.dumps({"id": "tp-x", "category": "cloud", "secret": "after"})
        + "\n",
        encoding="utf-8",
    )
    monkeypatch.setattr(vectors, "DEFAULT_VECTORS", tmp_path)
    monkeypatch.setattr(vectors, "_LOCK", lock)
    monkeypatch.setattr(vectors, "_VERIFIED", set())
    monkeypatch.delenv("REDACT_AUDIT_VECTORS", raising=False)

    with pytest.raises(vectors.VectorsTampered):
        vectors.load_positives()


@pytest.mark.parametrize(
    "adapter",
    ["*", "?", "bad[abc]", "bad/name", "../victim", "..", 123],
)
def test_update_baseline_rejects_unsafe_adapter_name(
        tmp_path, monkeypatch, capsys, adapter):
    spec = importlib.util.spec_from_file_location(
        "update_baseline", REPO / "scripts" / "update_baseline.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    out, base = tmp_path / "out", tmp_path / "baseline"
    out.mkdir()
    base.mkdir()
    victim = base / "victim-2026-01-01T000000.json"
    victim.write_text(json.dumps({
        "adapter": "victim", "started_at": "2026-01-01T00:00:00",
    }), encoding="utf-8")
    (out / "result.json").write_text(json.dumps({
        "adapter": adapter, "started_at": "2026-01-02T00:00:00",
        "detect": {"failures": []},
    }), encoding="utf-8")
    monkeypatch.setattr(mod, "OUT", out)
    monkeypatch.setattr(mod, "BASE", base)

    assert mod.main(["--write"]) == 2
    assert victim.exists()
    assert "adapter 名不安全" in capsys.readouterr().err


def test_known_secrets_degradation_warns(monkeypatch):
    def boom():
        raise RuntimeError("no vectors")

    monkeypatch.setattr(vectors, "load_positives", boom)
    known_secrets.reset_cache()
    try:
        with pytest.warns(RuntimeWarning, match="degraded to shape rules only"):
            assert known_secrets.scrub_known("anything at all") == "anything at all"
    finally:
        known_secrets.reset_cache()


def test_diff_non_dict_json_is_usage_error_not_crash(
        tmp_path, monkeypatch, capsys):
    before, after = tmp_path / "before", tmp_path / "after"
    before.mkdir()
    after.mkdir()
    (before / "eng.json").write_text("[]", encoding="utf-8")
    (after / "eng.json").write_text('"not a result"', encoding="utf-8")
    monkeypatch.setattr(vectors, "load_positives", lambda: [{"id": "tp-x"}])
    monkeypatch.setattr(vectors, "load_traps", lambda: [])
    monkeypatch.setattr(known_secrets, "known_secrets", lambda: ())

    code = cli.main([
        "--diff", str(before), str(after),
        "--out", str(tmp_path / "out"),
    ])
    captured = capsys.readouterr()
    assert code == 2
    assert "顶层不是对象" in captured.err
    assert "没有可比的共同引擎" in captured.err
    assert "Traceback" not in captured.err
