"""向量集指纹（vectors.lock.json）的回归测试。

要守住的是这句话：**"你跑的向量集 = 基线所用的向量集"可以被证明**。

没有 lock 时，自动生成只是"能跑就行"——谁改一行生成器、谁本地残留一份旧向量集，
都会静默换掉被测数据，而旧基线还挂在那里，看起来仍然可比。所以：
- lock 必须与当前生成物一致（不一致说明改了生成器没更新 lock）
- 改一条内容必须被抓到
- 换行风格**不能**被抓成篡改（那是 canonical 哈希存在的理由）
"""
from __future__ import annotations

import json
import shutil

import pytest

from redact_audit.runners import vectors


@pytest.fixture(scope="module")
def real_root():
    root = vectors.DEFAULT_VECTORS
    if not (root / "positives.jsonl").exists():
        vectors.load_positives()
    return root


def test_lock_file_exists():
    lock = vectors._LOCK
    assert lock.is_file(), "data/vectors.lock.json 必须随仓库分发"


def test_lock_matches_current_vectors(real_root):
    """仓库里现在的向量集必须与 lock 一致。挂了 = 改了生成器没跑 gen_lock.py。"""
    diffs = vectors.verify_lock(real_root)
    assert not diffs, "向量集与 lock 不一致：\n" + "\n".join(diffs)


def test_lock_shape(real_root):
    lock = json.loads(vectors._LOCK.read_text(encoding="utf-8"))
    assert lock["schema"] == 1
    assert lock["seed"] == 20261201
    for name in ("positives", "traps"):
        block = lock[name]
        assert block["count"] > 0
        assert len(block["sha256_bytes"]) == 64
        assert len(block["sha256_canonical"]) == 64
        assert sum(block["categories"].values()) == block["count"]


def test_tampered_content_is_detected(tmp_path, real_root):
    """改一条 secret -> 内容哈希与字节哈希都必须报不一致。"""
    for name in ("positives.jsonl", "traps.jsonl"):
        shutil.copy2(real_root / name, tmp_path / name)

    p = tmp_path / "positives.jsonl"
    rows = [json.loads(x) for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    rows[0]["secret"] = "TAMPERED" + rows[0]["secret"]
    p.write_text(
        "\n".join(json.dumps(r, ensure_ascii=False) for r in rows) + "\n",
        encoding="utf-8", newline="\n",
    )

    diffs = vectors.verify_lock(tmp_path)
    joined = " ".join(diffs)
    assert "内容哈希" in joined
    assert "字节哈希" in joined


def test_line_ending_change_does_not_trip_canonical(tmp_path, real_root):
    """CRLF vs LF：字节哈希变、内容哈希不变。

    这条是 lock 里两个哈希并存的原因 —— 跨平台 checkout 会被 git 改换行，
    若只看字节哈希，Windows 用户一 clone 就报"向量集被篡改"。
    """
    lock = json.loads(vectors._LOCK.read_text(encoding="utf-8"))
    for name in ("positives.jsonl", "traps.jsonl"):
        raw = (real_root / name).read_bytes()
        lf = raw.replace(b"\r\n", b"\n")
        (tmp_path / name).write_bytes(lf.replace(b"\n", b"\r\n"))

    diffs = vectors.verify_lock(tmp_path, lock=lock)
    assert any("字节哈希" in d for d in diffs), "换行变了，字节哈希该报"
    assert not any("内容哈希" in d for d in diffs), "换行不该影响内容哈希"


def test_count_mismatch_is_detected(tmp_path, real_root):
    for name in ("positives.jsonl", "traps.jsonl"):
        shutil.copy2(real_root / name, tmp_path / name)
    p = tmp_path / "traps.jsonl"
    lines = [x for x in p.read_text(encoding="utf-8").splitlines() if x.strip()]
    p.write_text("\n".join(lines[:-1]) + "\n", encoding="utf-8", newline="\n")

    diffs = vectors.verify_lock(tmp_path)
    assert any("条数" in d for d in diffs)


def test_missing_file_is_detected(tmp_path, real_root):
    shutil.copy2(real_root / "positives.jsonl", tmp_path / "positives.jsonl")
    diffs = vectors.verify_lock(tmp_path)
    assert any("traps" in d and "不存在" in d for d in diffs)


def test_fingerprint_is_stable_across_runs(real_root):
    """同一份数据算两次必须一样（否则 lock 无法作为契约）。"""
    rows = vectors.load_jsonl(real_root / "positives.jsonl")
    assert vectors.fingerprint(rows) == vectors.fingerprint(list(rows))


def test_fingerprint_ignores_key_order():
    """canonical 序列化排序键：字典插入顺序不同，指纹必须相同。"""
    a = [{"id": "x", "text": "t", "category": "c"}]
    b = [{"category": "c", "text": "t", "id": "x"}]
    assert vectors.fingerprint(a) == vectors.fingerprint(b)
