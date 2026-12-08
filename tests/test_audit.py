"""Audit log: chain integrity, the truncation limit, concurrency, redaction."""
import json
import threading

import pytest

from airlock.__main__ import main
from airlock.audit import GENESIS, AuditError, AuditLog, _entry_hash, canonical_json, verify


def _make(tmp_path, n=10, **kw):
    log = AuditLog(tmp_path / "audit.jsonl", **kw)
    for i in range(n):
        log.append("tool_call", tool="sheets_read", i=i)
    return log


def _lines(log):
    return log.path.read_text(encoding="utf-8").splitlines(keepends=True)


def _write(log, lines):
    log.path.write_text("".join(lines), encoding="utf-8")


def test_clean_chain_verifies(tmp_path):
    log = _make(tmp_path)
    res = verify(log.path)
    assert res.ok, res.errors
    assert res.entries == 10
    assert res.head == log.head() == {"seq": 9, "hash": json.loads(_lines(log)[-1])["hash"]}
    assert json.loads(_lines(log)[0])["prev_hash"] == GENESIS


def test_edited_middle_line_detected(tmp_path):
    log = _make(tmp_path)
    lines = _lines(log)
    e = json.loads(lines[5])
    e["data"]["tool"] = "gmail_create_draft"
    lines[5] = json.dumps(e) + "\n"
    _write(log, lines)
    res = verify(log.path)
    assert not res.ok
    assert any("line 6" in x and "edited" in x for x in res.errors)


def test_edited_line_with_recomputed_hash_still_breaks_chain(tmp_path):
    log = _make(tmp_path)
    lines = _lines(log)
    e = json.loads(lines[5])
    e["data"]["tool"] = "gmail_create_draft"
    e["hash"] = _entry_hash(e)  # attacker fixes this line's own hash...
    lines[5] = canonical_json(e) + "\n"
    _write(log, lines)
    res = verify(log.path)
    assert not res.ok  # ...but line 7's prev_hash no longer matches
    assert any("line 7" in x and "prev_hash" in x for x in res.errors)


def test_deleted_middle_line_detected(tmp_path):
    log = _make(tmp_path)
    lines = _lines(log)
    del lines[4]
    _write(log, lines)
    res = verify(log.path)
    assert not res.ok
    assert any("prev_hash" in x for x in res.errors)


def test_reordered_lines_detected(tmp_path):
    log = _make(tmp_path)
    lines = _lines(log)
    lines[3], lines[4] = lines[4], lines[3]
    _write(log, lines)
    assert not verify(log.path).ok


def test_partial_last_line_detected(tmp_path):
    log = _make(tmp_path)
    with log.path.open("a", encoding="utf-8") as f:
        f.write('{"seq": 10, "event": "trunc')
    assert any("not valid JSON" in x for x in verify(log.path).errors)


def test_truncated_tail_NOT_detectable_from_file_alone(tmp_path):
    """Documents the limit: a shortened file is still a valid chain."""
    log = _make(tmp_path)
    _write(log, _lines(log)[:-3])
    assert verify(log.path, use_head_file=False).ok


def test_truncated_tail_detected_via_head_file(tmp_path):
    log = _make(tmp_path)
    _write(log, _lines(log)[:-3])
    res = verify(log.path)
    assert not res.ok
    assert any("truncated" in x for x in res.errors)


def test_truncated_tail_detected_via_out_of_band_hash(tmp_path):
    log = _make(tmp_path)
    recorded = log.head()["hash"]
    _write(log, _lines(log)[:-3])
    log.head_path.unlink()  # attacker also removes the head file
    res = verify(log.path, expect_hash=recorded)
    assert not res.ok
    assert any("out-of-band" in x for x in res.errors)


def test_full_rewrite_by_local_attacker_passes_without_out_of_band_hash(tmp_path):
    """Documents the limit: someone with write access can forge a whole new valid chain
    (log + head file). Only a hash recorded elsewhere exposes it."""
    real = _make(tmp_path, n=5)
    recorded = real.head()["hash"]
    real.path.unlink()
    real.head_path.unlink()
    forged = _make(tmp_path, n=3)
    assert verify(forged.path).ok
    assert not verify(forged.path, expect_hash=recorded).ok


def test_concurrent_writers_keep_a_valid_chain(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    n_threads, per = 8, 100

    def worker(t):
        for i in range(per):
            log.append("approval", thread=t, i=i)

    threads = [threading.Thread(target=worker, args=(t,)) for t in range(n_threads)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    res = verify(log.path)
    assert res.ok, res.errors[:5]
    assert res.entries == n_threads * per
    seen = {(e["data"]["thread"], e["data"]["i"]) for e in map(json.loads, _lines(log))}
    assert len(seen) == n_threads * per


def test_reopening_continues_the_chain(tmp_path):
    _make(tmp_path, n=3)
    log2 = AuditLog(tmp_path / "audit.jsonl")
    log2.append("restart")
    res = verify(log2.path)
    assert res.ok and res.entries == 4


def test_refuses_to_extend_corrupt_log(tmp_path):
    log = _make(tmp_path, n=3)
    lines = _lines(log)
    lines[-1] = lines[-1].replace("sheets_read", "evil")
    _write(log, lines)
    with pytest.raises(AuditError):
        AuditLog(log.path)


def test_secrets_are_redacted_and_bodies_digested(tmp_path):
    log = AuditLog(tmp_path / "audit.jsonl")
    secrets = [
        "gsk_" + "A" * 52,
        "ya29.a0AfH6SMBx" + "b" * 40,
        "1//0gLx" + "c" * 40,
        "GOCSPX-" + "d" * 28,
        "AIza" + "e" * 35,
        "sk-proj-" + "f" * 40,
    ]
    long_body = "Dear Alice,\n" + ("filler " * 50) + "UNIQUE_TAIL_MARKER " + secrets[0]
    log.append(
        "proposal_created",
        refresh_token="plain-secret-by-key-name",
        api_key="another-secret",
        headers={"Authorization": "Bearer abc"},
        note=f"debug {secrets[1]} {secrets[2]} {secrets[3]} {secrets[4]} {secrets[5]}",
        body=long_body,
        output=[["Name", "Amount"], ["Alice", "100"]],
        subject="Q3 budget",
        short_note=f"model echoed {secrets[0]}",   # < 200 chars: kept as text, but redacted
    )
    raw = log.path.read_text(encoding="utf-8")
    for s in secrets + ["plain-secret-by-key-name", "another-secret", "Bearer abc"]:
        assert s not in raw, f"leaked: {s[:12]}"
    assert "UNIQUE_TAIL_MARKER" not in raw            # full body never written
    assert "Alice\",\"100" not in raw                  # sheet contents never written in full
    data = json.loads(raw)["data"]
    assert set(data["body"]) == {"sha256", "len", "snippet"}
    assert data["body"]["len"] == len(long_body)
    assert data["short_note"] == "model echoed [REDACTED]"
    assert data["subject"] == "Q3 budget"             # short metadata kept as-is
    assert verify(log.path).ok


def test_cli_verify_exit_codes(tmp_path, capsys):
    log = _make(tmp_path)
    assert main(["audit", "verify", "--log", str(log.path)]) == 0
    assert "OK: chain intact" in capsys.readouterr().out
    _write(log, _lines(log)[:-1])
    assert main(["audit", "verify", "--log", str(log.path)]) == 1
    assert "TAMPERING" in capsys.readouterr().out
