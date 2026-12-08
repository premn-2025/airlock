"""Append-only, hash-chained JSONL audit log.

Each line is one JSON object:
    {"seq": n, "ts": ..., "event": ..., "data": {...}, "prev_hash": h(n-1), "hash": h(n)}
where hash = sha256(canonical JSON of the entry without "hash"). The first entry's
prev_hash is 64 zeros.

What the chain detects from the file alone: edited, deleted, inserted or reordered
lines. What it CANNOT detect from the file alone: dropping the last N lines (the
shortened file is still a valid chain). For that, the latest chain head (seq + hash)
is also written to a small side file (`<log>.head`) and printed on exit, so it can be
recorded out-of-band and checked with `verify --expect-hash`.

Honest limit: anyone with write access to this machine can rewrite the log, the head
file, or both, producing a perfectly valid chain. The chain makes tampering evident
against an out-of-band copy of the head; it is not tamper-proof.

What gets written: never full email bodies or sheet contents. Content-bearing fields
are reduced to {sha256, len, snippet}, long strings are digested, and anything that
looks like a credential is redacted before it reaches disk.
"""
from __future__ import annotations

import atexit
import hashlib
import json
import os
import re
import sys
import threading
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

GENESIS = "0" * 64
SNIPPET_CHARS = 80
MAX_PLAIN_STRING = 200  # longer strings are digested, whatever their key

# Fields that carry user content; always digested, never logged in full.
CONTENT_KEYS = {"body", "content", "output", "values", "text", "raw_args", "result"}
# Fields whose value is a secret by name.
SECRET_KEY_RE = re.compile(r"(token|secret|password|passwd|api[_-]?key|authorization|credential|cookie)", re.I)
# Values that look like credentials, wherever they appear.
SECRET_VALUE_RES = [
    re.compile(r"gsk_[A-Za-z0-9]{20,}"),                        # Groq
    re.compile(r"sk-(?:proj-)?[A-Za-z0-9_\-]{20,}"),            # OpenAI-style
    re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),                  # Anthropic
    re.compile(r"AIza[0-9A-Za-z_\-]{35}"),                      # Google API key
    re.compile(r"ya29\.[0-9A-Za-z_\-\.]{20,}"),                 # Google OAuth access token
    re.compile(r"1//[0-9A-Za-z_\-]{20,}"),                      # Google OAuth refresh token
    re.compile(r"GOCSPX-[0-9A-Za-z_\-]{10,}"),                  # Google OAuth client secret
    re.compile(r"eyJ[A-Za-z0-9_\-]{8,}\.eyJ[A-Za-z0-9_\-]{8,}\.[A-Za-z0-9_\-]{8,}"),  # JWT
    re.compile(r"(?i)bearer\s+[A-Za-z0-9._\-]{16,}"),
]
REDACTED = "[REDACTED]"


def canonical_json(obj: Any) -> str:
    return json.dumps(obj, sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def sha256_hex(s: str | bytes) -> str:
    return hashlib.sha256(s.encode("utf-8") if isinstance(s, str) else s).hexdigest()


def redact(s: str) -> str:
    for rx in SECRET_VALUE_RES:
        s = rx.sub(REDACTED, s)
    return s


def digest(value: Any) -> dict[str, Any]:
    """Reduce content to hash + length + short redacted snippet.

    The hash is over the raw content (so it can be matched against an approval
    hash or a re-read of the sheet); only the snippet is human-readable.
    """
    text = value if isinstance(value, str) else canonical_json(value)
    return {"sha256": sha256_hex(text), "len": len(text), "snippet": redact(text[:SNIPPET_CHARS])}


def sanitize(value: Any, key: str = "") -> Any:
    if key and SECRET_KEY_RE.search(key):
        return REDACTED
    if key in CONTENT_KEYS and value is not None:
        return digest(value)
    if isinstance(value, dict):
        return {str(k): sanitize(v, str(k)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [sanitize(v) for v in value]
    if isinstance(value, str):
        return digest(value) if len(value) > MAX_PLAIN_STRING else redact(value)
    if value is None or isinstance(value, (bool, int, float)):
        return value
    return redact(repr(value)[:MAX_PLAIN_STRING])


def _entry_hash(entry: dict[str, Any]) -> str:
    return sha256_hex(canonical_json({k: v for k, v in entry.items() if k != "hash"}))


class AuditError(RuntimeError):
    pass


class AuditLog:
    """Thread-safe appender. One lock serialises seq assignment, hashing and the write,
    so concurrent writers (FastAPI worker threads) always produce a single valid chain.
    Not safe across multiple *processes* writing the same file; Airlock runs one."""

    def __init__(self, path: str | os.PathLike, head_path: str | os.PathLike | None = None,
                 fsync: bool = True, announce_on_exit: bool = False):
        self.path = Path(path)
        self.head_path = Path(head_path) if head_path else self.path.with_name(self.path.name + ".head")
        self.fsync = fsync
        self._lock = threading.Lock()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self._seq, self._prev = self._load_tail()
        if announce_on_exit:
            atexit.register(self._announce)

    def _load_tail(self) -> tuple[int, str]:
        if not self.path.exists() or self.path.stat().st_size == 0:
            return 0, GENESIS
        last = None
        with self.path.open("r", encoding="utf-8") as f:
            for line in f:
                if line.strip():
                    last = line
        try:
            entry = json.loads(last)
            if entry["hash"] != _entry_hash(entry):
                raise ValueError("hash mismatch")
            return entry["seq"] + 1, entry["hash"]
        except Exception as e:  # refuse to extend a log whose tail is broken
            raise AuditError(f"audit log tail is corrupt ({e}); run `python -m airlock audit verify`") from None

    def append(self, event: str, **data: Any) -> dict[str, Any]:
        with self._lock:
            entry = {
                "seq": self._seq,
                "ts": datetime.now(timezone.utc).isoformat(timespec="microseconds"),
                "event": event,
                "data": sanitize(data),
                "prev_hash": self._prev,
            }
            entry["hash"] = _entry_hash(entry)
            line = canonical_json(entry) + "\n"
            # Single write() in append mode, then flush + fsync before we advance the
            # chain: a crash leaves at most one partial final line, which verify reports.
            with self.path.open("a", encoding="utf-8", newline="\n") as f:
                f.write(line)
                f.flush()
                if self.fsync:
                    os.fsync(f.fileno())
            self._write_head(entry["seq"], entry["hash"])
            self._seq, self._prev = self._seq + 1, entry["hash"]
            return entry

    def _write_head(self, seq: int, h: str) -> None:
        tmp = self.head_path.with_name(self.head_path.name + ".tmp")
        with tmp.open("w", encoding="utf-8") as f:
            f.write(canonical_json({"seq": seq, "hash": h}) + "\n")
            f.flush()
            if self.fsync:
                os.fsync(f.fileno())
        os.replace(tmp, self.head_path)  # atomic rename

    def head(self) -> dict[str, Any]:
        with self._lock:
            return {"seq": self._seq - 1, "hash": self._prev}

    def _announce(self) -> None:
        h = self.head()
        print(f"[airlock] audit chain head: seq={h['seq']} hash={h['hash']} "
              f"(record this out-of-band to detect later truncation)", file=sys.stderr)


@dataclass
class VerifyResult:
    ok: bool
    entries: int
    head: dict[str, Any] | None
    errors: list[str] = field(default_factory=list)


def verify(path: str | os.PathLike, head_path: str | os.PathLike | None = None,
           expect_hash: str | None = None, use_head_file: bool = True) -> VerifyResult:
    """Check the chain. Detects edits, deletions, insertions and reordering from the
    file alone; detects tail truncation only via the head file or `expect_hash`."""
    path = Path(path)
    errors: list[str] = []
    prev, seq, n, last = GENESIS, 0, 0, None
    with path.open("r", encoding="utf-8") as f:
        for lineno, line in enumerate(f, 1):
            if not line.strip():
                continue
            n += 1
            try:
                entry = json.loads(line)
            except json.JSONDecodeError:
                errors.append(f"line {lineno}: not valid JSON (partial write or edit)")
                continue
            if entry.get("hash") != _entry_hash(entry):
                errors.append(f"line {lineno}: content does not match its hash (edited)")
            if entry.get("prev_hash") != prev:
                errors.append(f"line {lineno}: prev_hash breaks the chain (line deleted, inserted or reordered)")
            if entry.get("seq") != seq:
                errors.append(f"line {lineno}: seq {entry.get('seq')} but expected {seq}")
            prev, seq, last = entry.get("hash"), (entry.get("seq") if isinstance(entry.get("seq"), int) else seq) + 1, entry

    head = {"seq": last["seq"], "hash": last["hash"]} if last else None

    if use_head_file:
        hp = Path(head_path) if head_path else path.with_name(path.name + ".head")
        if hp.exists():
            recorded = json.loads(hp.read_text(encoding="utf-8"))
            if head != recorded:
                errors.append(f"chain head {head} does not match head file {recorded} (tail truncated or appended)")
        else:
            errors.append(f"head file {hp} missing: tail truncation cannot be checked")
    if expect_hash and (head is None or head["hash"] != expect_hash):
        errors.append(f"chain head hash does not match the expected out-of-band hash {expect_hash}")

    return VerifyResult(ok=not errors, entries=n, head=head, errors=errors)
