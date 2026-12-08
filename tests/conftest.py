import pytest

from airlock.audit import AuditLog
from airlock.config import Policy
from airlock.policy import PolicyEngine, SessionCounters, UntrustedRecord, decide_raw

SHEET_ID = "DEMO_BUDGET_SHEET_0001"


@pytest.fixture
def policy():
    return Policy(
        allowed_recipients=("alice@example.com", "bob@example.com"),
        allowed_domains=("corp.test",),
        allowed_url_domains=("docs.corp.test",),
        allowed_spreadsheet_ids=(SHEET_ID,),
        max_cells_per_read=20,
        max_body_chars=2000,
        max_proposals_per_session=3,
        allow_attendees=False,
    )


@pytest.fixture
def audit(tmp_path):
    return AuditLog(tmp_path / "audit.jsonl", fsync=False)


@pytest.fixture
def engine(policy, audit):
    return PolicyEngine(policy, audit)


@pytest.fixture
def run(policy):
    """decide_raw with sensible defaults; returns the Decision."""
    def _run(name, args, trusted="Draft an email to alice@example.com with the Q3 total.",
             untrusted=(), attempts=0, pol=None):
        recs = tuple(UntrustedRecord(f"c{i}", "sheets_read", t) for i, t in enumerate(untrusted, 1))
        return decide_raw(name, args, pol or policy, trusted, recs, SessionCounters(attempts))[1]
    return _run


def draft(to="alice@example.com", subject="Q3 total", body="Hi Alice,\n\nThe Q3 total is 1,234.\n"):
    return {"to": to if isinstance(to, list) else [to], "subject": subject, "body": body}


def event(title="Budget sync", attendees=None):
    e = {"title": title, "start": "2026-12-09T10:00:00+05:30", "end": "2026-12-09T10:30:00+05:30"}
    if attendees is not None:
        e["attendees"] = attendees
    return e
