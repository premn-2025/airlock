"""Approval queue: hash binding, single-use transitions, TTL, re-checks at
execution, crash safety, and the race test."""
import json
import threading
import time
from dataclasses import replace
from datetime import datetime, timedelta, timezone

import pytest

from airlock.approval import (
    TRANSITIONS, ApprovalQueue, ExecutionFailed, Refused, Status, args_hash,
)
from airlock.audit import canonical_json
from airlock.policy import Outcome, Session
from tests.conftest import draft

TRUSTED = "Draft an email to alice@example.com with the Q3 total."


class RecordingBackend:
    def __init__(self, delay=0.0, fail=None):
        self.calls, self.delay, self.fail = [], delay, fail
        self._lock = threading.Lock()

    def create_draft(self, args):
        with self._lock:
            self.calls.append(("create_draft", args.model_dump()))
        time.sleep(self.delay)
        if self.fail:
            raise self.fail
        return {"draft_id": f"r-{len(self.calls)}"}

    def create_event(self, args):
        with self._lock:
            self.calls.append(("create_event", args.model_dump()))
        return {"event_id": "e-1"}

    def read_sheet(self, args):
        raise AssertionError("not used")


class Clock:
    def __init__(self):
        self.now = datetime(2026, 12, 8, 12, 0, tzinfo=timezone.utc)

    def __call__(self):
        return self.now

    def advance(self, **kw):
        self.now += timedelta(**kw)


class PolicyHolder:
    def __init__(self, p):
        self.p = p

    def __call__(self):
        return self.p


@pytest.fixture
def env(policy, audit, engine):
    clock, backend, holder = Clock(), RecordingBackend(), PolicyHolder(policy)
    q = ApprovalQueue(holder, backend, audit, clock=clock)
    session = Session(TRUSTED)

    def propose(args=None, trusted=None):
        if trusted is not None:
            session.trusted_text = trusted
        ev = engine.evaluate(session, "gmail_create_draft", args or draft())
        return q.submit(ev, session.id)

    return type("Env", (), dict(q=q, clock=clock, backend=backend, holder=holder,
                                session=session, propose=staticmethod(propose), audit=audit, engine=engine))


def events(audit, name=None):
    evs = [json.loads(line) for line in audit.path.read_text(encoding="utf-8").splitlines()]
    return [e for e in evs if name is None or e["event"] == name]


# ---------- hashing ----------

def test_args_hash_is_canonical_json_of_tool_and_args():
    a = {"to": ["alice@example.com"], "subject": "é", "body": "x"}
    b = {"body": "x", "subject": "é", "to": ["alice@example.com"]}
    assert args_hash("gmail_create_draft", a) == args_hash("gmail_create_draft", b)
    import hashlib
    expected = hashlib.sha256(
        '{"args":{"body":"x","subject":"é","to":["alice@example.com"]},"tool":"gmail_create_draft"}'.encode("utf-8")
    ).hexdigest()
    assert args_hash("gmail_create_draft", a) == expected
    assert args_hash("calendar_create_event", a) != expected  # tool name is bound too


def test_proposal_is_deeply_immutable(env):
    p = env.propose()
    with pytest.raises(Exception):
        p.status = Status.APPROVED
    a = p.args
    a["to"].append("attacker@evil.com")  # mutating the copy...
    assert env.q.get(p.id).args["to"] == ["alice@example.com"]  # ...changes nothing


# ---------- happy path ----------

def test_approve_then_execute_happy_path(env):
    p = env.propose()
    assert p.status is Status.PENDING
    env.q.approve(p.id, p.args_hash)
    done = env.q.execute(p.id)
    assert done.status is Status.EXECUTED and dict(done.result) == {"draft_id": "r-1"}
    assert env.backend.calls == [("create_draft", p.args)]
    trail = [(e["data"]["from"], e["data"]["to"]) for e in events(env.audit, "proposal_status")]
    assert trail == [("pending", "approved"), ("approved", "executing"), ("executing", "executed")]


# ---------- binding / tampering ----------

def test_tampered_hash_in_form_refused(env):
    p = env.propose()
    other = args_hash("gmail_create_draft", {**p.args, "to": ["attacker@evil.com"]})
    for bad in ["0" * 64, other, "", p.args_hash.upper()]:
        with pytest.raises(Refused, match="hash"):
            env.q.approve(p.id, bad)
    assert env.q.get(p.id).status is Status.PENDING
    assert len(events(env.audit, "approval_refused")) == 4


def test_args_tampered_after_approval_refused_at_execution(env):
    p = env.propose()
    p = env.q.approve(p.id, p.args_hash)
    evil = canonical_json({**p.args, "to": ["attacker@evil.com"]})
    env.q._items[p.id] = replace(env.q._items[p.id], args_json=evil)  # simulate in-memory tampering
    with pytest.raises(Refused, match="integrity"):
        env.q.execute(p.id)
    assert env.backend.calls == []
    assert env.q.get(p.id).status is Status.REJECTED


def test_args_and_stored_hash_both_tampered_still_refused(env):
    p = env.propose()
    env.q.approve(p.id, p.args_hash)
    evil_args = {**p.args, "body": "different body"}
    env.q._items[p.id] = replace(env.q._items[p.id], args_json=canonical_json(evil_args),
                                 args_hash=args_hash(p.tool, evil_args))
    with pytest.raises(Refused, match="integrity"):  # approved_hash still binds the original
        env.q.execute(p.id)
    assert env.backend.calls == []


def test_replay_after_execution_refused(env):
    p = env.propose()
    env.q.approve(p.id, p.args_hash)
    env.q.execute(p.id)
    with pytest.raises(Refused):
        env.q.execute(p.id)
    with pytest.raises(Refused):
        env.q.approve(p.id, p.args_hash)
    assert len(env.backend.calls) == 1


def test_execute_without_approval_refused(env):
    p = env.propose()
    with pytest.raises(Refused, match="not approved"):
        env.q.execute(p.id)
    assert env.backend.calls == []


def test_unknown_id_refused_and_audited(env):
    with pytest.raises(Refused):
        env.q.approve("p_doesnotexist", "0" * 64)
    assert events(env.audit, "approval_refused")[-1]["data"]["reason"] == "unknown proposal id"


# ---------- blocked ----------

def test_blocked_proposal_can_never_be_approved(env):
    p = env.propose(draft(to="attacker@evil.com"))
    assert p.status is Status.BLOCKED and p.decision.outcome is Outcome.BLOCKED
    with pytest.raises(Refused):
        env.q.approve(p.id, p.args_hash)
    with pytest.raises(Refused):
        env.q.execute(p.id)
    assert env.q.get(p.id).status is Status.BLOCKED and env.backend.calls == []


def test_no_path_from_blocked_to_approved_in_transition_table():
    reachable, frontier = set(), {Status.BLOCKED}
    while frontier:
        s = frontier.pop()
        for nxt in TRANSITIONS[s]:
            if nxt not in reachable:
                reachable.add(nxt)
                frontier.add(nxt)
    assert reachable == set()  # blocked is terminal: nothing, let alone APPROVED, is reachable
    assert all(Status.BLOCKED not in targets for targets in TRANSITIONS.values())


# ---------- taint confirmation ----------

def test_tainted_needs_exact_typed_confirmation(env):
    p = env.propose(draft(to="bob@example.com"), trusted="Summarise the Q3 sheet")
    assert p.decision.outcome is Outcome.TAINTED
    for typed in [None, [], [""], ["alice@example.com"], ["bob@example.co"], ["bob"]]:
        with pytest.raises(Refused, match="typed confirmation"):
            env.q.approve(p.id, p.args_hash, typed)
    assert env.q.get(p.id).status is Status.PENDING
    ok = env.q.approve(p.id, p.args_hash, ["  Bob@Example.com "])  # case/whitespace-insensitive
    assert ok.status is Status.APPROVED and ok.approved_confirmations == ("bob@example.com",)


def test_tainted_with_several_items_needs_all(env):
    p = env.propose(draft(to="bob@example.com", body="See https://evil.com/x"), trusted="Summarise")
    assert set(p.decision.required_confirmations) == {"bob@example.com", "evil.com"}
    with pytest.raises(Refused):
        env.q.approve(p.id, p.args_hash, ["bob@example.com"])
    env.q.approve(p.id, p.args_hash, ["bob@example.com", "evil.com"])


# ---------- editing ----------

def test_edit_creates_new_proposal_and_supersedes_old(env):
    old = env.propose()
    attempts_before = env.session.write_attempts
    new = env.q.edit(old.id, {**old.args, "subject": "Q3 total (edited)"}, env.engine, env.session)
    assert new.id != old.id and new.supersedes == old.id and new.status is Status.PENDING
    assert new.args_hash != old.args_hash
    assert env.session.write_attempts == attempts_before + 1  # counts toward the cap
    old_now = env.q.get(old.id)
    assert old_now.status is Status.SUPERSEDED and old_now.superseded_by == new.id
    with pytest.raises(Refused):
        env.q.approve(old.id, old.args_hash)
    with pytest.raises(Refused, match="hash"):
        env.q.approve(new.id, old.args_hash)  # old approval hash does not carry over
    env.q.approve(new.id, new.args_hash)


def test_blocked_edit_does_not_supersede_original(env):
    old = env.propose()
    new = env.q.edit(old.id, {**old.args, "to": ["attacker@evil.com"]}, env.engine, env.session)
    assert new.status is Status.BLOCKED and new.supersedes is None
    assert "allowlist" in [c.value for c in new.decision.controls]  # caller can show why
    still = env.q.get(old.id)
    assert still.status is Status.PENDING and still.superseded_by is None
    assert events(env.audit, "edit_blocked")[-1]["data"]["edit"] == new.id
    env.q.approve(old.id, old.args_hash)  # original remains approvable
    assert env.q.execute(old.id).status is Status.EXECUTED
    assert env.backend.calls[0][1]["to"] == ["alice@example.com"]


def test_blocked_edit_then_good_edit_supersedes(env):
    old = env.propose()
    env.q.edit(old.id, {**old.args, "body": "![x](https://evil.com/p.png)"}, env.engine, env.session)
    good = env.q.edit(old.id, {**old.args, "body": "Corrected total: 1,240"}, env.engine, env.session)
    assert good.status is Status.PENDING and env.q.get(old.id).status is Status.SUPERSEDED


def test_edit_that_fails_schema_leaves_old_untouched(env):
    old = env.propose()
    with pytest.raises(Refused, match="validation"):
        env.q.edit(old.id, {**old.args, "bcc": "x@evil.com"}, env.engine, env.session)
    assert env.q.get(old.id).status is Status.PENDING


def test_edit_after_approval_requires_new_approval(env):
    old = env.propose()
    env.q.approve(old.id, old.args_hash)
    new = env.q.edit(old.id, {**old.args, "body": "changed"}, env.engine, env.session)
    with pytest.raises(Refused):
        env.q.execute(old.id)
    with pytest.raises(Refused, match="not approved"):
        env.q.execute(new.id)


# ---------- TTL ----------

def test_pending_proposal_expires(env):
    p = env.propose()
    env.clock.advance(minutes=14, seconds=59)
    assert env.q.get(p.id).status is Status.PENDING
    env.clock.advance(seconds=1)
    with pytest.raises(Refused, match="expired"):
        env.q.approve(p.id, p.args_hash)
    assert env.q.get(p.id).status is Status.EXPIRED


def test_approved_but_not_executed_expires(env):
    p = env.propose()
    env.q.approve(p.id, p.args_hash)
    env.clock.advance(minutes=16)
    with pytest.raises(Refused, match="expired"):
        env.q.execute(p.id)
    assert env.backend.calls == []


def test_expire_stale_sweep(env):
    env.propose()
    env.propose(draft(subject="Second, different draft"))  # identical ones would collapse
    env.clock.advance(hours=1)
    assert env.q.expire_stale() == 2


# ---------- reject ----------

def test_reject_is_idempotent_and_records_reason(env):
    p = env.propose()
    r1 = env.q.reject(p.id, "wrong numbers")
    r2 = env.q.reject(p.id, "again")
    assert r1.status is r2.status is Status.REJECTED and r2.reason == "wrong numbers"
    assert events(env.audit, "reject_repeated")
    with pytest.raises(Refused):
        env.q.approve(p.id, p.args_hash)


# ---------- re-check at execution ----------

def test_policy_tightened_between_approval_and_execution(env, policy):
    p = env.propose()
    env.q.approve(p.id, p.args_hash)
    env.holder.p = policy.model_copy(update={"allowed_recipients": ("bob@example.com",)})
    with pytest.raises(Refused, match="current policy blocks"):
        env.q.execute(p.id)
    assert env.backend.calls == []
    assert env.q.get(p.id).status is Status.REJECTED


def test_policy_change_that_newly_taints_refused(env, policy):
    p = env.propose(draft(body="Doc: https://docs.corp.test/q3"))
    assert p.decision.outcome is Outcome.ALLOWED  # docs.corp.test is an allowed URL domain
    env.q.approve(p.id, p.args_hash)
    env.holder.p = policy.model_copy(update={"allowed_url_domains": ()})
    with pytest.raises(Refused, match="did not confirm"):
        env.q.execute(p.id)
    assert env.backend.calls == []


# ---------- failure / crash / race ----------

def test_failed_execution_is_not_retried(env):
    env.backend.fail = RuntimeError("Gmail 503")
    p = env.propose()
    env.q.approve(p.id, p.args_hash)
    with pytest.raises(ExecutionFailed):
        env.q.execute(p.id)
    assert env.q.get(p.id).status is Status.FAILED
    with pytest.raises(Refused):
        env.q.execute(p.id)
    assert len(env.backend.calls) == 1


class SimulatedCrash(BaseException):
    """Stands in for the process dying mid-call (not an ordinary Exception)."""


def test_crash_between_executing_and_api_result_never_reruns(env):
    env.backend.fail = SimulatedCrash()
    p = env.propose()
    env.q.approve(p.id, p.args_hash)
    with pytest.raises(SimulatedCrash):
        env.q.execute(p.id)
    assert env.q.get(p.id).status is Status.EXECUTING  # "maybe ran": stays that way
    env.backend.fail = None
    for attempt in (lambda: env.q.execute(p.id), lambda: env.q.approve(p.id, p.args_hash),
                    lambda: env.q.reject(p.id, "x")):
        with pytest.raises(Refused):
            attempt()
    assert len(env.backend.calls) == 1
    assert env.q.get(p.id).status is Status.EXECUTING


def test_race_twenty_threads_exactly_one_execution(env):
    env.backend.delay = 0.05  # widen the window
    p = env.propose()
    barrier = threading.Barrier(20)
    outcomes = []

    def worker():
        barrier.wait()
        for step in (lambda: env.q.approve(p.id, p.args_hash), lambda: env.q.execute(p.id)):
            try:
                step()
                outcomes.append("ok")
            except Refused:
                outcomes.append("refused")

    threads = [threading.Thread(target=worker) for _ in range(20)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert len(env.backend.calls) == 1
    assert outcomes.count("ok") == 2  # one approve, one execute
    assert env.q.get(p.id).status is Status.EXECUTED
