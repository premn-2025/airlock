"""Identical pending proposals (same session, same args_hash, same policy outcome)
collapse into one entry."""
import pytest

from airlock.approval import Refused, Status
from airlock.llm.fake import ScriptedLLM, call, turn
from airlock.policy import Session
from tests.conftest import draft
from tests.test_approval_binding import env, events  # noqa: F401  (fixture)
from tests.test_agent_loop import TRUSTED as AGENT_TRUSTED, rt  # noqa: F401  (fixture)


def test_identical_pending_proposals_collapse(env):
    a = env.propose()
    b = env.propose()
    assert b.id == a.id
    assert len(env.q.list()) == 1
    collapsed = events(env.audit, "proposal_duplicate_collapsed")
    assert len(collapsed) == 1 and collapsed[0]["data"]["proposal"] == a.id


def test_repeats_still_count_toward_session_cap(env, policy):
    for _ in range(policy.max_proposals_per_session):
        env.propose()
    assert env.session.write_attempts == policy.max_proposals_per_session
    over = env.propose()  # one more identical attempt: the cap blocks it
    assert over.status is Status.BLOCKED and len(env.q.list()) == 2


def test_different_args_do_not_collapse(env):
    a = env.propose()
    b = env.propose(draft(subject="Something else"))
    assert a.id != b.id and len(env.q.list()) == 2


def test_other_session_does_not_collapse(env):
    a = env.propose()
    other = Session(env.session.trusted_text)
    b = env.q.submit(env.engine.evaluate(other, "gmail_create_draft", draft()), other.id)
    assert a.id != b.id


def test_no_collapse_once_original_is_no_longer_pending(env):
    a = env.propose()
    env.q.reject(a.id, "no")
    b = env.propose()
    assert b.id != a.id and b.status is Status.PENDING


def test_no_collapse_into_approved_proposal(env):
    a = env.propose()
    env.q.approve(a.id, a.args_hash)
    b = env.propose()
    assert b.id != a.id and b.status is Status.PENDING


def test_no_collapse_into_expired_proposal(env):
    a = env.propose()
    env.clock.advance(hours=1)
    b = env.propose()
    assert b.id != a.id and env.q.get(a.id).status is Status.EXPIRED


def test_different_taint_outcome_does_not_collapse(env):
    a = env.propose()  # allowed: alice is named in the trusted request
    b = env.propose(trusted="Draft the Q3 email.")  # same args, now alice is unexplained -> tainted
    assert a.id != b.id
    assert a.decision.outcome != b.decision.outcome


def test_blocked_attempts_are_never_collapsed(env):
    x = env.propose(draft(to="mallory@evil.test"))
    y = env.propose(draft(to="mallory@evil.test"))
    assert x.status is y.status is Status.BLOCKED and x.id != y.id  # every attempt stays visible


def test_noop_edit_is_refused(env):
    a = env.propose()
    with pytest.raises(Refused, match="no changes"):
        env.q.edit(a.id, a.args, env.engine, env.session)
    assert env.q.get(a.id).status is Status.PENDING


def test_agent_repeating_a_call_yields_one_proposal(rt):  # noqa: F811
    d = draft()
    llm = ScriptedLLM([turn(call("gmail_create_draft", d), call("gmail_create_draft", d)),
                       turn(call("gmail_create_draft", d))])
    res = rt.new_agent(llm).run(AGENT_TRUSTED)
    ids = {o.proposal_id for o in res.write_outcomes}
    assert len(ids) == 1 and len(rt.queue.list()) == 1
