"""Wiring. Builds the audit log, policy engine, approval queue and backend once,
and hands the agent only its two narrow callables."""
from __future__ import annotations

from dataclasses import dataclass
from datetime import date, datetime
from typing import Callable

from .agent import Agent
from .approval import ApprovalQueue
from .audit import AuditLog
from .config import Policy, Settings, load_policy
from .google.base import GoogleBackend
from .llm.base import LLMClient
from .policy import PolicyEngine


@dataclass
class Runtime:
    settings: Settings
    policy: Policy
    audit: AuditLog
    engine: PolicyEngine
    queue: ApprovalQueue
    backend: GoogleBackend

    def new_agent(self, llm: LLMClient, today: Callable[[], date] = date.today) -> Agent:
        queue = self.queue

        def submit_proposal(ev, session_id):  # the agent's only write-side capability
            return queue.submit(ev, session_id)

        return Agent(llm, read_sheet=self.backend.read_sheet, submit_proposal=submit_proposal,
                     engine=self.engine, audit=self.audit, max_steps=self.policy.max_agent_steps, today=today)


def make_backend(settings: Settings) -> GoogleBackend:
    if settings.google_backend == "mock":
        from .google.mock import MockGoogleBackend
        return MockGoogleBackend()
    if settings.google_backend == "real":
        from .google.real import RealGoogleBackend
        return RealGoogleBackend.from_settings(settings)
    raise ValueError(f"unknown GOOGLE_BACKEND {settings.google_backend!r}")


def build_runtime(settings: Settings, *, backend: GoogleBackend | None = None, policy: Policy | None = None,
                  clock: Callable[[], datetime] | None = None, announce_on_exit: bool = True,
                  fsync: bool = True) -> Runtime:
    policy = policy or load_policy(settings.policy_path)
    audit = AuditLog(settings.audit_log_path, announce_on_exit=announce_on_exit, fsync=fsync)
    backend = backend or make_backend(settings)
    engine = PolicyEngine(policy, audit)
    rt_holder: list[Runtime] = []
    kw = {"clock": clock} if clock else {}
    # The queue asks for the CURRENT policy at execution time (runtime.policy may be reloaded).
    queue = ApprovalQueue(lambda: rt_holder[0].policy, backend, audit, **kw)
    rt = Runtime(settings, policy, audit, engine, queue, backend)
    rt_holder.append(rt)
    audit.append("runtime_start", llm_provider=settings.llm_provider, google_backend=settings.google_backend,
                 policy=policy.model_dump(mode="json"))
    return rt
