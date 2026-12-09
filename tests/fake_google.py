"""Recording fakes for googleapiclient service objects.

They accept ANY method chain (so a stray `.send()` or `.patch()` would be
recorded, not crash with AttributeError) and record every call and every
`.execute(...)`. Tests then assert on exactly what was called.
"""
from __future__ import annotations

from typing import Any


class _Request:
    def __init__(self, svc: "FakeService", path: tuple[str, ...], kwargs: dict[str, Any]):
        self._svc, self._path, self._kwargs = svc, path, kwargs

    def __getattr__(self, attr: str) -> "_Method":
        return _Method(self._svc, self._path + (attr,))

    def execute(self, **kw: Any) -> Any:
        dotted = ".".join(self._path)
        self._svc.log.append(("execute", self._svc.name, dotted, self._kwargs, kw))
        effect = self._svc.responses.get(dotted)
        if isinstance(effect, BaseException):
            raise effect
        return effect() if callable(effect) else (effect if effect is not None else {})


class _Method:
    def __init__(self, svc: "FakeService", path: tuple[str, ...]):
        self._svc, self._path = svc, path

    def __call__(self, **kwargs: Any) -> _Request:
        self._svc.log.append(("call", self._svc.name, ".".join(self._path), kwargs, None))
        return _Request(self._svc, self._path, kwargs)


class FakeService:
    def __init__(self, name: str, log: list, responses: dict[str, Any] | None = None):
        self.name, self.log, self.responses = name, log, dict(responses or {})

    def __getattr__(self, attr: str) -> _Method:
        return _Method(self, (attr,))


DEFAULT_RESPONSES = {
    "spreadsheets.values.get": {"range": "Sheet1!A1:C3", "majorDimension": "ROWS",
                                "values": [["Item", "Q3"], ["Total", "1,234"]]},
    "users.drafts.create": {"id": "r-draft-1", "message": {"id": "m-1", "threadId": "t-1"}},
    "events.insert": {"id": "evt-1", "htmlLink": "https://www.google.com/calendar/event?eid=evt-1"},
}


def fake_services(responses: dict[str, Any] | None = None):
    """-> (GoogleServices over three recording fakes, shared call log)."""
    from airlock.google.real import GoogleServices

    log: list = []
    r = {**DEFAULT_RESPONSES, **(responses or {})}
    sheets = FakeService("sheets", log, {k: v for k, v in r.items() if k.startswith("spreadsheets")})
    gmail = FakeService("gmail", log, {k: v for k, v in r.items() if k.startswith("users")})
    cal = FakeService("calendar", log, {k: v for k, v in r.items() if k.startswith("events")})
    return GoogleServices(sheets, gmail, cal), log


def executed(log) -> list[tuple[str, str]]:
    return [(svc, path) for kind, svc, path, _, _ in log if kind == "execute"]


def method_names(log) -> set[str]:
    """Every method name invoked anywhere in a chain (users, drafts, create, ...)."""
    return {part for kind, _, path, _, _ in log if kind == "call" for part in path.split(".")}
