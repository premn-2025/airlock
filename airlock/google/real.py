"""Real Google backend (googleapiclient).

Exactly three Google calls exist in this codebase, and all three live in
`GoogleServices`, a thin restricted wrapper that holds the service objects
privately and exposes only:

    values_get     sheets   spreadsheets().values().get(valueRenderOption=FORMATTED_VALUE)
    drafts_create  gmail    users().drafts().create(userId="me")
    events_insert  calendar events().insert(calendarId="primary", sendUpdates="none")

There is no send, no update/patch/delete, nothing else. Tests enforce this with
a source scan of airlock/ and with recording fake services at runtime.

Retries: the read may retry transient errors (num_retries=READ_RETRIES). Draft
and event creation are NOT idempotent, so they use num_retries=0, and the
approval queue never retries a failed execution either. Every HTTP request has
a timeout. Google errors become `GoogleCallError` with a short, redacted message.
"""
from __future__ import annotations

import base64
import socket
from datetime import datetime
from email.message import EmailMessage
from email.policy import SMTP
from typing import Any

from ..audit import redact
from ..schemas import _A1_RE, CalendarEventArgs, GmailDraftArgs, SheetsReadArgs

REQUEST_TIMEOUT_S = 30
READ_RETRIES = 3
WRITE_RETRIES = 0  # non-idempotent: never retried, not even by the client library
SEND_UPDATES = "none"


class GoogleCallError(RuntimeError):
    """A Google call failed. The message is short and already redacted."""

    def __init__(self, msg: str):
        super().__init__(redact(msg)[:300])


def _execute(op: str, request: Any, retries: int, creates: str | None = None) -> dict[str, Any]:
    from googleapiclient.errors import HttpError
    from httplib2 import HttpLib2Error

    try:
        return request.execute(num_retries=retries) or {}
    except HttpError as e:
        status = e.resp.status if e.resp is not None else "?"
        reason = str(e.reason or "")[:200] if hasattr(e, "reason") else ""
        raise GoogleCallError(f"{op} failed: HTTP {status} {reason}".strip()) from None
    except (socket.timeout, TimeoutError, ConnectionError, HttpLib2Error, OSError) as e:
        msg = f"{op} failed: {type(e).__name__} (network error or timeout)"
        if creates:
            # The request may have reached Google before the connection died.
            msg += f"; the {creates} may or may not exist, check before creating it again by hand"
        raise GoogleCallError(msg) from None


class GoogleServices:
    """The restricted wrapper. Only these three methods are public."""

    __slots__ = ("_sheets", "_gmail", "_calendar")

    def __init__(self, sheets: Any, gmail: Any, calendar: Any):
        self._sheets, self._gmail, self._calendar = sheets, gmail, calendar

    def values_get(self, spreadsheet_id: str, a1_range: str) -> dict[str, Any]:
        req = self._sheets.spreadsheets().values().get(
            spreadsheetId=spreadsheet_id, range=a1_range,
            valueRenderOption="FORMATTED_VALUE", majorDimension="ROWS")
        return _execute("sheets values.get", req, READ_RETRIES)

    def drafts_create(self, raw_b64url: str) -> dict[str, Any]:
        req = self._gmail.users().drafts().create(userId="me", body={"message": {"raw": raw_b64url}})
        return _execute("gmail drafts.create", req, WRITE_RETRIES, creates="draft")

    def events_insert(self, event: dict[str, Any]) -> dict[str, Any]:
        req = self._calendar.events().insert(calendarId="primary", body=event, sendUpdates=SEND_UPDATES)
        return _execute("calendar events.insert", req, WRITE_RETRIES, creates="event")


def build_services(token_path: str) -> GoogleServices:
    """Authorised service objects, each on an HTTP client with a request timeout."""
    import google_auth_httplib2
    import httplib2
    from googleapiclient.discovery import build

    from .auth import load_credentials

    creds = load_credentials(token_path)

    def http():
        return google_auth_httplib2.AuthorizedHttp(creds, http=httplib2.Http(timeout=REQUEST_TIMEOUT_S))

    # static_discovery: uses the discovery documents bundled with the library (no fetch).
    return GoogleServices(
        sheets=build("sheets", "v4", http=http(), cache_discovery=False, static_discovery=True),
        gmail=build("gmail", "v1", http=http(), cache_discovery=False, static_discovery=True),
        calendar=build("calendar", "v3", http=http(), cache_discovery=False, static_discovery=True),
    )


def build_draft_message(args: GmailDraftArgs) -> str:
    """Plain-text RFC 822 message, base64url-encoded for the Gmail API.
    One text/plain part, UTF-8; no HTML, no attachments, no From (Gmail fills it in)."""
    for header in (args.subject, *args.to):
        if "\r" in header or "\n" in header:  # schema already forbids this; belt and braces
            raise ValueError("header injection attempt")
    msg = EmailMessage(policy=SMTP)
    msg["To"] = ", ".join(args.to)
    msg["Subject"] = args.subject
    msg.set_content(args.body, subtype="plain", charset="utf-8")
    assert not msg.is_multipart() and msg.get_content_type() == "text/plain"
    return base64.urlsafe_b64encode(msg.as_bytes()).decode("ascii")


def build_event_body(args: CalendarEventArgs) -> dict[str, Any]:
    if args.attendees:
        # No invitations from Airlock, ever: the real backend refuses attendees even
        # if a policy enables them.
        raise ValueError("the real backend does not add attendees")
    for v in (args.start, args.end):
        if datetime.fromisoformat(v).tzinfo is None:
            raise ValueError("start/end must be timezone-aware")
    return {"summary": args.title, "start": {"dateTime": args.start}, "end": {"dateTime": args.end}}


class RealGoogleBackend:
    def __init__(self, services: GoogleServices):
        self._svc = services

    @classmethod
    def from_settings(cls, settings: Any) -> "RealGoogleBackend":
        return cls(build_services(settings.google_token_path))

    def read_sheet(self, args: SheetsReadArgs) -> list[list[Any]]:
        if not _A1_RE.fullmatch(args.range):
            raise ValueError("range must be A1 notation")
        resp = self._svc.values_get(args.spreadsheet_id, args.range)
        return [[str(c) for c in row] for row in resp.get("values", [])]

    def create_draft(self, args: GmailDraftArgs) -> dict[str, Any]:
        resp = self._svc.drafts_create(build_draft_message(args))
        return {"draft_id": str(resp.get("id", "")), "message_id": str((resp.get("message") or {}).get("id", ""))}

    def create_event(self, args: CalendarEventArgs) -> dict[str, Any]:
        resp = self._svc.events_insert(build_event_body(args))
        return {"event_id": str(resp.get("id", "")), "html_link": str(resp.get("htmlLink", "")),
                "send_updates": SEND_UPDATES}
