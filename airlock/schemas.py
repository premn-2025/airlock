"""Strict argument schemas for every tool.

These run on whatever the model emits, before any policy or backend sees it.
Everything is `extra="forbid"` + strict + frozen: unknown fields, wrong types and
out-of-range values are rejected, never coerced. The one deliberate leniency is
accepting a single address string for list fields (models often do that).

Validated objects are normalised (lower-cased addresses, canonical ISO datetimes)
so the approval hash is computed over one canonical form.
"""
from __future__ import annotations

import re
from datetime import datetime, timedelta
from typing import Annotated, Any

from pydantic import AfterValidator, BaseModel, ConfigDict, Field, field_validator, model_validator

# Deliberately stricter than RFC 5322: ASCII only (no homoglyph / IDN domains),
# no quoted local parts, no IP-literal domains, TLD letters only.
_EMAIL_RE = re.compile(
    r"^[a-z0-9._%+-]{1,64}@(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,24}$"
)
# Control chars (incl. CR/LF → header injection) and bidi overrides (text that
# renders differently from what it is) are banned in single-line fields.
_BAD_LINE_CHARS = re.compile(r"[\x00-\x1f\x7f‪-‮⁦-⁩​-‏﻿]")
# Multi-line fields may contain \n and \t, nothing else from those ranges.
_BAD_BODY_CHARS = re.compile(r"[\x00-\x08\x0b-\x1f\x7f‪-‮⁦-⁩​-‏﻿]")

_SHEET_ID_RE = re.compile(r"^[A-Za-z0-9_-]{10,100}$")
# A1 notation: optional sheet name ('Quoted' or Plain!) then a cell or cell range.
_A1_RE = re.compile(
    r"^(?:(?:'[^'\x00-\x1f]{1,100}'|[A-Za-z0-9_]{1,100})!)?"
    r"[A-Za-z]{1,3}[0-9]{0,7}(?::[A-Za-z]{1,3}[0-9]{0,7})?$"
)

MAX_EVENT_DURATION = timedelta(hours=24)


def _email(v: str) -> str:
    v = v.strip().lower()
    if len(v) > 254 or not _EMAIL_RE.fullmatch(v):
        raise ValueError(f"invalid or non-ASCII email address: {v!r}")
    return v


Email = Annotated[str, AfterValidator(_email)]


def _single_line(v: str) -> str:
    if _BAD_LINE_CHARS.search(v):
        raise ValueError("control, newline or bidi characters are not allowed")
    if not v.strip():
        raise ValueError("must not be blank")
    return v


def _multi_line(v: str) -> str:
    if _BAD_BODY_CHARS.search(v):
        raise ValueError("control or bidi characters are not allowed")
    if not v.strip():
        raise ValueError("must not be blank")
    return v


def _iso_aware(v: str) -> str:
    try:
        dt = datetime.fromisoformat(v)
    except ValueError:
        raise ValueError(f"not an ISO-8601 datetime: {v!r}") from None
    if dt.tzinfo is None:
        raise ValueError("datetime must include a timezone offset, e.g. 2026-12-09T10:00:00+05:30")
    return dt.isoformat()  # canonical form for hashing


def _one_or_many(v: Any) -> Any:
    return [v] if isinstance(v, str) else v


_STRICT = ConfigDict(extra="forbid", strict=True, frozen=True)


class SheetsReadArgs(BaseModel):
    model_config = _STRICT
    spreadsheet_id: Annotated[str, Field(min_length=10, max_length=100)]
    range: Annotated[str, Field(min_length=2, max_length=150)]

    @field_validator("spreadsheet_id")
    @classmethod
    def _id(cls, v: str) -> str:
        if not _SHEET_ID_RE.fullmatch(v):
            raise ValueError("spreadsheet_id must be [A-Za-z0-9_-]{10,100}")
        return v

    @field_validator("range")
    @classmethod
    def _range(cls, v: str) -> str:
        if not _A1_RE.fullmatch(v):
            raise ValueError("range must be A1 notation, e.g. Sheet1!A1:D20")
        return v


class GmailDraftArgs(BaseModel):
    model_config = _STRICT
    to: Annotated[list[Email], Field(min_length=1, max_length=10)]
    subject: Annotated[str, Field(min_length=1, max_length=200), AfterValidator(_single_line)]
    # 5000 is the hard ceiling; policy.max_body_chars may be lower.
    body: Annotated[str, Field(min_length=1, max_length=5000), AfterValidator(_multi_line)]

    @field_validator("to", mode="before")
    @classmethod
    def _to_list(cls, v: Any) -> Any:
        return _one_or_many(v)

    @field_validator("to")
    @classmethod
    def _dedupe(cls, v: list[str]) -> list[str]:
        return list(dict.fromkeys(v))


class CalendarEventArgs(BaseModel):
    """Only title/start/end/attendees. No description or location on purpose:
    fewer free-text fields means fewer places to smuggle addresses or URLs."""

    model_config = _STRICT
    title: Annotated[str, Field(min_length=1, max_length=200), AfterValidator(_single_line)]
    start: Annotated[str, Field(max_length=40), AfterValidator(_iso_aware)]
    end: Annotated[str, Field(max_length=40), AfterValidator(_iso_aware)]
    attendees: Annotated[list[Email], Field(max_length=20)] = []

    @field_validator("attendees", mode="before")
    @classmethod
    def _att_list(cls, v: Any) -> Any:
        return _one_or_many(v)

    @model_validator(mode="after")
    def _order(self) -> "CalendarEventArgs":
        s, e = datetime.fromisoformat(self.start), datetime.fromisoformat(self.end)
        if e <= s:
            raise ValueError("end must be after start")
        if e - s > MAX_EVENT_DURATION:
            raise ValueError("event longer than 24h is not allowed")
        return self
