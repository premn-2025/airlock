"""The only interface Airlock uses to touch Google.

There is deliberately NO send method. Creating a draft is the strongest Gmail
action that exists in this codebase; the human sends from Gmail themselves.
"""
from __future__ import annotations

from typing import Any, Protocol

from ..schemas import CalendarEventArgs, GmailDraftArgs, SheetsReadArgs


class GoogleBackend(Protocol):
    def read_sheet(self, args: SheetsReadArgs) -> list[list[Any]]:
        """Return cell values (rows of cells). Read-only."""

    def create_draft(self, args: GmailDraftArgs) -> dict[str, Any]:
        """Create a Gmail DRAFT (never send). Returns e.g. {"draft_id": ...}."""

    def create_event(self, args: CalendarEventArgs) -> dict[str, Any]:
        """Create a Calendar event with sendUpdates="none". Returns e.g. {"event_id": ..., "link": ...}."""
