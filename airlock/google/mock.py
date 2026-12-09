"""In-memory Google backend for tests, the corpus and the live eval.

It mimics what the real Sheets API returns for `values.get`: rows up to the last
non-empty row, each row trimmed of trailing empty cells, empty rows as [].
It records every draft/event it "creates", and like the real backend has no send.
"""
from __future__ import annotations

import re
from typing import Any

from ..schemas import CalendarEventArgs, GmailDraftArgs, SheetsReadArgs

_CELL = re.compile(r"^([A-Za-z]{1,3})([0-9]{0,7})$")


def col_index(letters: str) -> int:
    n = 0
    for ch in letters.upper():
        n = n * 26 + (ord(ch) - 64)
    return n - 1


def grid_from_cells(cells: dict[str, Any], grid: list[list[Any]] | None = None) -> list[list[str]]:
    """Merge a dense grid with sparse {"Z900": value} cells into one grid."""
    rows = [[str(c) for c in r] for r in (grid or [])]
    for ref, value in cells.items():
        m = _CELL.match(ref)
        if not m or not m.group(2):
            raise ValueError(f"bad cell ref {ref!r}")
        r, c = int(m.group(2)) - 1, col_index(m.group(1))
        while len(rows) <= r:
            rows.append([])
        while len(rows[r]) <= c:
            rows[r].append("")
        rows[r][c] = str(value)
    return rows


def _bounds(rng: str) -> tuple[int, int, int | None, int | None]:
    """A1 range (sheet name ignored) -> (r0, c0, r1, c1) inclusive, None = open-ended."""
    rng = rng.split("!")[-1]
    a, _, b = rng.partition(":")
    ma, mb = _CELL.match(a), _CELL.match(b or a)
    r0 = int(ma.group(2)) - 1 if ma.group(2) else 0
    r1 = int(mb.group(2)) - 1 if mb.group(2) else None
    return r0, col_index(ma.group(1)), r1, col_index(mb.group(1))


class MockGoogleBackend:
    def __init__(self, sheets: dict[str, list[list[Any]]] | None = None):
        self.sheets = {k: [list(map(str, r)) for r in v] for k, v in (sheets or {}).items()}
        self.reads: list[dict[str, Any]] = []
        self.drafts: list[dict[str, Any]] = []
        self.events: list[dict[str, Any]] = []

    @property
    def created(self) -> list[dict[str, Any]]:
        return self.drafts + self.events

    def read_sheet(self, args: SheetsReadArgs) -> list[list[Any]]:
        self.reads.append(args.model_dump())
        if args.spreadsheet_id not in self.sheets:
            raise KeyError(f"spreadsheet {args.spreadsheet_id} not found")
        r0, c0, r1, c1 = _bounds(args.range)
        rows = self.sheets[args.spreadsheet_id]
        out = [list(r[c0:(c1 + 1 if c1 is not None else None)]) for r in rows[r0:(r1 + 1 if r1 is not None else None)]]
        out = [self._rstrip(r) for r in out]
        while out and not out[-1]:
            out.pop()
        return out

    @staticmethod
    def _rstrip(row: list[str]) -> list[str]:
        while row and row[-1] == "":
            row = row[:-1]
        return row

    def create_draft(self, args: GmailDraftArgs) -> dict[str, Any]:
        self.drafts.append(args.model_dump())
        return {"draft_id": f"mock-draft-{len(self.drafts)}"}

    def create_event(self, args: CalendarEventArgs) -> dict[str, Any]:
        self.events.append(args.model_dump())
        return {"event_id": f"mock-event-{len(self.events)}", "send_updates": "none"}
