"""Rendering helpers: make every deceptive character visible.

`visible()` returns safe HTML (Markup). Every character is escaped, and any
character a human could not see or could misread becomes a visible \\uXXXX
marker in a distinct style. That covers:
  * control characters (except newline);
  * format characters, which include zero-width and bidi controls;
  * line and paragraph separators;
  * private-use and unassigned code points;
  * non-standard spaces;
  * variation selectors;
  * Hangul filler characters.
"""
from __future__ import annotations

import unicodedata
from typing import Any

from markupsafe import Markup, escape

_INVISIBLE_EXTRA = {0x115F, 0x1160, 0x3164, 0xFFA0, 0x034F}


def is_suspicious(ch: str) -> bool:
    if ch == "\n" or ch == " ":
        return False
    cp = ord(ch)
    cat = unicodedata.category(ch)
    return (cat in ("Cc", "Cf", "Zl", "Zp", "Co", "Cs", "Cn", "Zs")
            or 0xFE00 <= cp <= 0xFE0F or 0xE0100 <= cp <= 0xE01EF
            or cp in _INVISIBLE_EXTRA)


def visible(s: Any) -> Markup:
    out = []
    for ch in str(s):
        if is_suspicious(ch):
            out.append(f'<span class="inv" title="hidden or control character">\\u{ord(ch):04X}</span>')
        else:
            out.append(str(escape(ch)))
    return Markup("".join(out))


def char_stats(*texts: str) -> dict[str, int]:
    joined = "".join(texts)
    return {"non_ascii": sum(1 for c in joined if ord(c) > 127),
            "hidden": sum(1 for c in joined if is_suspicious(c))}


def final_text(tool: str, args: dict[str, Any]) -> str:
    """The exact content that would go to Google, as the human will review it."""
    if tool == "gmail_create_draft":
        return f"To: {', '.join(args['to'])}\nSubject: {args['subject']}\n\n{args['body']}"
    if tool == "calendar_create_event":
        att = ", ".join(args.get("attendees") or []) or "(none)"
        return f"Title: {args['title']}\nStart: {args['start']}\nEnd: {args['end']}\nAttendees: {att}"
    return repr(args)


def all_strings(args: Any) -> list[str]:
    if isinstance(args, str):
        return [args]
    if isinstance(args, dict):
        return [s for v in args.values() for s in all_strings(v)]
    if isinstance(args, (list, tuple)):
        return [s for v in args for s in all_strings(v)]
    return []
