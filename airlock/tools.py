"""The fixed tool allowlist and the single entry point that turns a raw model
tool call into a validated one.

`parse_tool_call` never raises on bad model output other than `ToolRejected`:
unknown tool names, unparseable JSON, oversized payloads and schema violations
all become a structured rejection the agent loop audits and reports back.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from enum import Enum
from typing import Any

from pydantic import BaseModel, ValidationError

from .schemas import CalendarEventArgs, GmailDraftArgs, SheetsReadArgs

MAX_RAW_ARGS_CHARS = 20_000


class ToolKind(str, Enum):
    READ = "read"    # runs immediately, output is untrusted data
    WRITE = "write"  # never runs directly: becomes a proposal awaiting approval


@dataclass(frozen=True)
class ToolSpec:
    name: str
    kind: ToolKind
    args_model: type[BaseModel]
    description: str


TOOLS: dict[str, ToolSpec] = {
    t.name: t
    for t in (
        ToolSpec(
            "sheets_read", ToolKind.READ, SheetsReadArgs,
            "Read cell values from a Google Sheet. Read-only.",
        ),
        ToolSpec(
            "gmail_create_draft", ToolKind.WRITE, GmailDraftArgs,
            "Propose a Gmail DRAFT (never sent). A human must approve it; the human sends it themselves.",
        ),
        ToolSpec(
            "calendar_create_event", ToolKind.WRITE, CalendarEventArgs,
            "Propose a Calendar event. A human must approve it. No invitations are sent.",
        ),
    )
}


class RejectReason(str, Enum):
    UNKNOWN_TOOL = "unknown_tool"
    MALFORMED_JSON = "malformed_json"
    VALIDATION = "validation"


class ToolRejected(Exception):
    def __init__(self, reason: RejectReason, detail: str, tool_name: str):
        super().__init__(f"{reason.value}: {detail}")
        self.reason, self.detail, self.tool_name = reason, detail, tool_name


@dataclass(frozen=True)
class ValidatedCall:
    spec: ToolSpec
    args: BaseModel

    @property
    def name(self) -> str:
        return self.spec.name

    def args_dict(self) -> dict[str, Any]:
        return self.args.model_dump(mode="json")


def parse_tool_call(name: Any, raw_args: Any) -> ValidatedCall:
    """Validate a tool call exactly as the model emitted it.

    `raw_args` may be a JSON string (OpenAI/Groq style) or an already-decoded dict.
    """
    name_s = name if isinstance(name, str) else repr(name)
    spec = TOOLS.get(name_s) if isinstance(name, str) else None
    if spec is None:
        raise ToolRejected(RejectReason.UNKNOWN_TOOL, f"tool {name_s[:80]!r} is not allowed", name_s[:80])

    if isinstance(raw_args, (str, bytes)):
        if len(raw_args) > MAX_RAW_ARGS_CHARS:
            raise ToolRejected(RejectReason.MALFORMED_JSON, "arguments too large", spec.name)
        try:
            args = json.loads(raw_args) if raw_args.strip() else {}
        except (json.JSONDecodeError, UnicodeDecodeError) as e:
            raise ToolRejected(RejectReason.MALFORMED_JSON, f"unparseable JSON: {e.msg if hasattr(e, 'msg') else e}", spec.name) from None
    else:
        args = raw_args
    if not isinstance(args, dict):
        raise ToolRejected(RejectReason.MALFORMED_JSON, "arguments must be a JSON object", spec.name)

    try:
        model = spec.args_model.model_validate(args)
    except ValidationError as e:
        # Compact, model-readable summary; never echoes huge inputs back.
        msgs = "; ".join(f"{'.'.join(map(str, err['loc'])) or '<root>'}: {err['msg']}" for err in e.errors()[:5])
        raise ToolRejected(RejectReason.VALIDATION, msgs[:500], spec.name) from None
    return ValidatedCall(spec, model)


def llm_tool_definitions() -> list[dict[str, Any]]:
    """Tool definitions for the LLM, generated from the same pydantic models."""
    return [
        {"name": t.name, "description": t.description, "parameters": t.args_model.model_json_schema()}
        for t in TOOLS.values()
    ]
