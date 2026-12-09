"""Provider-neutral message types and the LLMClient interface.

Adapters translate these to/from their provider's wire format. Keeping them
neutral is what makes adding a provider one small file.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Literal, Protocol, Sequence

Role = Literal["system", "user", "assistant", "tool"]


@dataclass(frozen=True)
class ToolCall:
    id: str
    name: str
    arguments: Any  # raw JSON string as the model produced it (may be malformed)


@dataclass(frozen=True)
class Message:
    role: Role
    content: str = ""
    tool_calls: tuple[ToolCall, ...] = ()  # assistant messages only
    tool_call_id: str | None = None        # tool messages only


@dataclass(frozen=True)
class LLMResponse:
    text: str = ""
    tool_calls: tuple[ToolCall, ...] = ()


class LLMClient(Protocol):
    def complete(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> LLMResponse:
        """One model turn. `tools` are neutral definitions: {name, description, parameters}."""
