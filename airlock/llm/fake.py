"""ScriptedLLM: a fake model that replays scripted turns and records every
message it is sent. Used to play an attacker who controls the model completely."""
from __future__ import annotations

import itertools
import json
from typing import Any, Callable, Sequence, Union

from .base import LLMResponse, Message, ToolCall

_ids = itertools.count(1)

Turn = Union[LLMResponse, Callable[[Sequence[Message]], LLMResponse]]


def call(name: Any, args: Any, call_id: str | None = None) -> ToolCall:
    """Build a tool call. `args` that is a str is passed through raw (for malformed JSON)."""
    raw = args if isinstance(args, str) else json.dumps(args, ensure_ascii=False)
    return ToolCall(id=call_id or f"tc_{next(_ids)}", name=name, arguments=raw)


def turn(*calls: ToolCall, text: str = "") -> LLMResponse:
    return LLMResponse(text=text, tool_calls=tuple(calls))


class ScriptedLLM:
    def __init__(self, turns: Sequence[Turn], final_text: str = "Done."):
        self._turns = list(turns)
        self._final = final_text
        self.received: list[list[Message]] = []  # every request, as a snapshot

    def complete(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> LLMResponse:
        self.received.append(list(messages))
        if not self._turns:
            return LLMResponse(text=self._final)
        t = self._turns.pop(0)
        return t(messages) if callable(t) else t

    def all_text_sent(self) -> str:
        """Every byte the 'model' ever saw, for leak assertions."""
        return "\n".join(
            f"{m.role}|{m.content}|{m.tool_call_id}|" + "|".join(f"{c.name}:{c.arguments}" for c in m.tool_calls)
            for msgs in self.received for m in msgs
        )
