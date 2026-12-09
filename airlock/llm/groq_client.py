"""Groq adapter (official `groq` SDK, OpenAI-compatible chat completions + tools).

Translates the neutral Message/ToolCall types to Groq's wire format and back.
Kwargs are deliberately minimal (model, messages, tools, tool_choice,
temperature=0) so the same code works for llama-3.3-70b-versatile and
openai/gpt-oss-120b.

Failure handling (all in this file, SDK auto-retries disabled):
  * 400 tool_use_failed / malformed generation: a failed model turn. Reported
    via `on_event`, retried at most MAX_FAILED_GENERATION_RETRIES times, then
    LLMError (the agent audits it and ends the session; nothing crashes).
  * 429: backoff honouring retry-after, up to MAX_TRANSIENT_RETRIES.
  * 5xx / timeouts / connection errors: same backoff (LLM calls have no side
    effects, so retrying them is safe).
  * anything else (401, other 400s, ...): LLMError immediately.
  * Tool-call arguments are passed through as the model's raw string, even if
    they are not valid JSON; the tool gateway rejects them as malformed_args.

The API key only ever goes to the SDK constructor. Every error message leaving
this module is run through the audit redactor AND has the literal key removed.
"""
from __future__ import annotations

import json
import random
import time
from typing import Any, Callable, Sequence

from ..audit import redact
from .base import LLMResponse, Message, ToolCall

REQUEST_TIMEOUT_S = 60.0
MAX_FAILED_GENERATION_RETRIES = 2
MAX_TRANSIENT_RETRIES = 4
MAX_BACKOFF_S = 60.0
MALFORMED_GENERATION_CODES = {"tool_use_failed", "output_parse_failed", "json_validate_failed"}

EventSink = Callable[..., Any]


class LLMError(RuntimeError):
    """A model turn that could not be completed. Message is already scrubbed."""


def _noop(event: str, **data: Any) -> None:
    return None


def to_groq_messages(messages: Sequence[Message]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for m in messages:
        if m.role == "assistant":
            d: dict[str, Any] = {"role": "assistant", "content": m.content or ""}
            if m.tool_calls:
                d["tool_calls"] = [{
                    "id": tc.id, "type": "function",
                    "function": {"name": str(tc.name), "arguments": _history_args(tc.arguments)},
                } for tc in m.tool_calls]
            out.append(d)
        elif m.role == "tool":
            out.append({"role": "tool", "tool_call_id": m.tool_call_id or "", "content": m.content})
        else:
            out.append({"role": m.role, "content": m.content})
    return out


def _history_args(raw: Any) -> str:
    """Arguments echoed back in history must be a JSON string. Malformed raw text
    is replaced by "{}" on the wire (the tool result already told the model it was
    rejected), so one bad call cannot make every later request a 400."""
    if isinstance(raw, str):
        try:
            json.loads(raw)
            return raw
        except ValueError:
            return "{}"
    try:
        return json.dumps(raw)
    except (TypeError, ValueError):
        return "{}"


def to_groq_tools(tools: Sequence[dict[str, Any]]) -> list[dict[str, Any]]:
    return [{"type": "function", "function": {"name": t["name"], "description": t["description"],
                                              "parameters": t["parameters"]}} for t in tools]


def from_groq_response(resp: Any) -> LLMResponse:
    msg = resp.choices[0].message
    calls = []
    for tc in (msg.tool_calls or []):
        # Raw string straight through: validation happens at the tool gateway.
        calls.append(ToolCall(id=str(tc.id), name=tc.function.name, arguments=tc.function.arguments))
    return LLMResponse(text=msg.content or "", tool_calls=tuple(calls))


def _error_info(e: Any) -> dict[str, Any]:
    """The SDK keeps the parsed JSON error body; accept {"error": {...}} or {...}."""
    import groq

    body = e.body if isinstance(e, groq.APIError) and isinstance(e.body, dict) else {}
    err = body.get("error", body)
    return err if isinstance(err, dict) else {}


def _retry_after(e: Any) -> float | None:
    import groq

    if not isinstance(e, groq.APIStatusError):
        return None
    headers = e.response.headers
    for name, scale in (("retry-after-ms", 0.001), ("retry-after", 1.0)):
        v = headers.get(name)
        if v is not None:
            try:
                return max(0.0, float(v) * scale)
            except ValueError:
                return None
    return None


class GroqClient:
    def __init__(self, api_key: str, model: str, *, client: Any = None, on_event: EventSink | None = None,
                 sleep: Callable[[float], None] = time.sleep, timeout: float = REQUEST_TIMEOUT_S):
        if not api_key and client is None:
            raise LLMError("GROQ_API_KEY is not set (put it in .env)")
        self._key = api_key or ""
        self.model = model
        self._on_event = on_event or _noop
        self._sleep = sleep
        if client is None:
            from groq import Groq
            client = Groq(api_key=api_key, timeout=timeout, max_retries=0)  # we own retries
        self._client = client

    def _scrub(self, s: str) -> str:
        s = redact(str(s))
        if self._key:
            s = s.replace(self._key, "[REDACTED]")
        return s[:300]

    def complete(self, messages: Sequence[Message], tools: Sequence[dict[str, Any]]) -> LLMResponse:
        import groq

        kwargs: dict[str, Any] = {"model": self.model, "messages": to_groq_messages(messages), "temperature": 0}
        if tools:
            kwargs["tools"] = to_groq_tools(tools)
            kwargs["tool_choice"] = "auto"

        failed_generations = transient = 0
        while True:
            try:
                return from_groq_response(self._client.chat.completions.create(**kwargs))
            except groq.BadRequestError as e:
                info = _error_info(e)
                code = str(info.get("code") or "")
                if code not in MALFORMED_GENERATION_CODES and "failed_generation" not in info:
                    raise LLMError(self._scrub(f"Groq rejected the request (400 {code}): {info.get('message', '')}")) from None
                failed_generations += 1
                self._on_event("llm_turn_failed", model=self.model, code=code or "malformed_generation",
                               attempt=failed_generations, output=str(info.get("failed_generation", ""))[:2000])
                if failed_generations > MAX_FAILED_GENERATION_RETRIES:
                    raise LLMError(f"model produced an invalid tool call {failed_generations} times ({code}); "
                                   "ending the session") from None
            except groq.AuthenticationError:
                raise LLMError("Groq authentication failed (check GROQ_API_KEY)") from None
            except (groq.RateLimitError, groq.InternalServerError, groq.APITimeoutError,
                    groq.APIConnectionError) as e:
                transient += 1
                kind = type(e).__name__
                if transient > MAX_TRANSIENT_RETRIES:
                    raise LLMError(self._scrub(f"Groq unavailable after {transient} attempts ({kind})")) from None
                wait = _retry_after(e)
                if wait is None:
                    wait = min(MAX_BACKOFF_S, 2.0 ** (transient - 1)) + random.uniform(0, 0.25)
                wait = min(wait, MAX_BACKOFF_S)
                self._on_event("llm_retry", model=self.model, error=kind, attempt=transient, wait_s=round(wait, 2))
                self._sleep(wait)
            except groq.APIStatusError as e:
                raise LLMError(self._scrub(f"Groq error {e.status_code}: {_error_info(e).get('message', '')}")) from None
            except groq.APIError as e:
                raise LLMError(self._scrub(f"Groq error: {type(e).__name__}")) from None


def from_settings(settings: Any, model: str | None = None, on_event: EventSink | None = None) -> GroqClient:
    return GroqClient(settings.groq_api_key, model or settings.groq_model, on_event=on_event)
