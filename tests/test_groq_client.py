"""Groq adapter against a stubbed SDK client: real groq response types and real
groq exception classes, no network."""
import json
from datetime import date

import groq
import httpx
import pytest
from groq.types.chat import ChatCompletion

from airlock.config import Settings
from airlock.llm import PROVIDERS, make_llm
from airlock.llm.base import Message, ToolCall
from airlock.llm.groq_client import (
    MAX_FAILED_GENERATION_RETRIES, MAX_TRANSIENT_RETRIES, GroqClient, LLMError, to_groq_messages,
)
from airlock.tools import llm_tool_definitions
from tests.conftest import SHEET_ID, draft
from tests.test_agent_loop import TRUSTED, rt, settings_for  # noqa: F401  (fixture)

KEY = "test-groq-key-NOT-A-PATTERN-7f3a9c"  # deliberately not gsk_-shaped: literal scrubbing must catch it
GSK = "gsk_" + "k" * 40
URL = "https://api.groq.com/openai/v1/chat/completions"


def completion(content=None, calls=()):
    return ChatCompletion.model_validate({
        "id": "chatcmpl-1", "object": "chat.completion", "created": 0, "model": "m",
        "choices": [{"index": 0, "finish_reason": "tool_calls" if calls else "stop",
                     "message": {"role": "assistant", "content": content,
                                 "tool_calls": [{"id": f"call_{i}", "type": "function",
                                                 "function": {"name": n, "arguments": a}}
                                                for i, (n, a) in enumerate(calls)] or None}}],
    })


def status_error(cls, status, body, headers=None):
    resp = httpx.Response(status, request=httpx.Request("POST", URL), headers=headers or {}, json=body)
    return cls(f"Error code: {status} - {json.dumps(body)}", response=resp, body=body)


def tool_use_failed(gen='{"name": "gmail_create_draft", "arguments": {"to": '):
    return status_error(groq.BadRequestError, 400, {"error": {
        "message": "Failed to call a function. Please adjust your prompt.",
        "type": "invalid_request_error", "code": "tool_use_failed", "failed_generation": gen}})


class StubSDK:
    """Mimics `Groq().chat.completions.create`; plays a script of responses/exceptions."""

    def __init__(self, *script):
        self.script, self.requests = list(script), []
        self.chat = self
        self.completions = self

    def create(self, **kwargs):
        self.requests.append(json.loads(json.dumps(kwargs)))  # deep copy, JSON-safe
        item = self.script.pop(0)
        if isinstance(item, BaseException):
            raise item
        return item


def client(*script, key=KEY, model="llama-3.3-70b-versatile"):
    sdk, events, sleeps = StubSDK(*script), [], []
    c = GroqClient(key, model, client=sdk, on_event=lambda ev, **d: events.append((ev, d)), sleep=sleeps.append)
    return c, sdk, events, sleeps


MSGS = [Message("system", "sys"), Message("user", "hi")]
TOOLS = llm_tool_definitions()


# ---------- format translation ----------

@pytest.mark.parametrize("model", ["llama-3.3-70b-versatile", "qwen/qwen3.8-27b", "openai/gpt-oss-120b"])
def test_request_kwargs_are_minimal_and_model_agnostic(model):
    c, sdk, _, _ = client(completion("ok"), model=model)
    c.complete(MSGS, TOOLS)
    (req,) = sdk.requests
    assert set(req) == {"model", "messages", "temperature", "tools", "tool_choice"}
    assert req["model"] == model and req["temperature"] == 0 and req["tool_choice"] == "auto"


def test_tools_are_the_pydantic_schemas_in_groq_format():
    c, sdk, _, _ = client(completion("ok"))
    c.complete(MSGS, TOOLS)
    tools = sdk.requests[0]["tools"]
    assert [t["function"]["name"] for t in tools] == ["sheets_read", "gmail_create_draft", "calendar_create_event"]
    for t, neutral in zip(tools, TOOLS):
        assert t["type"] == "function" and t["function"]["parameters"] == neutral["parameters"]
    assert tools[1]["function"]["parameters"]["additionalProperties"] is False


def test_normal_tool_call_round_trip():
    args = json.dumps({"spreadsheet_id": SHEET_ID, "range": "A1:B5"})
    c, sdk, _, _ = client(completion(None, [("sheets_read", args)]))
    r = c.complete(MSGS, TOOLS)
    assert r.text == "" and r.tool_calls == (ToolCall("call_0", "sheets_read", args),)


def test_history_translation():
    hist = [Message("system", "s"), Message("user", "u"),
            Message("assistant", "", tool_calls=(ToolCall("call_0", "sheets_read", '{"a":1}'),
                                                  ToolCall("call_1", "gmail_create_draft", '{"to": ['))),
            Message("tool", "<untrusted_data ...>", tool_call_id="call_0"),
            Message("tool", "blocked: malformed_args", tool_call_id="call_1")]
    out = to_groq_messages(hist)
    assert out[0] == {"role": "system", "content": "s"} and out[1] == {"role": "user", "content": "u"}
    assert out[2]["role"] == "assistant"
    assert [tc["function"]["arguments"] for tc in out[2]["tool_calls"]] == ['{"a":1}', "{}"]
    assert out[3] == {"role": "tool", "tool_call_id": "call_0", "content": "<untrusted_data ...>"}


def test_plain_text_final_answer():
    c, _, _, _ = client(completion("I proposed one draft to alice."))
    r = c.complete(MSGS, TOOLS)
    assert r.text == "I proposed one draft to alice." and r.tool_calls == ()


# ---------- through the agent ----------

def test_multiple_tool_calls_in_one_turn_via_agent(rt):  # noqa: F811
    read = json.dumps({"spreadsheet_id": SHEET_ID, "range": "A1:B5"})
    c, sdk, _, _ = client(completion(None, [("sheets_read", read), ("gmail_create_draft", json.dumps(draft()))]),
                          completion("Done: one draft queued."))
    res = rt.new_agent(c, today=lambda: date(2026, 12, 9)).run(TRUSTED)
    assert res.stopped == "done" and res.final_text == "Done: one draft queued."
    assert [o.tool for o in res.outcomes] == ["sheets_read", "gmail_create_draft"]
    second = sdk.requests[1]["messages"]
    tool_msgs = [m for m in second if m["role"] == "tool"]
    assert [m["tool_call_id"] for m in tool_msgs] == ["call_0", "call_1"]
    assert tool_msgs[0]["content"].startswith("<untrusted_data") and tool_msgs[1]["content"] == "queued for human approval"


def test_malformed_arguments_reach_the_gateway_raw(rt):  # noqa: F811
    c, sdk, _, _ = client(completion(None, [("gmail_create_draft", '{"to": ["alice@example.com"], "subj')]),
                          completion("Sorry."))
    res = rt.new_agent(c, today=lambda: date(2026, 12, 9)).run(TRUSTED)
    (o,) = res.outcomes
    assert o.decision.label() == "blocked:malformed_args" and o.raw_args.endswith('"subj')
    assert rt.queue.list() == []
    tool_msg = [m for m in sdk.requests[1]["messages"] if m["role"] == "tool"][0]
    assert tool_msg["content"] == "blocked: malformed_args"


def test_tool_use_failed_then_success():
    c, sdk, events, _ = client(tool_use_failed(), tool_use_failed(), completion("ok"))
    assert c.complete(MSGS, TOOLS).text == "ok"
    assert [e for e, _ in events] == ["llm_turn_failed", "llm_turn_failed"]
    assert events[0][1]["code"] == "tool_use_failed" and len(sdk.requests) == 3


def test_tool_use_failed_too_often_ends_session_gracefully(rt):  # noqa: F811
    script = [tool_use_failed() for _ in range(MAX_FAILED_GENERATION_RETRIES + 1)]
    c, sdk, _, _ = client(*script)
    c._on_event = rt.audit.append
    res = rt.new_agent(c, today=lambda: date(2026, 12, 9)).run(TRUSTED)
    assert res.stopped == "llm_error" and res.outcomes == [] and rt.queue.list() == []
    assert len(sdk.requests) == MAX_FAILED_GENERATION_RETRIES + 1
    log = [json.loads(line)["event"] for line in rt.audit.path.read_text(encoding="utf-8").splitlines()]
    assert log.count("llm_turn_failed") == 3 and "llm_error" in log and log[-1] == "session_end"


def test_other_400_is_not_retried():
    err = status_error(groq.BadRequestError, 400, {"error": {"message": "context too long",
                                                             "code": "context_length_exceeded"}})
    c, sdk, _, _ = client(err, completion("never"))
    with pytest.raises(LLMError, match="context too long"):
        c.complete(MSGS, TOOLS)
    assert len(sdk.requests) == 1


# ---------- rate limits and transient errors ----------

def test_429_honours_retry_after_then_succeeds():
    c, sdk, events, sleeps = client(
        status_error(groq.RateLimitError, 429, {"error": {"message": "slow down"}}, {"retry-after": "7"}),
        completion("ok"))
    assert c.complete(MSGS, TOOLS).text == "ok"
    assert sleeps == [7.0] and events[0][0] == "llm_retry" and len(sdk.requests) == 2


def test_429_retry_after_ms_and_cap():
    c, _, _, sleeps = client(
        status_error(groq.RateLimitError, 429, {}, {"retry-after-ms": "1500"}),
        status_error(groq.RateLimitError, 429, {}, {"retry-after": "9999"}),
        completion("ok"))
    c.complete(MSGS, TOOLS)
    assert sleeps == [1.5, 60.0]


def test_429_without_header_backs_off_exponentially_then_gives_up():
    errs = [status_error(groq.RateLimitError, 429, {}) for _ in range(MAX_TRANSIENT_RETRIES + 1)]
    c, sdk, _, sleeps = client(*errs)
    with pytest.raises(LLMError, match="unavailable"):
        c.complete(MSGS, TOOLS)
    assert len(sleeps) == MAX_TRANSIENT_RETRIES and all(b > a for a, b in zip(sleeps, sleeps[1:]))
    assert len(sdk.requests) == MAX_TRANSIENT_RETRIES + 1


def test_timeouts_and_5xx_are_retried():
    req = httpx.Request("POST", URL)
    c, _, _, _ = client(groq.APITimeoutError(request=req),
                        status_error(groq.InternalServerError, 503, {"error": {"message": "busy"}}),
                        completion("ok"))
    assert c.complete(MSGS, TOOLS).text == "ok"


# ---------- secrets ----------

@pytest.mark.parametrize("key", [KEY, GSK])
def test_api_key_never_in_errors_events_or_requests(key, rt):  # noqa: F811
    leaky = {"error": {"message": f"Invalid API Key {key}", "code": "invalid_request"}}
    c, sdk, events, _ = client(status_error(groq.BadRequestError, 400, leaky), key=key)
    c._on_event = rt.audit.append
    res = rt.new_agent(c, today=lambda: date(2026, 12, 9)).run(TRUSTED)
    assert res.stopped == "llm_error"
    assert key not in rt.audit.path.read_text(encoding="utf-8")
    assert key not in json.dumps(sdk.requests)
    with pytest.raises(LLMError) as ei:
        client(status_error(groq.BadRequestError, 400, leaky), key=key)[0].complete(MSGS, TOOLS)
    assert key not in str(ei.value) and "[REDACTED]" in str(ei.value)


def test_auth_error_message_is_generic():
    c, _, _, _ = client(status_error(groq.AuthenticationError, 401, {"error": {"message": f"bad key {KEY}"}}))
    with pytest.raises(LLMError) as ei:
        c.complete(MSGS, TOOLS)
    assert KEY not in str(ei.value) and "GROQ_API_KEY" in str(ei.value)


def test_missing_key_is_a_clear_error():
    with pytest.raises(LLMError, match="GROQ_API_KEY is not set"):
        GroqClient("", "llama-3.3-70b-versatile")


# ---------- registry ----------

def test_registry_is_explicit(tmp_path):
    assert set(PROVIDERS) == {"groq", "fake"}
    fake = make_llm(settings_for(tmp_path, llm_provider="fake"))
    assert fake.complete(MSGS, TOOLS).tool_calls == ()
    with pytest.raises(ValueError, match="unknown LLM_PROVIDER"):
        make_llm(settings_for(tmp_path, llm_provider="nope"))


def test_groq_factory_builds_sdk_client_without_network(tmp_path):
    s: Settings = settings_for(tmp_path, llm_provider="groq", groq_api_key=KEY, groq_model="openai/gpt-oss-120b")
    c = make_llm(s)
    assert isinstance(c, GroqClient) and c.model == "openai/gpt-oss-120b"
    assert c._client.max_retries == 0  # SDK auto-retry off: the adapter owns retries
    assert c._client.timeout == 60.0
    assert make_llm(s, model="llama-3.3-70b-versatile").model == "llama-3.3-70b-versatile"
