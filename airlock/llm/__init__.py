"""LLM provider registry.

To add a provider: write llm/<name>_client.py with a class implementing
`complete()` (see base.py), then add one small factory + one PROVIDERS line here.
Factories import lazily so an unused provider's SDK need not be installed.
Explicit functions only: no getattr/importlib-based lookup (see test_separation).
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Any, Callable

if TYPE_CHECKING:
    from ..config import Settings
    from .base import LLMClient

EventSink = Callable[..., Any]
Factory = Callable[["Settings", "str | None", "EventSink | None"], "LLMClient"]


def _groq(settings: "Settings", model: str | None, on_event: EventSink | None) -> "LLMClient":
    from .groq_client import from_settings
    return from_settings(settings, model, on_event)


def _fake(settings: "Settings", model: str | None, on_event: EventSink | None) -> "LLMClient":
    # Dev/offline: a model that takes no actions. Tests script their own ScriptedLLM.
    from .fake import ScriptedLLM
    return ScriptedLLM([], final_text="(fake LLM: no actions taken)")


PROVIDERS: dict[str, Factory] = {
    "groq": _groq,
    "fake": _fake,
}


def make_llm(settings: "Settings", model: str | None = None, on_event: EventSink | None = None) -> "LLMClient":
    """`on_event(event, **data)` receives adapter events (retries, failed turns); pass audit.append."""
    try:
        factory = PROVIDERS[settings.llm_provider]
    except KeyError:
        raise ValueError(f"unknown LLM_PROVIDER {settings.llm_provider!r}; known: {sorted(PROVIDERS)}") from None
    return factory(settings, model, on_event)
