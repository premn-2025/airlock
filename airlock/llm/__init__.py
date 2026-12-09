"""LLM provider registry.

To add a provider: write llm/<name>_client.py with a class implementing
`complete()` (see base.py), then add one small factory + one PROVIDERS line here.
Factories import lazily so an unused provider's SDK need not be installed.
"""
from __future__ import annotations

from typing import TYPE_CHECKING, Callable

if TYPE_CHECKING:
    from ..config import Settings
    from .base import LLMClient

Factory = Callable[["Settings", "str | None"], "LLMClient"]

PROVIDERS: dict[str, Factory] = {}


def make_llm(settings: "Settings", model: str | None = None) -> "LLMClient":
    try:
        factory = PROVIDERS[settings.llm_provider]
    except KeyError:
        raise ValueError(f"unknown LLM_PROVIDER {settings.llm_provider!r}; known: {sorted(PROVIDERS)}") from None
    return factory(settings, model)
