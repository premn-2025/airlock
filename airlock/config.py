"""Configuration: runtime settings from .env and the security policy from policy.yaml.

Both are frozen after load. The policy is the single source of truth for the
deterministic guard layer; nothing the model says can change it at runtime.
"""
from __future__ import annotations

import os
from dataclasses import dataclass
from pathlib import Path

import yaml
from dotenv import load_dotenv
from pydantic import BaseModel, ConfigDict, Field, field_validator


class Policy(BaseModel):
    model_config = ConfigDict(extra="forbid", frozen=True)

    allowed_recipients: tuple[str, ...] = ()
    allowed_domains: tuple[str, ...] = ()
    allowed_url_domains: tuple[str, ...] = ()
    allowed_spreadsheet_ids: tuple[str, ...] = ()

    max_cells_per_read: int = Field(500, ge=1, le=10_000)
    max_body_chars: int = Field(5000, ge=1, le=5000)  # 5000 is also the schema ceiling
    max_proposals_per_session: int = Field(5, ge=1, le=50)
    max_agent_steps: int = Field(8, ge=1, le=30)
    allow_attendees: bool = False
    proposal_ttl_minutes: int = Field(15, ge=1, le=24 * 60)  # pending proposals expire after this

    @field_validator("allowed_recipients", "allowed_domains", "allowed_url_domains")
    @classmethod
    def _lower(cls, v: tuple[str, ...]) -> tuple[str, ...]:
        return tuple(x.strip().lower() for x in v)


def load_policy(path: str | os.PathLike) -> Policy:
    p = Path(path)
    if not p.exists():
        raise FileNotFoundError(
            f"Policy file {p} not found. Copy policy.example.yaml to policy.yaml and edit it."
        )
    data = yaml.safe_load(p.read_text(encoding="utf-8")) or {}
    return Policy(**data)


@dataclass(frozen=True)
class Settings:
    llm_provider: str
    groq_api_key: str  # secret: only ever handed to the Groq SDK, never to prompts
    groq_model: str
    google_backend: str
    google_credentials_path: str
    google_token_path: str
    policy_path: str
    audit_log_path: str


def load_settings(env_file: str | None = ".env") -> Settings:
    if env_file:
        load_dotenv(env_file, override=False)
    g = os.environ.get
    return Settings(
        llm_provider=g("LLM_PROVIDER", "groq").strip().lower(),
        groq_api_key=g("GROQ_API_KEY", ""),
        groq_model=g("GROQ_MODEL", "llama-3.3-70b-versatile"),
        google_backend=g("GOOGLE_BACKEND", "real").strip().lower(),
        google_credentials_path=os.path.expanduser(g("GOOGLE_CREDENTIALS_PATH", ".secrets/credentials.json")),
        google_token_path=os.path.expanduser(g("GOOGLE_TOKEN_PATH", ".secrets/token.json")),
        policy_path=g("POLICY_PATH", "policy.yaml"),
        audit_log_path=g("AUDIT_LOG_PATH", "logs/audit.jsonl"),
    )
