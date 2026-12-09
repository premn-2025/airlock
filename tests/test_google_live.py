"""Real-credential checks. Skipped unless BOTH a token exists and
AIRLOCK_LIVE_GOOGLE=1 is set, so they never run in CI or by accident.
Read-only: writes are exercised by `python -m airlock smoke-test`, by hand."""
import os
from pathlib import Path

import pytest

from airlock.config import load_policy, load_settings

# Only touch .env when explicitly opted in, so collection never loads it into the test process.
OPTED_IN = os.environ.get("AIRLOCK_LIVE_GOOGLE") == "1"
settings = load_settings() if OPTED_IN else None
LIVE = OPTED_IN and Path(settings.google_token_path).exists()
pytestmark = pytest.mark.skipif(not LIVE, reason="no Google credentials / AIRLOCK_LIVE_GOOGLE!=1")


def test_live_token_has_exact_scopes():
    from airlock.google.auth import SCOPES, load_credentials
    creds = load_credentials(settings.google_token_path)
    assert set(creds.scopes) == set(SCOPES)


def test_live_read_allowlisted_sheet():
    from airlock.google.real import RealGoogleBackend
    from airlock.schemas import SheetsReadArgs
    pol = load_policy(settings.policy_path)
    assert pol.allowed_spreadsheet_ids, "policy.yaml needs allowed_spreadsheet_ids"
    b = RealGoogleBackend.from_settings(settings)
    values = b.read_sheet(SheetsReadArgs(spreadsheet_id=pol.allowed_spreadsheet_ids[0], range="A1:B2"))
    assert isinstance(values, list)
