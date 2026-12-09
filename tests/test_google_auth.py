"""OAuth scopes, token-file handling, and redacted error text. No network."""
import json
import os
import stat
import sys

import pytest

from airlock.google import auth
from airlock.google.auth import SCOPES, AuthError, check_scopes, load_credentials, write_private

FAKE_REFRESH = "1//" + "R" * 40
FAKE_ACCESS = "ya29." + "A" * 40


def test_exactly_three_least_privilege_scopes():
    assert SCOPES == (
        "https://www.googleapis.com/auth/spreadsheets.readonly",
        "https://www.googleapis.com/auth/gmail.compose",
        "https://www.googleapis.com/auth/calendar.events",
    )
    g = "https://www.googleapis.com/auth/"
    for broad in ("https://mail.google.com/", g + "gmail.send", g + "gmail.modify", g + "spreadsheets",
                  g + "calendar", g + "drive"):
        assert broad not in SCOPES


@pytest.mark.parametrize("granted", [
    [*SCOPES, "https://mail.google.com/"],
    [*SCOPES, "https://www.googleapis.com/auth/gmail.send"],
    list(SCOPES[:2]),
    [],
    None,
])
def test_check_scopes_refuses_anything_but_exact(granted):
    with pytest.raises(AuthError, match="not exactly"):
        check_scopes(granted)


def test_check_scopes_accepts_exact_in_any_order():
    check_scopes(list(reversed(SCOPES)))


def _token(tmp_path, scopes=SCOPES, **kw):
    p = tmp_path / ".secrets" / "token.json"
    info = {"token": FAKE_ACCESS, "refresh_token": FAKE_REFRESH, "client_id": "cid.apps.googleusercontent.com",
            "client_secret": "GOCSPX-" + "S" * 24, "scopes": list(scopes),
            "token_uri": "https://oauth2.googleapis.com/token", "expiry": "2999-01-01T00:00:00Z", **kw}
    write_private(p, json.dumps(info))
    return p


def test_load_credentials_missing_token(tmp_path):
    with pytest.raises(AuthError, match="airlock auth"):
        load_credentials(str(tmp_path / "nope.json"))


def test_load_credentials_refuses_broader_token(tmp_path):
    p = _token(tmp_path, scopes=[*SCOPES, "https://mail.google.com/"])
    with pytest.raises(AuthError, match="not exactly"):
        load_credentials(str(p))


def test_load_credentials_valid_token_without_network(tmp_path):
    creds = load_credentials(str(_token(tmp_path)))
    assert creds.valid and set(creds.scopes) == set(SCOPES)


def test_garbage_token_file_error_does_not_echo_contents(tmp_path):
    p = tmp_path / "token.json"
    p.write_text("{not json " + FAKE_REFRESH, encoding="utf-8")
    with pytest.raises(AuthError) as ei:
        load_credentials(str(p))
    assert FAKE_REFRESH not in str(ei.value) and ei.value.__cause__ is None


def test_auth_error_text_is_redacted():
    e = AuthError(f"boom {FAKE_ACCESS} {FAKE_REFRESH} GOCSPX-{'x' * 20}")
    assert FAKE_ACCESS not in str(e) and FAKE_REFRESH not in str(e) and "GOCSPX-" not in str(e)


def test_expired_token_refresh_refused_maps_to_reauth_message(tmp_path, monkeypatch):
    from google.auth.exceptions import RefreshError
    from google.oauth2.credentials import Credentials

    def refuse(self, request):
        raise RefreshError(f"invalid_grant: Token has been expired or revoked. {FAKE_REFRESH}")

    monkeypatch.setattr(Credentials, "refresh", refuse)
    p = _token(tmp_path, expiry="2000-01-01T00:00:00Z")
    with pytest.raises(AuthError) as ei:
        load_credentials(str(p))
    assert "7 days" in str(ei.value) and "airlock auth" in str(ei.value)
    assert FAKE_REFRESH not in str(ei.value)


def test_write_private_replaces_atomically_and_leaves_no_temp(tmp_path):
    p = tmp_path / "d" / "token.json"
    write_private(p, "one")
    write_private(p, "two")
    assert p.read_text(encoding="utf-8") == "two"
    assert [x.name for x in p.parent.iterdir()] == ["token.json"]


@pytest.mark.skipif(sys.platform == "win32", reason="POSIX permission bits are not enforced on Windows")
def test_token_file_is_owner_only(tmp_path):
    p = _token(tmp_path)
    assert stat.S_IMODE(os.stat(p).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(p.parent).st_mode) == 0o700


def test_run_auth_flow_requests_exact_scopes_and_saves_privately(tmp_path, monkeypatch):
    secrets = tmp_path / "client.json"
    secrets.write_text("{}", encoding="utf-8")
    seen = {}

    class FakeCreds:
        scopes = list(SCOPES)

        def to_json(self):
            return json.dumps({"refresh_token": FAKE_REFRESH, "scopes": list(SCOPES)})

    class FakeFlow:
        @classmethod
        def from_client_secrets_file(cls, path, scopes):
            seen["path"], seen["scopes"] = path, scopes
            return cls()

        def run_local_server(self, **kw):
            seen["kw"] = kw
            return FakeCreds()

    import google_auth_oauthlib.flow as flow_mod
    monkeypatch.setattr(flow_mod, "InstalledAppFlow", FakeFlow)
    token = tmp_path / ".secrets" / "token.json"
    granted = auth.run_auth_flow(str(secrets), str(token))
    assert seen["scopes"] == list(SCOPES) and granted == sorted(SCOPES)
    assert seen["kw"]["host"] == "localhost" and seen["kw"]["port"] == 0
    assert json.loads(token.read_text(encoding="utf-8"))["refresh_token"] == FAKE_REFRESH


def test_run_auth_flow_missing_client_file(tmp_path):
    with pytest.raises(AuthError, match="GOOGLE_SETUP"):
        auth.run_auth_flow(str(tmp_path / "missing.json"), str(tmp_path / "t.json"))


def test_token_paths_are_gitignored():
    root = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
    ignore = open(os.path.join(root, ".gitignore"), encoding="utf-8").read().splitlines()
    for pat in (".secrets/", "token.json", "credentials.json", "client_secret*.json"):
        assert pat in ignore
