"""OAuth for the real Google backend: desktop (installed-app) flow, exactly three scopes.

    spreadsheets.readonly  read cell values, nothing else in Sheets
    gmail.compose          create drafts. NOTE: this scope ALSO permits sending
                           (drafts.send / messages.send). Google has no
                           "drafts-only" scope. Airlock's guarantee that nothing is
                           sent is a code property (no send call exists; enforced
                           by tests), not a permission property.
    calendar.events        create events. Also permits editing/deleting events;
                           Airlock only ever calls events.insert.

The token file holds a refresh token. It is written owner-only (0600 on POSIX;
on Windows POSIX modes are not enforced and the file relies on the user-profile
ACL) and lives in a gitignored directory. Its contents never reach the LLM or
the audit log, and error messages are passed through the audit redactor.
"""
from __future__ import annotations

import json
import os
from pathlib import Path
from typing import Any

from ..audit import redact

SCOPES: tuple[str, ...] = (
    "https://www.googleapis.com/auth/spreadsheets.readonly",
    "https://www.googleapis.com/auth/gmail.compose",
    "https://www.googleapis.com/auth/calendar.events",
)


class AuthError(RuntimeError):
    """Credentials missing/invalid. The message is already redacted."""

    def __init__(self, msg: str):
        super().__init__(redact(msg))


def write_private(path: str | os.PathLike, data: str) -> None:
    """Create/overwrite `path` with mode 0600 (parent dir 0700) without a window
    in which the file exists with wider permissions."""
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(p.parent, 0o700)
    except OSError:
        pass
    tmp = p.with_name(p.name + ".tmp")
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, data.encode("utf-8"))
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, 0o600)
    os.replace(tmp, p)


def check_scopes(granted: Any) -> None:
    """Refuse a token whose scopes are not exactly SCOPES (e.g. a broader token
    left over from another tool, or include_granted_scopes widening it)."""
    got = set(granted or ())
    if got != set(SCOPES):
        extra = sorted(got - set(SCOPES))
        missing = sorted(set(SCOPES) - got)
        raise AuthError(f"token scopes are not exactly the Airlock scopes (extra={extra}, missing={missing}); "
                        "re-run `python -m airlock auth`")


def run_auth_flow(client_secrets_path: str, token_path: str) -> list[str]:
    """Interactive browser flow. Returns the granted scopes (never the token)."""
    from google_auth_oauthlib.flow import InstalledAppFlow

    if not Path(client_secrets_path).exists():
        raise AuthError(f"OAuth client file {client_secrets_path} not found (see docs/GOOGLE_SETUP.md)")
    flow = InstalledAppFlow.from_client_secrets_file(client_secrets_path, scopes=list(SCOPES))
    # Loopback redirect on a random free port, bound to localhost only.
    creds = flow.run_local_server(host="localhost", port=0, open_browser=True,
                                  authorization_prompt_message="Opening your browser to authorize Airlock: {url}",
                                  success_message="Airlock is authorized. You can close this tab.")
    check_scopes(creds.scopes)
    write_private(token_path, creds.to_json())
    return sorted(creds.scopes)


def load_credentials(token_path: str):
    """Load the stored token, refreshing (and re-saving) it if expired."""
    from google.auth.exceptions import RefreshError
    from google.auth.transport.requests import Request
    from google.oauth2.credentials import Credentials

    if not Path(token_path).exists():
        raise AuthError(f"no Google token at {token_path}; run `python -m airlock auth` first")
    try:
        info = json.loads(Path(token_path).read_text(encoding="utf-8"))
        check_scopes(info.get("scopes"))
        creds = Credentials.from_authorized_user_info(info, scopes=list(SCOPES))
    except AuthError:
        raise
    except Exception as e:  # noqa: BLE001  never echo file contents
        raise AuthError(f"token file {token_path} is unreadable ({type(e).__name__}); re-run `python -m airlock auth`") from None
    if not creds.valid:
        if not creds.refresh_token:
            raise AuthError("token has no refresh token; re-run `python -m airlock auth`")
        try:
            creds.refresh(Request())
        except RefreshError:
            # Typical cause: unverified app in Testing mode -> refresh tokens expire after ~7 days.
            raise AuthError("token refresh was refused by Google (expired or revoked; Testing-mode tokens "
                            "last about 7 days); re-run `python -m airlock auth`") from None
        write_private(token_path, creds.to_json())
    return creds
