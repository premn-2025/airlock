# Google setup

This guide connects Airlock to a real Google account. You only need it for the
demo and for `python -m airlock smoke-test`. The test suite and the live LLM
eval use the mock backend and need no Google credentials.

**Use a throwaway Google account.** Don't use your main account. Airlock
only ever reads one allowlisted sheet, creates drafts, and creates events. But
the OAuth scopes it needs allow more than that (see
[What the scopes allow](#what-the-scopes-allow)). A throwaway account limits the
damage if this code, or your machine, misbehaves.

Takes about 10 minutes. Google renames console menus from time to time. If a
label differs, look for the nearest equivalent.

## 1. Create a Cloud project

1. Sign in to <https://console.cloud.google.com/> **as the throwaway account**.
2. Open the project picker in the top bar, choose **New project**, name it
   e.g. `airlock-demo`, and create it.
3. Make sure the new project is selected in the top bar.

## 2. Enable the three APIs

Go to **APIs & Services → Library**. Search for each of these and click **Enable**:

- **Google Sheets API**
- **Gmail API**
- **Google Calendar API**

Leave everything else off. In particular, Airlock doesn't need the Drive API.

## 3. Configure the OAuth consent screen (Testing mode)

Go to **APIs & Services → OAuth consent screen**. On newer consoles this is
**Google Auth Platform**, with tabs for Branding, Audience, Data access and
Clients.

1. **App name**: `Airlock (local)`. **User support email** and **developer
   contact**: the throwaway address.
2. **Audience / User type**: **External**.
3. **Publishing status**: leave it in **Testing**. Don't publish the app, and
   don't submit it for verification.
4. **Test users**: add **the throwaway account's address**. In Testing mode,
   only listed test users can authorize the app. Anyone else gets
   `access_denied`.
5. **Data access / Scopes** (optional, but it makes the consent screen accurate). Add exactly:
   - `https://www.googleapis.com/auth/spreadsheets.readonly`
   - `https://www.googleapis.com/auth/gmail.compose`
   - `https://www.googleapis.com/auth/calendar.events`

## 4. Create the Desktop OAuth client

1. Go to **APIs & Services → Credentials** (or **Google Auth Platform →
   Clients**). Choose **Create credentials → OAuth client ID**.
2. **Application type: Desktop app**. Name it `airlock-cli`. Create it.
3. **Download JSON**, then save it in the repo as **`.secrets/credentials.json`**:

   ```bash
   mkdir -p .secrets
   mv ~/Downloads/client_secret_*.json .secrets/credentials.json
   ```

`.secrets/`, `credentials.json`, `client_secret*.json` and `token.json` are all
in `.gitignore`. Check with `git status` that nothing under `.secrets/` shows up.
This file contains a client secret. For Desktop apps Google doesn't treat it as
truly secret, but don't publish it anyway.

## 5. Point Airlock at it

```bash
cp .env.example .env               # then edit .env
cp policy.example.yaml policy.yaml # then edit policy.yaml
```

In `.env`:

```dotenv
GOOGLE_BACKEND=real
GOOGLE_CREDENTIALS_PATH=.secrets/credentials.json
GOOGLE_TOKEN_PATH=.secrets/token.json   # or ~/.airlock/token.json, outside the repo
```

In `policy.yaml` (also gitignored, because it holds real addresses):

```yaml
allowed_recipients:
  - you+demo@example.com          # addresses drafts may be addressed to
allowed_spreadsheet_ids:
  - 1AbC...xyz                    # from the sheet URL: docs.google.com/spreadsheets/d/<ID>/edit
```

Create the demo spreadsheet in the throwaway account's Drive. Put its ID on
the allowlist. Airlock refuses to read any spreadsheet that isn't listed.

## 6. Authorize: `python -m airlock auth`

```bash
python -m airlock auth
```

What happens:

1. It prints the three scopes it requests. Then it opens your browser on
   Google's consent page, using a loopback redirect on a random
   `localhost` port.
2. Sign in as the throwaway account. Google shows **"Google hasn't verified
   this app"**. That's expected for an app in Testing mode. Choose
   **Continue**.
3. Grant all three permissions.
4. The token is written to `GOOGLE_TOKEN_PATH`:
   - On macOS and Linux it gets mode `0600` inside a `0700` directory.
   - On Windows, POSIX modes aren't enforced. The file relies on your user
     profile's ACLs, so keep the repo inside your user profile.

Airlock refuses any token whose scopes aren't **exactly** these three. That
includes a broader token left over from another tool. If that happens, it
tells you to re-run `auth`.

The token is used only by the Google client library. It never appears in the
LLM's context, in the audit log, or in error messages; errors pass through the
audit redactor. Tests check all three.

> **Refresh tokens expire after about 7 days.** Google expires refresh tokens
> issued to apps in **Testing** mode that request user-data scopes after about
> 7 days. After that, every call fails with a message telling you to re-auth.
> **Re-run `python -m airlock auth` shortly before you record the demo.**

## 7. Verify by hand: `python -m airlock smoke-test`

```bash
python -m airlock smoke-test --yes-create-a-real-draft-and-event
```

The long flag is required. Without it, the command explains itself and does
nothing. It's never run in CI. It goes through the same schema → policy →
proposal → approval → executor pipeline as the agent, with no LLM involved. It
prints exactly what it does:

1. **Reads** `A1:C5` of the first allowlisted spreadsheet. Use `--sheet` and
   `--range` to change this.
2. Creates **one Gmail draft** with subject `[Airlock smoke test]`, addressed
   to the first `allowed_recipients` entry, or to `--to`, which must pass the
   allowlist. **The draft is not sent.**
3. Creates **one calendar event** titled `[Airlock smoke test]`, about a year
   from now, 30 minutes long:
   - no attendees;
   - `sendUpdates="none"`.

Check **Gmail → Drafts** and **Calendar**, then delete both by hand.

Optional read-only live tests (skipped unless you opt in):

```bash
AIRLOCK_LIVE_GOOGLE=1 python -m pytest tests/test_google_live.py
```

## What the scopes allow

Google has no "drafts only" or "insert only" scopes. So each scope Airlock asks
for permits more than Airlock does:

| Scope | Airlock calls | The scope would also allow |
|---|---|---|
| `spreadsheets.readonly` | `spreadsheets.values.get`, only for allowlisted IDs | reading **every** spreadsheet the account can open |
| `gmail.compose` | `users.drafts.create` | **sending mail** (`drafts.send`, `messages.send`), and reading and editing drafts |
| `calendar.events` | `events.insert` on `primary`, `sendUpdates="none"` | editing and deleting events on any calendar the account can write to, and inviting guests |

That Airlock never sends, edits or deletes is a property of **this code**, not
of the token. It's enforced by:

- a source scan, which allows no `.send(` / `drafts().send` /
  `messages().send` anywhere, and only three Google call chains in total;
- runtime tests against recording fake services;
- a restricted wrapper that exposes only those three methods.

It doesn't protect you from other code holding the token. Anyone who can read
`.secrets/token.json` can send mail as the throwaway account. That's why the
account should be a throwaway, and why the token stays local and gitignored.

## Revoking access

- Delete `.secrets/token.json`.
- Remove the grant at <https://myaccount.google.com/permissions> (look for
  `Airlock (local)`).
- Optionally, delete the OAuth client or the whole Cloud project.

## Troubleshooting

| Symptom | Fix |
|---|---|
| `access_denied` / "app is being tested" | Add the account under **Test users** (step 3). |
| `redirect_uri_mismatch` | The client must be of type **Desktop app**, not Web. |
| `HTTP 403 ... has not been used in project` / `API not enabled` | Enable that API (step 2) and wait a minute. |
| `HTTP 403 insufficient authentication scopes` | Re-run `python -m airlock auth` and grant all three boxes. |
| "token refresh was refused ... 7 days" | Testing-mode token expired. Re-run `python -m airlock auth`. |
| "token scopes are not exactly the Airlock scopes" | Delete the token and re-run `python -m airlock auth`. |
| `HTTP 404` on read | Wrong spreadsheet ID, or the sheet isn't in the throwaway account's Drive. |
