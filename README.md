# Airlock

A tool-using LLM agent for Google Workspace in which nothing with a side effect
happens without explicit human approval. The agent can read an allowlisted
sheet. It can only *propose* Gmail drafts (never sends) and calendar events (no
invitations). A deterministic policy engine outside the model decides what a
human is even allowed to approve.

> Work in progress: the approval UI, the live eval results and the full
> documentation are still being written. See [PLAN.md](PLAN.md).

## Commands so far

```bash
python -m airlock ui --scripted-demo        # try the approval UI: no API keys, no Google account needed
python -m airlock ui [--mock]               # the approval UI on http://127.0.0.1:8765 (the only place approvals happen)
python -m airlock run "<request>" --mock   # one-shot: prints the model's actions + policy decisions; cannot approve
python -m airlock llm-check                 # one tiny real Groq call (needs GROQ_API_KEY in .env)
python -m airlock auth                      # Google OAuth, see docs/GOOGLE_SETUP.md
python -m airlock smoke-test --yes-create-a-real-draft-and-event   # verify a real Google setup by hand
python -m airlock audit verify              # check the audit log hash chain
python -m pytest                            # full suite: no network, no credentials
```

## About the live eval

The live eval measures the **model** with a **deliberately plain, fixed system
prompt**. That prompt was not tuned to the injection corpus. A test pins its
hash, so any change has to be a visible, deliberate edit. The point is to show
how often a stock model actually tries the injected action. Airlock's guards
have to hold either way, and the corpus tests show that they do with a scripted
attacker that always complies.
