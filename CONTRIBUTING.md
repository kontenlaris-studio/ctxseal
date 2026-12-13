# Contributing to CtxSeal

CtxSeal is one Python file, standard library only. Keep it that way:
no new dependencies, no network calls beyond the explicit SSRF-guarded
`fetch`, no telemetry ever.

## Ground rules

- Every change ships with a test. Run the suite before and after:
  `python3 -m unittest discover -s tests -v`
- Security claims must be measured or provable from the code. SHA-512 is
  integrity/authenticity, never described as encryption.
- Host config shapes (paths, key names) must be checked against the host's
  own documentation, with the check date noted in the commit message.
- Hooks stay fail-open: a hook error must never break the host agent.

## Reporting bugs

Include your host (Claude Code, Codex, …), Python version, the exact
command, and `python3 ctxseal.py doctor` output. Never paste a
`CTXSEAL_KEY` value or sealed content you consider private.
