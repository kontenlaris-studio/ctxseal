# Changelog

## 1.5.0 — 2026-12-13
- Fetch decompresses gzip/deflate (with decompressed-size cap) so sealed
  pages are searchable text, not compressed bytes.
- seal_run children get stdin=DEVNULL; they can no longer consume the
  MCP protocol pipe.
- Schema versioning with migration hook and future-vault refusal;
  busy_timeout raised for concurrent first-open.
- doctor --host validates a host registration; install --no-instructions.
- SECURITY.md, issue templates, CI workflow example in ci/.

## 1.4.0 — 2026-12-13
- Concurrency fix: BEGIN IMMEDIATE write transactions; parallel journal
  writers no longer lose entries or fork the hash chain (80/80 in test).
- Bounded run capture: output streams into a 64 MiB cap, runaway
  processes are killed, capture sealed with truncated=true.
- Secret redaction before text sealing (keys/tokens/JWT/bearer/private
  keys), CTXSEAL_REDACT=0 to disable; files remain bit-for-bit.
- uninstall per host (MCP entry + hooks + instruction block), upgrade
  --check, prune --days, export/import with SHA-512 sidecar verification.
- MCP protocol version negotiation; broader hook dump patterns
  (grep -r, docker/kubectl logs, journalctl, ls -R, find).

## 1.3.0 — 2026-12-13
- Binary-safe sealing: files seal bit-for-bit, manifest SHA-512 matches the
  original (previously binary input was force-decoded as text).
- IP-pinned fetch: connection goes to the validated IP, closing the DNS
  rebinding window; TLS still verifies against the hostname.
- Installer writes a marked CtxSeal block into each host's instruction
  file (AGENTS.md / GEMINI.md / QWEN.md / muse-instructions / …).
- Handshake test: every generated host config launches a working MCP
  server. Windows path quoting for hook commands and Codex TOML.
- Packaging: pyproject.toml, `pip install` / `pipx install`, `ctxseal`
  console command.

## 1.2.0 — 2026-12-13
- Host installers for 12 coding agents: Claude Code, Codex, Gemini CLI,
  Qwen Code, Pi, OMP, OpenCode, Copilot CLI, Kiro, VS Code, ZCode, and
  Muse Code. `ctxseal install --host <name>`, `--all-detected`,
  `--dry-run`; merges are idempotent and backed up.
- `ctxseal hosts` lists every supported host, config path and format.
- CONTRIBUTING.md.

## 1.1.0 — 2026-12-13
- Automatic host hooks (Claude Code / Muse Code payload shape):
  PreToolUse prevention, PostToolUse sealing, SessionStart/PreCompact
  state restore, fail-open. `install-hooks` merges idempotently.
- `seal_batch`: many commands, one search. `stats --bar` visual report.

## 1.0.0 — 2026-12-13
- First release: SHA-512 content-addressed chunks, HMAC-SHA512 manifest
  signing, hash-chained journal, FTS5 Porter+trigram search, hardened
  no-shell runner, SSRF-guarded fetch, MCP stdio server. Stdlib only, MIT.
