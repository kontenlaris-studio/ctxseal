<div align="center">

<img src="assets/logo.png?v=1" width="280" alt="CtxSeal logo">

# CtxSeal

**Sealed context vault for coding agents — large tool output stays out of the
context window, sealed locally under SHA-512.**

![version](https://img.shields.io/badge/version-1.5.0-0A1931?style=for-the-badge&labelColor=FF7A00)
[![CI](https://github.com/kontenlaris-studio/ctxseal/actions/workflows/ci.yml/badge.svg)](https://github.com/kontenlaris-studio/ctxseal/actions/workflows/ci.yml)
![python](https://img.shields.io/badge/Python-3.10%2B-0A1931?style=for-the-badge&labelColor=FF7A00)
![license](https://img.shields.io/badge/License-MIT-0A1931?style=for-the-badge&labelColor=FF7A00)
![by](https://img.shields.io/badge/By-Kontenlaris%20Studio-0A1931?style=for-the-badge&labelColor=FF7A00)

</div>

A coding agent reads files, runs commands and fetches pages — and every byte
of output lands in its context window. CtxSeal seals that output into a local
SQLite vault instead: chunked, deduplicated, compressed, and indexed with
FTS5. The agent gets a short receipt, then searches back only the small
snippets it actually needs.

One file, Python standard library only, zero dependencies, zero telemetry.
Nothing leaves your machine except a URL fetch you explicitly ask for.

## SHA-512 security basis

- **Content-addressed chunks** — every chunk is stored under its SHA-512
  digest, so identical output is stored once and any tampering changes the
  address.
- **Source manifests** — every sealed source carries a SHA-512 digest of its
  full content, optionally signed with **HMAC-SHA512** when `CTXSEAL_KEY` is
  set.
- **Hash-chained journal** — session decisions are appended to a SHA-512
  chain; editing history breaks the chain, and the chain head can be
  HMAC-signed.
- **`verify`** recomputes every chunk digest, every manifest, every
  signature, and the whole journal chain.
- **Hardened execution** — commands run as argv with **no shell**, a
  scrubbed environment (allowlist only, secrets do not leak in), a timeout,
  and a capped reply.
- **SSRF-guarded, IP-pinned fetch** — only public http(s) addresses;
  private, loopback and link-local targets are refused, including across
  redirects, and the connection goes to the validated IP so DNS rebinding
  cannot swap it between check and connect.
- **Concurrency-safe** — write transactions queue concurrent agents;
  the journal chain cannot fork under parallel writers.
- **Bounded capture** — command output streams into a 64 MiB cap; a
  runaway process is killed and the capture sealed as truncated.
- **Secret redaction** — obvious API keys, tokens, JWTs, bearer headers
  and private keys are masked before text sealing (`CTXSEAL_REDACT=0`
  disables; file sealing stays bit-for-bit).
- **Reversible install** — `ctxseal uninstall --host codex` removes the
  MCP entry, hooks and instruction block, preserving everything else.
- **Retention & backup** — `ctxseal prune --days 30`,
  `ctxseal export backup.db` (with SHA-512 sidecar) and
  `ctxseal import backup.db` (refuses a tampered backup).
- **Schema-versioned vault** — migrations are explicit and a vault from a
  newer CtxSeal is refused rather than silently corrupted.
- **Host doctor** — `ctxseal doctor --host codex` validates the MCP
  registration, hooks and instruction block in place.
- **Binary-safe sealing** — files seal bit-for-bit; the manifest SHA-512
  matches the original file, binary included.
- **Locked-down storage** — database mode `600` in a `700` directory.

Honest boundary: SHA-512 is a hash, not encryption. It proves integrity and,
with HMAC, authenticity — it does not hide content. CtxSeal protects the
vault with file permissions and by never sending it anywhere; if you need
confidentiality at rest, put the database on an encrypted volume.

## Quick start

```sh
pip install git+https://github.com/kontenlaris-studio/ctxseal
# or: pipx install git+https://github.com/kontenlaris-studio/ctxseal
# or clone and run python3 ctxseal.py — same single file either way
git clone https://github.com/kontenlaris-studio/ctxseal
cd ctxseal

# Seal a large log (agent gets a one-line receipt, not 2.6 MB)
python3 ctxseal.py index /var/log/app.log --label app-log

# Search it back: small ranked snippets only
python3 ctxseal.py search "payment gateway timeout"

# Run a command; full output is sealed, reply is capped
python3 ctxseal.py run --query "ERROR" -- make test

# Fetch a public page into the vault
python3 ctxseal.py fetch https://example.com/docs

# Journal a decision, resume later in <=2 KiB, verify everything
python3 ctxseal.py journal "chose FTS5 over embeddings" --kind decision
python3 ctxseal.py resume
CTXSEAL_KEY='your-secret' python3 ctxseal.py verify
python3 ctxseal.py stats
python3 ctxseal.py doctor
```

Default database: `~/.ctxseal/context.db` (override with `--db` or
`CTXSEAL_DB`). Set `CTXSEAL_LEAN=1` to skip the trigram index — roughly 3x
smaller database, word search only (no path/fragment matching).

## MCP server

CtxSeal speaks MCP over stdio, so any MCP-capable agent can use it:

```json
{
  "mcpServers": {
    "ctxseal": {
      "command": "python3",
      "args": ["/path/to/ctxseal.py", "mcp"]
    }
  }
}
```

Tools: `seal_index`, `seal_search`, `seal_run`, `seal_batch`, `seal_fetch`,
`seal_journal`, `seal_resume`, `seal_stats`, `seal_verify`, `seal_purge`.

## Automatic host hooks

Prevention beats cleanup: with hooks installed, large output never reaches
the context in the first place.

```sh
# Claude Code (merges into ~/.claude/settings.json, idempotent, with backup)
python3 ctxseal.py install-hooks

# Muse Code project hooks
python3 ctxseal.py install-hooks --settings .muse/hooks.json
```

What the hooks do, fail-open (a hook error never breaks the host):

- **PreToolUse** — a full-file `Read` over 16 KiB, a `WebFetch`, or a shell
  dump (`curl`, `cat`, bare `git log`, …) is denied with the exact `seal_*`
  call to use instead. Ranged reads pass through untouched.
- **PostToolUse** — output over 4 KiB that a host already delivered is
  sealed for later `seal_search`, leaving a small pointer.
- **SessionStart / PreCompact** — the ≤2 KiB state block is restored into
  context; compaction itself is journaled into the hash chain.
- **UserPromptSubmit** — journaled only if you opt in with
  `CTXSEAL_JOURNAL_PROMPTS=1`.

Ready-made configs live in `hooks/`. Batch work and visual stats:

```sh
echo '[["git","log","--stat"],["make","test"]]' | \
  python3 ctxseal.py batch --query "error"
python3 ctxseal.py stats --bar
```

## Supported hosts

One command registers CtxSeal's MCP server with your agent — merging into
its existing config, idempotently, with a backup:

```sh
python3 ctxseal.py install --host codex        # or gemini, opencode, …
python3 ctxseal.py install --all-detected      # every host found on disk
python3 ctxseal.py install --host kiro --dry-run
python3 ctxseal.py hosts                       # full list
```

| Host | Config written | Automatic hooks |
|---|---|---|
| Claude Code | `~/.claude/.mcp.json` + hooks in `~/.claude/settings.json` | yes |
| Muse Code | `.mcp.json` + `.muse/hooks.json` | yes |
| Codex | `~/.codex/config.toml` (`[mcp_servers.ctxseal]`) | MCP tools |
| Gemini CLI | `~/.gemini/settings.json` | MCP tools |
| Qwen Code | `~/.qwen/settings.json` | MCP tools |
| Pi | `~/.pi/agent/mcp.json` | MCP tools |
| OMP | `~/.omp/agent/mcp.json` | MCP tools |
| OpenCode | `~/.config/opencode/opencode.json` | MCP tools |
| Copilot CLI | `~/.copilot/mcp-config.json` | MCP tools |
| Kiro | `~/.kiro/settings/mcp.json` | MCP tools |
| VS Code | `.vscode/mcp.json` (`servers`) | MCP tools |
| ZCode | `~/.zcode/cli/config.json` (`mcp.servers`) | MCP tools |

Config paths and shapes were checked against host documentation in
December 2026, are covered by shape tests for all 12 hosts, and every
generated config is proven to launch a working MCP server by a handshake
test. They have not all been live-tested inside each host. Automatic
prevention hooks need a host hook contract, so today they run on Claude
Code and Muse Code; everywhere else the installer also writes a marked
CtxSeal block into the host's instruction file (`AGENTS.md`, `GEMINI.md`,
`QWEN.md`, `.github/muse-instructions.md`, …) telling the agent to use
the `seal_*` tools for large output.

## How it works

1. **Seal** — input is split losslessly into ≤4 KiB chunks (heading-aware for
   Markdown). Each chunk is SHA-512-addressed, zlib-compressed, and stored
   once no matter how many sources contain it.
2. **Index** — two contentless FTS5 indexes: Porter-stemmed for words,
   trigram for paths and fragments.
3. **Search** — AND-first matching with OR fallback, BM25 ranking per index,
   fused with Reciprocal Rank Fusion; snippets capped at 800 B.
4. **Resume** — the hash-chained journal condenses to a ≤2 KiB state block;
   full entries are one `resume <seq>` away.
5. **Verify** — digests, manifests, HMAC signatures and the journal chain
   are recomputed end to end.

## Measured, not marketed

`python3 bench/bench.py` on the author's machine (13 Dec 2026): a 2.61 MB
synthetic log (646 chunks) sealed in 0.31 s; a targeted search returned
349 B in 1.5 ms — 99.99% of that log kept out of context **for that query**;
full SHA-512 verification of every chunk in 0.03 s. Compressed chunk storage
was 0.41 MB; the FTS5 indexes are the disk cost (lean mode cuts the database
roughly 3x). Small outputs that must be read whole save nothing — CtxSeal is
for output that is large and whose answer is small.

## Tests

```sh
python3 -m unittest discover -s tests -v   # 31 tests
```

Covering dedup, tamper detection (chunk and journal), env scrubbing, output
caps, SSRF refusal, state-block cap, purge, permissions, host hooks, batch,
and an MCP smoke test.

## Dogfooding

CtxSeal seals its author's own bot logs (social-media publish errors and
a game-automation runner, ~1.2 MB) into a lean vault every 6 hours.
Measured on that corpus: sealing 0.66 s, targeted search ~13 ms returning
~3 KB instead of 1.19 MB (99.77% kept out of context), SHA-512 verify
clean. Lean mode keeps the vault at ~1.19 MB where the full trigram
index needed 4.57 MB.

## License

MIT. Original implementation by Kontenlaris Studio — the pattern (externalize
tool output, search it locally) is a public idea; no third-party code is
included.
