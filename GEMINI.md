<!-- ctxseal:start -->
## CtxSeal: keep large output out of context

- Before reading a file over ~16 KiB whole, fetching a URL, or running a
  command with large output (logs, test suites, `git log`, JSON APIs),
  use the CtxSeal MCP tools instead: `seal_index` / `seal_fetch` /
  `seal_run` / `seal_batch` seal the full output locally under SHA-512,
  then `seal_search` returns only the small snippets you need.
- Record important decisions with `seal_journal`; restore session state
  with `seal_resume` after compaction.
- Never paste sealed content back in full; search it.
<!-- ctxseal:end -->
