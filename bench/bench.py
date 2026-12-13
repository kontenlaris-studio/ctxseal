#!/usr/bin/env python3
"""Honest local bench: index a large synthetic log, search it, verify it.

Reports bytes kept out of context for this workload only — not a universal
saving claim. Run: python3 bench/bench.py
"""
import json
import sys
import tempfile
import time
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ctxseal import Vault  # noqa: E402


def main() -> None:
    log = "\n".join(
        f"2026-12-13T10:{i % 60:02d}:{i % 60:02d} INFO worker-{i % 13} "
        f"job={i} path=/api/v1/orders/{i} status=200 ms={i % 240}"
        for i in range(30000)
    ) + "\nERROR payment gateway timeout order ZX-9917\n"
    with tempfile.TemporaryDirectory() as tmp:
        vault = Vault(Path(tmp) / "bench.db")
        t0 = time.time()
        sealed = vault.index_text("bench-log", log)
        index_s = time.time() - t0
        t0 = time.time()
        found = vault.search(["payment gateway timeout ZX-9917"])
        search_ms = (time.time() - t0) * 1000
        t0 = time.time()
        verified = vault.verify()
        verify_s = time.time() - t0
        stats = vault.stats()
        vault.close()
    raw = sealed["raw_bytes"]
    returned = found["returned_bytes"]
    print(json.dumps({
        "raw_bytes": raw, "chunks": sealed["chunks"],
        "index_seconds": round(index_s, 3),
        "search_ms": round(search_ms, 2),
        "search_returned_bytes": returned,
        "kept_out_pct_this_query": round(100 * (1 - returned / raw), 2),
        "verify_ok": verified["ok"], "verify_seconds": round(verify_s, 3),
        "db_bytes": stats["db_bytes"],
        "stored_chunk_bytes": stats["stored_bytes"],
    }, indent=1))


if __name__ == "__main__":
    main()
