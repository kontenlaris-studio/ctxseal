import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ctxseal import Vault, sha512_hex  # noqa: E402

LOG = "\n".join(
    f"2026-12-13 INFO worker-{i % 7} processed job {i} in {i % 90}ms"
    for i in range(4000)
) + "\n2026-12-13 ERROR payment gateway timeout for order ZX-9917\n"


class CtxSealTest(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.TemporaryDirectory()
        os.environ["CTXSEAL_KEY"] = "test-key"
        self.vault = Vault(Path(self.tmp.name) / "v.db")

    def tearDown(self):
        self.vault.close()
        self.tmp.cleanup()
        os.environ.pop("CTXSEAL_KEY", None)

    def test_index_search_snippet_small(self):
        out = self.vault.index_text("log", LOG)
        self.assertGreater(out["raw_bytes"], 200_000)
        self.assertTrue(out["signed"])
        found = self.vault.search(["payment gateway timeout ZX-9917"])
        self.assertTrue(found["hits"])
        self.assertIn("ZX-9917", found["hits"][0]["snippet"])
        self.assertLess(found["returned_bytes"], out["raw_bytes"] // 20)

    def test_dedup_same_content(self):
        self.vault.index_text("a", LOG)
        before = self.vault.stats()["unique_chunks"]
        self.vault.index_text("b", LOG)
        self.assertEqual(self.vault.stats()["unique_chunks"], before)
        again = self.vault.index_text("a", LOG)
        self.assertTrue(again["unchanged"])

    def test_verify_ok_and_tamper_detected(self):
        self.vault.index_text("log", LOG)
        self.vault.journal_add("decision", "ship it")
        self.assertTrue(self.vault.verify()["ok"])
        self.vault.db.execute(
            "UPDATE journal SET payload='forged' WHERE seq=1")
        self.vault.db.commit()
        result = self.vault.verify()
        self.assertFalse(result["ok"])
        self.assertTrue(any("chain" in p for p in result["problems"]))

    def test_chunk_tamper_detected(self):
        self.vault.index_text("x", "hello sealed world\n" * 50)
        self.vault.db.execute(
            "UPDATE chunks SET body=? WHERE rowid=1",
            (__import__("zlib").compress(b"forged content"),))
        self.vault.db.commit()
        self.assertFalse(self.vault.verify()["ok"])

    def test_run_no_shell_env_scrubbed(self):
        os.environ["CTXSEAL_SECRET_PROBE"] = "leaked"
        try:
            out = self.vault.run(
                [sys.executable, "-c",
                 "import os; print(os.environ.get("
                 "'CTXSEAL_SECRET_PROBE', 'absent'))"])
        finally:
            os.environ.pop("CTXSEAL_SECRET_PROBE", None)
        self.assertEqual(out["exit_code"], 0)
        self.assertIn("absent", out["output"])
        self.assertEqual(out["sha512"], sha512_hex(b"absent\n"))

    def test_run_large_output_capped_and_searchable(self):
        out = self.vault.run(
            [sys.executable, "-c",
             "print('noise line\\n' * 20000); print('NEEDLE-42')"],
            query="NEEDLE-42")
        self.assertGreater(out["raw_bytes"], 200_000)
        self.assertTrue(any("NEEDLE-42" in h["snippet"]
                            for h in out["hits"]))

    def test_fetch_blocks_private(self):
        with self.assertRaises(Exception):
            self.vault.fetch("http://127.0.0.1:9/secret")
        with self.assertRaises(ValueError):
            self.vault.fetch("file:///etc/passwd")

    def test_resume_state_cap(self):
        for i in range(40):
            self.vault.journal_add("note", f"entry {i} " + "x" * 300)
        state = self.vault.resume()
        self.assertLessEqual(state["state_bytes"], 2048 + 64)
        one = self.vault.resume(1)
        self.assertTrue(one["found"])

    def test_purge(self):
        self.vault.index_text("gone", LOG)
        self.assertTrue(self.vault.purge("gone")["purged"])
        self.assertEqual(self.vault.search(["ZX-9917"])["hits"], [])
        self.assertTrue(self.vault.verify()["ok"])

    def test_doctor_and_permissions(self):
        report = self.vault.doctor()
        self.assertTrue(report["ok"], report)
        mode = oct(Path(self.tmp.name, "v.db").stat().st_mode & 0o777)
        self.assertEqual(mode, "0o600")

    def test_mcp_smoke(self):
        db = str(Path(self.tmp.name) / "mcp.db")
        script = Path(__file__).resolve().parent.parent / "ctxseal.py"
        msgs = "\n".join(json.dumps(m) for m in [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"},
            {"jsonrpc": "2.0", "id": 3, "method": "tools/call",
             "params": {"name": "seal_index",
                        "arguments": {"label": "t", "text": LOG}}},
            {"jsonrpc": "2.0", "id": 4, "method": "tools/call",
             "params": {"name": "seal_search",
                        "arguments": {"queries": ["ZX-9917"]}}},
        ]) + "\n"
        proc = subprocess.run(
            [sys.executable, str(script), "--db", db, "mcp"],
            input=msgs, capture_output=True, text=True, timeout=30)
        replies = [json.loads(l) for l in proc.stdout.splitlines()]
        self.assertEqual(len(replies), 4)
        self.assertEqual(len(replies[1]["result"]["tools"]), 9)
        self.assertIn("ZX-9917", replies[3]["result"]["content"][0]["text"])


if __name__ == "__main__":
    unittest.main()
