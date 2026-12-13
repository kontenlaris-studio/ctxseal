import json
import os
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from ctxseal import (HOSTS, Vault, detected_hosts, handle_hook,  # noqa: E402
                     install_host, install_hooks, redact_secrets,
                     doctor_host, sha512_hex, stats_bar, uninstall_host)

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
        self.assertEqual(len(replies[1]["result"]["tools"]), 10)
        self.assertIn("ZX-9917", replies[3]["result"]["content"][0]["text"])

    def test_hook_pretooluse_denies_large_read_and_dump(self):
        big = Path(self.tmp.name) / "big.log"
        big.write_text("x" * 50000)
        deny = handle_hook(self.vault, {
            "hook_event_name": "PreToolUse", "tool_name": "Read",
            "tool_input": {"file_path": str(big)}})
        self.assertEqual(
            deny["hookSpecificOutput"]["permissionDecision"], "deny")
        ranged = handle_hook(self.vault, {
            "hook_event_name": "PreToolUse", "tool_name": "Read",
            "tool_input": {"file_path": str(big), "offset": 1, "limit": 5}})
        self.assertIsNone(ranged)
        dump = handle_hook(self.vault, {
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "curl https://example.com/big.json"}})
        self.assertEqual(
            dump["hookSpecificOutput"]["permissionDecision"], "deny")
        ok = handle_hook(self.vault, {
            "hook_event_name": "PreToolUse", "tool_name": "Bash",
            "tool_input": {"command": "git status --short"}})
        self.assertIsNone(ok)

    def test_hook_posttooluse_seals_and_session_restores(self):
        reply = handle_hook(self.vault, {
            "hook_event_name": "PostToolUse", "tool_name": "Bash",
            "tool_response": LOG})
        self.assertIn("sealed", reply["hookSpecificOutput"]
                      ["additionalContext"])
        self.assertTrue(self.vault.search(["ZX-9917"])["hits"])
        self.vault.journal_add("decision", "use ctxseal hooks")
        start = handle_hook(self.vault, {"hook_event_name": "SessionStart"})
        self.assertIn("use ctxseal hooks",
                      start["hookSpecificOutput"]["additionalContext"])
        handle_hook(self.vault, {"hook_event_name": "PreCompact"})
        self.assertTrue(self.vault.verify()["ok"])

    def test_install_hooks_idempotent_and_preserving(self):
        settings = Path(self.tmp.name) / "settings.json"
        settings.write_text(json.dumps({"theme": "dark", "hooks": {
            "Stop": [{"hooks": [{"type": "command", "command": "echo hi"}]}]}}))
        first = install_hooks(str(settings), "python3 ctxseal.py hook")
        second = install_hooks(str(settings), "python3 ctxseal.py hook")
        data = json.loads(settings.read_text())
        self.assertEqual(len(first["added"]), 4)
        self.assertTrue(second["already_present"])
        self.assertEqual(data["theme"], "dark")
        self.assertIn("Stop", data["hooks"])
        self.assertIn("PreToolUse", data["hooks"])

    def test_batch_and_stats_bar(self):
        out = self.vault.batch(
            [[sys.executable, "-c", "print('alpha NEEDLE-1')"],
             [sys.executable, "-c", "print('beta ' * 5000)"]],
            ["NEEDLE-1"])
        self.assertEqual([r["exit_code"] for r in out["runs"]], [0, 0])
        self.assertTrue(any("NEEDLE-1" in h["snippet"]
                            for h in out["hits"]))
        self.assertIn("kept out", stats_bar(self.vault.stats()))

    def test_install_all_hosts_idempotent(self):
        home = Path(self.tmp.name) / "home"
        project = Path(self.tmp.name) / "proj"
        home.mkdir(); project.mkdir()
        self.assertEqual(len(HOSTS), 12)
        for host in HOSTS:
            first = install_host(host, home=home, project=project,
                                 python="python3", script="/x/ctxseal.py")
            second = install_host(host, home=home, project=project,
                                  python="python3", script="/x/ctxseal.py")
            self.assertTrue(first["changed"], host)
            self.assertFalse(second["changed"], host)
            self.assertTrue(Path(first["config"]).exists(), host)
        codex = (home / ".codex/config.toml").read_text()
        self.assertEqual(codex.count("[mcp_servers.ctxseal]"), 1)
        opencode = json.loads(
            (home / ".config/opencode/opencode.json").read_text())
        self.assertEqual(opencode["mcp"]["ctxseal"]["command"],
                         ["python3", "/x/ctxseal.py", "mcp"])
        zcode = json.loads((home / ".zcode/cli/config.json").read_text())
        self.assertTrue(zcode["mcp"]["servers"]["ctxseal"]["enable"])
        vscode = json.loads((project / ".vscode/mcp.json").read_text())
        self.assertEqual(vscode["servers"]["ctxseal"]["type"], "stdio")
        claude_hooks = json.loads(
            (home / ".claude/settings.json").read_text())
        self.assertIn("PreToolUse", claude_hooks["hooks"])

    def test_install_preserves_existing_and_dry_run(self):
        home = Path(self.tmp.name) / "home2"
        (home / ".gemini").mkdir(parents=True)
        settings = home / ".gemini/settings.json"
        settings.write_text(json.dumps(
            {"theme": "dark", "mcpServers": {"other": {"command": "x"}}}))
        dry = install_host("gemini", home=home, dry_run=True)
        self.assertTrue(dry["dry_run"])
        self.assertNotIn("ctxseal", settings.read_text())
        install_host("gemini", home=home)
        data = json.loads(settings.read_text())
        self.assertEqual(data["theme"], "dark")
        self.assertIn("other", data["mcpServers"])
        self.assertIn("ctxseal", data["mcpServers"])
        self.assertIn("gemini", detected_hosts(home))

    def test_binary_seals_bit_for_bit(self):
        import hashlib
        data = bytes(range(256)) * 100
        f = Path(self.tmp.name) / "bin.dat"
        f.write_bytes(data)
        out = self.vault.index_file(str(f))
        self.assertEqual(out["raw_bytes"], len(data))
        self.assertEqual(out["sha512"], hashlib.sha512(data).hexdigest())
        self.assertTrue(self.vault.verify()["ok"])

    def test_fetch_pinned_local_and_private_blocked(self):
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                if self.path == "/redir":
                    self.send_response(302)
                    self.send_header("Location", "/target")
                    self.end_headers()
                    return
                body = b"pinned-ok " + self.headers.get("Host", "").encode()
                self.send_response(200)
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        thread = threading.Thread(target=server.serve_forever, daemon=True)
        thread.start()
        try:
            url = f"http://127.0.0.1:{server.server_port}/redir"
            data = Vault._fetch_pinned(url, allow_private=True)
            self.assertTrue(data.startswith(b"pinned-ok 127.0.0.1"))
            with self.assertRaises(ValueError):
                Vault._fetch_pinned(url)  # private target refused
        finally:
            server.shutdown()

    def test_instructions_block_idempotent(self):
        home = Path(self.tmp.name) / "home3"
        project = Path(self.tmp.name) / "proj3"
        project.mkdir(parents=True)
        (project / "AGENTS.md").write_text("# My rules\n\nBe nice.\n")
        first = install_host("codex", home=home, project=project)
        second = install_host("codex", home=home, project=project)
        text = (project / "AGENTS.md").read_text()
        self.assertTrue(first["instructions_changed"])
        self.assertFalse(second["instructions_changed"])
        self.assertIn("Be nice.", text)
        self.assertEqual(text.count("ctxseal:start"), 1)

    def test_every_host_config_launches_mcp(self):
        home = Path(self.tmp.name) / "home4"
        project = Path(self.tmp.name) / "proj4"
        home.mkdir(); project.mkdir()
        script = str(Path(__file__).resolve().parent.parent / "ctxseal.py")
        msgs = "\n".join(json.dumps(m) for m in [
            {"jsonrpc": "2.0", "id": 1, "method": "initialize"},
            {"jsonrpc": "2.0", "id": 2, "method": "tools/list"}]) + "\n"
        for host in HOSTS:
            result = install_host(host, home=home, project=project,
                                  python=sys.executable, script=script)
            config = Path(result["config"])
            if result["kind"] == "toml":
                argv = [sys.executable, script, "mcp"]
                self.assertIn("[mcp_servers.ctxseal]", config.read_text())
            elif result["kind"] == "opencode":
                argv = json.loads(config.read_text())["mcp"]["ctxseal"]["command"]
            elif result["kind"] == "vscode":
                entry = json.loads(config.read_text())["servers"]["ctxseal"]
                argv = [entry["command"], *entry["args"]]
            elif result["kind"] == "zcode":
                entry = json.loads(config.read_text())["mcp"]["servers"]["ctxseal"]
                argv = [entry["command"], *entry["args"]]
            else:
                entry = json.loads(config.read_text())["mcpServers"]["ctxseal"]
                argv = [entry["command"], *entry["args"]]
            proc = subprocess.run(argv, input=msgs, capture_output=True,
                                  text=True, timeout=30,
                                  env={**os.environ,
                                       "CTXSEAL_DB": str(
                                           Path(self.tmp.name) / "h.db")})
            replies = [json.loads(l) for l in proc.stdout.splitlines()]
            self.assertEqual(len(replies[1]["result"]["tools"]), 10, host)

    def test_windows_paths_quoted(self):
        home = Path(self.tmp.name) / "home5"
        result = install_host(
            "codex", home=home, project=Path(self.tmp.name),
            python=r"C:\Program Files\Python\python.exe",
            script=r"C:\Users\a b\ctxseal.py")
        text = Path(result["config"]).read_text()
        self.assertIn(r'"C:\\Program Files\\Python\\python.exe"', text)
        claude = install_host(
            "claude-code", home=home, project=Path(self.tmp.name),
            python=r"C:\Program Files\Python\python.exe",
            script=r"C:\Users\a b\ctxseal.py")
        hooks = json.loads((home / ".claude/settings.json").read_text())
        command = hooks["hooks"]["PreToolUse"][0]["hooks"][0]["command"]
        self.assertTrue(command.startswith('"C:'), command)

    def test_concurrent_journal_chain_intact(self):
        import threading
        db = str(Path(self.tmp.name) / "conc.db")

        def writer(n):
            vault = Vault(db)
            for i in range(20):
                vault.journal_add("note", f"w{n}-{i}")
            vault.close()

        threads = [threading.Thread(target=writer, args=(n,))
                   for n in range(4)]
        for t in threads:
            t.start()
        for t in threads:
            t.join()
        verdict = Vault(db).verify()
        self.assertEqual(verdict["journal_entries"], 80)
        self.assertTrue(verdict["ok"], verdict)

    def test_run_output_cap_truncates(self):
        out = self.vault.run(
            [sys.executable, "-c", "print('x' * 100000)"],
            max_bytes=10000)
        self.assertTrue(out["truncated"])
        self.assertLessEqual(out["raw_bytes"], 10000)

    def test_secret_redaction(self):
        text, count = redact_secrets(
            "key sk-abcdefghijklmnopqrstuvwxyz012345 and "
            "api_key=supersecretvalue123 Bearer abcdefghijklmnopqrstuvwxyz")
        self.assertGreaterEqual(count, 3)
        self.assertNotIn("supersecretvalue123", text)
        out = self.vault.index_text("secret-doc",
                                    "token ghp_" + "A" * 36)
        self.assertEqual(out["redactions"], 1)
        hits = self.vault.search(["token"])["hits"]
        self.assertNotIn("ghp_", hits[0]["snippet"])

    def test_uninstall_removes_only_ctxseal(self):
        home = Path(self.tmp.name) / "home6"
        project = Path(self.tmp.name) / "proj6"
        home.mkdir(); project.mkdir()
        (project / "AGENTS.md").write_text("# Mine\n")
        install_host("codex", home=home, project=project)
        install_host("claude-code", home=home, project=project)
        out = uninstall_host("codex", home=home, project=project)
        self.assertIn("mcp", out["removed"])
        self.assertNotIn("ctxseal", (home / ".codex/config.toml").read_text())
        self.assertIn("# Mine", (project / "AGENTS.md").read_text())
        self.assertNotIn("ctxseal:start", (project / "AGENTS.md").read_text())
        out = uninstall_host("claude-code", home=home, project=project)
        self.assertIn("hooks", out["removed"])
        settings = json.loads((home / ".claude/settings.json").read_text())
        self.assertNotIn("ctxseal", json.dumps(settings))

    def test_prune_and_export_import(self):
        self.vault.index_text("old-doc", "ancient content here")
        self.vault.db.execute(
            "UPDATE sources SET created_at=created_at-40*86400"
            " WHERE label='old-doc'")
        self.vault.index_text("new-doc", "fresh content here")
        out = self.vault.prune(30)
        self.assertEqual(out["pruned_sources"], ["old-doc"])
        dest = str(Path(self.tmp.name) / "backup.db")
        exported = self.vault.export(dest)
        self.assertTrue(Path(dest + ".sha512").exists())
        restored = Vault.import_backup(
            dest, str(Path(self.tmp.name) / "restored.db"))
        self.assertTrue(restored["verify_ok"])
        Path(dest).write_bytes(Path(dest).read_bytes() + b"tamper")
        with self.assertRaises(ValueError):
            Vault.import_backup(dest, str(Path(self.tmp.name) / "x.db"))

    def test_mcp_protocol_negotiation(self):
        msgs = json.dumps({"jsonrpc": "2.0", "id": 1, "method": "initialize",
                           "params": {"protocolVersion": "2025-06-18"}}) + "\n"
        proc = subprocess.run(
            [sys.executable, str(Path(__file__).resolve().parent.parent
                                 / "ctxseal.py"),
             "--db", str(Path(self.tmp.name) / "m.db"), "mcp"],
            input=msgs, capture_output=True, text=True, timeout=30)
        reply = json.loads(proc.stdout.splitlines()[0])
        self.assertEqual(reply["result"]["protocolVersion"], "2025-06-18")

    def test_fetch_decompresses_gzip(self):
        import gzip
        import http.server
        import threading

        class Handler(http.server.BaseHTTPRequestHandler):
            def do_GET(self):
                body = gzip.compress(b"hello gzip world " * 100)
                self.send_response(200)
                self.send_header("Content-Encoding", "gzip")
                self.send_header("Content-Length", str(len(body)))
                self.end_headers()
                self.wfile.write(body)

            def log_message(self, *args):
                pass

        server = http.server.HTTPServer(("127.0.0.1", 0), Handler)
        threading.Thread(target=server.serve_forever, daemon=True).start()
        try:
            data = Vault._fetch_pinned(
                f"http://127.0.0.1:{server.server_port}/",
                allow_private=True)
            self.assertTrue(data.startswith(b"hello gzip world"))
        finally:
            server.shutdown()

    def test_schema_version_guard(self):
        self.vault.db.execute(
            "UPDATE meta SET value='999' WHERE key='schema_version'")
        with self.assertRaises(ValueError):
            Vault(self.vault.path)

    def test_doctor_host_and_no_instructions(self):
        home = Path(self.tmp.name) / "home7"
        project = Path(self.tmp.name) / "proj7"
        home.mkdir(); project.mkdir()
        install_host("codex", home=home, project=project,
                     instructions=False)
        self.assertFalse((project / "AGENTS.md").exists())
        report = doctor_host("codex", home=home, project=project)
        checks = {c["check"]: c["ok"] for c in report["checks"]}
        self.assertTrue(checks["mcp registered"])
        self.assertFalse(checks["instruction block"])
        install_host("codex", home=home, project=project)
        self.assertTrue(doctor_host("codex", home=home,
                                    project=project)["ok"])


if __name__ == "__main__":
    unittest.main()
