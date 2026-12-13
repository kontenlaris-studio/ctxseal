#!/usr/bin/env python3
"""CtxSeal — sealed context vault for coding agents.

Keeps large tool output out of an agent's context window: the full output is
chunked, deduplicated and compressed into a local SQLite database, indexed
with FTS5 (Porter + trigram, BM25 + Reciprocal Rank Fusion), and only the
small relevant snippets come back.

Security basis is SHA-512:
  * every chunk is content-addressed by its SHA-512 digest (dedup + tamper
    evidence),
  * every source carries a SHA-512 manifest digest, optionally signed with
    HMAC-SHA512 when CTXSEAL_KEY is set,
  * the session journal is a SHA-512 hash chain, so edits to history are
    detectable,
  * `verify` recomputes every digest and the whole chain.

SHA-512 is a hash, not encryption: it proves integrity and (with HMAC)
authenticity, it does not hide content. The database file is therefore
locked to mode 600 inside a 700 directory, and nothing leaves the machine:
zero telemetry, zero network calls except an explicit `fetch` you ask for.

Standard library only. No dependencies, no install step beyond Python 3.10+.
MIT licensed. Original implementation; not affiliated with context-mode.
"""

from __future__ import annotations

import argparse
import gzip
import hashlib
import hmac
import http.client
import ipaddress
import ssl
import json
import os
import re
import socket
import sqlite3
import signal
import subprocess
import threading
import sys
import time
import urllib.parse
import zlib
from pathlib import Path

VERSION = "1.5.0"
CHUNK_BYTES = 4096
SNIPPET_BYTES = 800
STATE_BUDGET = 2048
OUTPUT_CAP = 4096
MAX_FETCH_BYTES = 10 * 1024 * 1024
MAX_RUN_BYTES = 64 * 1024 * 1024
RRF_K = 60
ENV_ALLOWLIST = ("PATH", "HOME", "LANG", "LC_ALL", "TZ", "TERM", "USER", "SHELL")
_HEADING = re.compile(r"^#{1,6}\s+.*$", re.M)
_WORD = re.compile(r"[A-Za-z0-9_./:-]{2,}")


def sha512_hex(data: bytes) -> str:
    return hashlib.sha512(data).hexdigest()


_SECRET_PATTERNS = [
    ("private-key", re.compile(
        r"-----BEGIN [A-Z ]*PRIVATE KEY-----.*?-----END [A-Z ]*PRIVATE KEY-----",
        re.S)),
    ("openai-key", re.compile(r"\bsk-(?:ant-)?[A-Za-z0-9_-]{16,}\b")),
    ("github-token", re.compile(r"\b(?:ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9]{20,}\b"
                                r"|\bgithub_pat_[A-Za-z0-9_]{20,}\b")),
    ("aws-key", re.compile(r"\bAKIA[A-Z0-9]{16}\b")),
    ("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}"
                       r"\.[A-Za-z0-9_-]{10,}\b")),
    ("bearer", re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}")),
    ("assignment", re.compile(
        r"(?i)\b(api[_-]?key|access[_-]?token|secret|password|passwd)"
        r"(\s*[:=]\s*)[^\s'\"]{8,}")),
]


def redact_secrets(text: str) -> tuple[str, int]:
    """Mask obvious secrets before sealing. CTXSEAL_REDACT=0 disables.

    Applied to text paths (index_text, run output, hook output, journal).
    index_file/index_bytes stay bit-for-bit: redacting them would break
    the manifest-equals-original guarantee.
    """
    if os.environ.get("CTXSEAL_REDACT") == "0":
        return text, 0
    total = 0
    for kind, pattern in _SECRET_PATTERNS:
        def repl(match, kind=kind):
            if kind == "assignment":
                return f"{match.group(1)}{match.group(2)}[REDACTED:{kind}]"
            return f"[REDACTED:{kind}]"
        text, count = pattern.subn(repl, text)
        total += count
    return text, total


def _now() -> float:
    return time.time()


def _clip(text: str, cap: int) -> str:
    raw = text.encode("utf-8", "replace")
    if len(raw) <= cap:
        return text
    return raw[:cap].decode("utf-8", "ignore")


class Vault:
    """One SQLite file per project: chunks, FTS5 indexes, journal, stats."""

    def __init__(self, db_path: str | Path, lean: bool | None = None):
        # Lean mode skips the trigram index: far smaller DB, word search only.
        self.lean = (os.environ.get('CTXSEAL_LEAN') == '1') if lean is None else lean
        self.path = Path(db_path).expanduser()
        self.path.parent.mkdir(parents=True, exist_ok=True)
        try:
            os.chmod(self.path.parent, 0o700)
        except OSError:
            pass
        self.db = sqlite3.connect(str(self.path), isolation_level=None,
                                  check_same_thread=False)
        self.db.row_factory = sqlite3.Row
        self.db.execute("PRAGMA busy_timeout=30000")
        self.db.execute("PRAGMA foreign_keys=ON")
        # Concurrent first-open: WAL switch + schema creation can hit
        # "database is locked" despite busy_timeout; retry briefly.
        for attempt in range(50):
            try:
                self.db.execute("PRAGMA journal_mode=WAL")
                self._schema()
                self._migrate()
                break
            except sqlite3.OperationalError as exc:
                if "locked" not in str(exc) or attempt == 49:
                    raise
                time.sleep(0.05 * (attempt + 1))
        try:
            os.chmod(self.path, 0o600)
        except OSError:
            pass
        self._key = os.environ.get("CTXSEAL_KEY", "").encode() or None

    # -- schema -----------------------------------------------------------
    def _schema(self) -> None:
        self.db.executescript(
            """
            CREATE TABLE IF NOT EXISTS meta(key TEXT PRIMARY KEY, value TEXT);
            CREATE TABLE IF NOT EXISTS sources(
                id INTEGER PRIMARY KEY, label TEXT UNIQUE NOT NULL, kind TEXT,
                raw_bytes INTEGER NOT NULL, sha512 TEXT NOT NULL,
                signature TEXT, created_at REAL NOT NULL);
            CREATE TABLE IF NOT EXISTS chunks(
                hash TEXT PRIMARY KEY, body BLOB NOT NULL,
                raw_bytes INTEGER NOT NULL);
            CREATE TABLE IF NOT EXISTS source_chunks(
                id INTEGER PRIMARY KEY,
                source_id INTEGER NOT NULL REFERENCES sources(id),
                seq INTEGER NOT NULL, chunk_hash TEXT NOT NULL,
                heading TEXT NOT NULL DEFAULT '',
                UNIQUE(source_id, seq));
            CREATE TABLE IF NOT EXISTS journal(
                seq INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,
                payload TEXT NOT NULL, prev_hash TEXT NOT NULL,
                hash TEXT NOT NULL);
            CREATE TABLE IF NOT EXISTS events(
                id INTEGER PRIMARY KEY, ts REAL NOT NULL, kind TEXT NOT NULL,
                raw_bytes INTEGER NOT NULL, returned_bytes INTEGER NOT NULL);
            CREATE VIRTUAL TABLE IF NOT EXISTS fts_porter USING fts5(
                body, heading, content='', tokenize='porter unicode61');
            CREATE VIRTUAL TABLE IF NOT EXISTS fts_trigram USING fts5(
                body, heading, content='', tokenize='trigram');
            """
        )
    SCHEMA_VERSION = 1

    def _migrate(self) -> None:
        """Stamp/check schema version; refuse vaults from the future."""
        row = self.db.execute(
            "SELECT value FROM meta WHERE key='schema_version'").fetchone()
        if row is None:
            self.db.execute(
                "INSERT OR IGNORE INTO meta(key,value)"
                " VALUES('schema_version',?)", (str(self.SCHEMA_VERSION),))
            return
        version = int(row[0])
        if version > self.SCHEMA_VERSION:
            raise ValueError(
                f"vault schema v{version} is newer than this CtxSeal "
                f"supports (v{self.SCHEMA_VERSION}); upgrade CtxSeal")
        # future migrations run here, one version step at a time

    def _write_txn(self):
        """Context manager: BEGIN IMMEDIATE so concurrent writers queue
        instead of forking the journal chain or losing index writes."""
        vault = self

        class Txn:
            def __enter__(self):
                vault.db.execute("BEGIN IMMEDIATE")
                return vault

            def __exit__(self, exc_type, *exc):
                vault.db.execute("ROLLBACK" if exc_type else "COMMIT")
                return False

        return Txn()

    def close(self) -> None:
        try:
            self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        except sqlite3.Error:
            pass
        self.db.close()

    # -- signing ----------------------------------------------------------
    def _sign(self, message: bytes) -> str | None:
        if not self._key:
            return None
        return hmac.new(self._key, message, hashlib.sha512).hexdigest()

    # -- chunking ---------------------------------------------------------
    @staticmethod
    def chunk_bytes(data: bytes) -> list[tuple[bytes, str]]:
        """Lossless partition into <=CHUNK_BYTES pieces with heading context.

        Works on raw bytes, so binary input seals bit-for-bit and the source
        SHA-512 manifest matches the original file exactly.
        """
        pieces: list[tuple[bytes, str]] = []
        buf, heading = b"", ""
        for line in data.splitlines(keepends=True):
            text_line = line.decode("utf-8", "replace")
            if _HEADING.match(text_line):
                heading = text_line.strip()[:200]
            while len(line) > CHUNK_BYTES:
                head, line = line[:CHUNK_BYTES], line[CHUNK_BYTES:]
                if buf:
                    pieces.append((buf, heading))
                    buf = b""
                pieces.append((head, heading))
            if len(buf) + len(line) > CHUNK_BYTES and buf:
                pieces.append((buf, heading))
                buf = b""
            buf += line
        if buf or not pieces:
            pieces.append((buf, heading))
        return pieces

    @staticmethod
    def chunk_text(text: str) -> list[tuple[str, str]]:
        return [(piece.decode("utf-8", "replace"), heading)
                for piece, heading in
                Vault.chunk_bytes(text.encode("utf-8", "replace"))]

    # -- index ------------------------------------------------------------
    def index_text(self, label: str, text: str, kind: str = "text") -> dict:
        text, redactions = redact_secrets(text)
        out = self.index_bytes(label, text.encode("utf-8", "replace"), kind)
        out["redactions"] = redactions
        return out

    def index_bytes(self, label: str, raw: bytes, kind: str = "bytes") -> dict:
        with self._write_txn():
            return self._index_bytes_locked(label, raw, kind)

    def _index_bytes_locked(self, label: str, raw: bytes,
                            kind: str = "bytes") -> dict:
        digest = sha512_hex(raw)
        signature = self._sign(f"{label}\0{digest}".encode())
        existing = self.db.execute(
            "SELECT id, sha512 FROM sources WHERE label=?", (label,)
        ).fetchone()
        if existing and existing["sha512"] == digest:
            return {"label": label, "unchanged": True, "raw_bytes": len(raw),
                    "sha512": digest}
        if existing:
            self._delete_source(existing["id"])
        cur = self.db.execute(
            "INSERT INTO sources(label,kind,raw_bytes,sha512,signature,created_at)"
            " VALUES(?,?,?,?,?,?)",
            (label, kind, len(raw), digest, signature, _now()),
        )
        source_id = cur.lastrowid
        pieces = self.chunk_bytes(raw)
        new_chunks = 0
        for seq, (piece_raw, heading) in enumerate(pieces):
            piece = piece_raw.decode("utf-8", "replace")
            chunk_hash = sha512_hex(piece_raw)
            cur = self.db.execute(
                "INSERT OR IGNORE INTO chunks(hash,body,raw_bytes) VALUES(?,?,?)",
                (chunk_hash, zlib.compress(piece_raw, 9), len(piece_raw)),
            )
            new_chunks += cur.rowcount
            cur = self.db.execute(
                "INSERT INTO source_chunks(source_id,seq,chunk_hash,heading)"
                " VALUES(?,?,?,?)",
                (source_id, seq, chunk_hash, heading),
            )
            rowid = cur.lastrowid
            self.db.execute(
                "INSERT INTO fts_porter(rowid,body,heading) VALUES(?,?,?)",
                (rowid, piece, heading),
            )
            if not self.lean:
                self.db.execute(
                    "INSERT INTO fts_trigram(rowid,body,heading) VALUES(?,?,?)",
                    (rowid, piece, heading),
                )
        reply = (f"sealed {label}: {len(raw)} B in {len(pieces)} chunk(s), "
                 f"{new_chunks} new, sha512 {digest[:16]}…")
        self._event("index", len(raw), len(reply.encode()))
        return {"label": label, "raw_bytes": len(raw), "chunks": len(pieces),
                "new_chunks": new_chunks, "sha512": digest,
                "signed": signature is not None, "reply": reply}

    def index_file(self, path: str, label: str | None = None) -> dict:
        data = Path(path).expanduser().read_bytes()
        return self.index_bytes(label or path, data, "file")

    def _delete_source(self, source_id: int) -> None:
        rows = self.db.execute(
            "SELECT sc.id, sc.heading, c.body FROM source_chunks sc"
            " JOIN chunks c ON c.hash=sc.chunk_hash WHERE sc.source_id=?",
            (source_id,),
        ).fetchall()
        for row in rows:
            body = zlib.decompress(row["body"]).decode("utf-8", "replace")
            for table in ("fts_porter", "fts_trigram"):
                try:
                    self.db.execute(
                        f"INSERT INTO {table}({table},rowid,body,heading)"
                        " VALUES('delete',?,?,?)",
                        (row["id"], body, row["heading"]),
                    )
                except sqlite3.Error:
                    pass  # row was never indexed there (lean mode)
        self.db.execute("DELETE FROM source_chunks WHERE source_id=?", (source_id,))
        self.db.execute("DELETE FROM sources WHERE id=?", (source_id,))
        self.db.execute(
            "DELETE FROM chunks WHERE hash NOT IN"
            " (SELECT chunk_hash FROM source_chunks)"
        )

    def purge(self, label: str) -> dict:
        row = self.db.execute(
            "SELECT id FROM sources WHERE label=?", (label,)).fetchone()
        if not row:
            return {"label": label, "purged": False}
        with self._write_txn():
            self._delete_source(row["id"])
        self.db.execute("VACUUM")
        return {"label": label, "purged": True}

    def prune(self, older_than_days: float) -> dict:
        """Delete sources and events older than the retention window."""
        cutoff = _now() - older_than_days * 86400
        rows = self.db.execute(
            "SELECT id, label FROM sources WHERE created_at<?",
            (cutoff,)).fetchall()
        with self._write_txn():
            for row in rows:
                self._delete_source(row["id"])
            cur = self.db.execute("DELETE FROM events WHERE ts<?", (cutoff,))
            events = cur.rowcount
        self.db.execute("VACUUM")
        return {"pruned_sources": [r["label"] for r in rows],
                "pruned_events": events,
                "db_bytes": self.path.stat().st_size
                if self.path.exists() else 0}

    def export(self, dest: str) -> dict:
        """Consistent backup via SQLite backup API + SHA-512 sidecar."""
        dest_path = Path(dest).expanduser()
        dest_path.parent.mkdir(parents=True, exist_ok=True)
        target = sqlite3.connect(str(dest_path))
        try:
            self.db.backup(target)
        finally:
            target.close()
        os.chmod(dest_path, 0o600)
        digest = sha512_hex(dest_path.read_bytes())
        sidecar = dest_path.with_suffix(dest_path.suffix + ".sha512")
        sidecar.write_text(digest + "  " + dest_path.name + "\n")
        return {"exported": str(dest_path), "sha512": digest,
                "bytes": dest_path.stat().st_size}

    @classmethod
    def import_backup(cls, src: str, dest_db: str | None = None) -> dict:
        """Restore a backup after verifying its SHA-512 sidecar."""
        src_path = Path(src).expanduser()
        sidecar = src_path.with_suffix(src_path.suffix + ".sha512")
        if sidecar.exists():
            expected = sidecar.read_text().split()[0]
            actual = sha512_hex(src_path.read_bytes())
            if actual != expected:
                raise ValueError("backup SHA-512 mismatch; refusing import")
        dest = Path(dest_db or os.environ.get("CTXSEAL_DB")
                    or Path.home() / ".ctxseal" / "context.db").expanduser()
        dest.parent.mkdir(parents=True, exist_ok=True)
        if dest.exists():
            backup = dest.with_suffix(".db.pre-import-bak")
            backup.write_bytes(dest.read_bytes())
        source = sqlite3.connect(str(src_path))
        target = sqlite3.connect(str(dest))
        try:
            source.backup(target)
        finally:
            source.close()
            target.close()
        os.chmod(dest, 0o600)
        vault = cls(dest)
        try:
            verdict = vault.verify()
        finally:
            vault.close()
        return {"imported": str(dest), "verify_ok": verdict["ok"],
                "problems": verdict["problems"]}

    # -- search -----------------------------------------------------------
    @staticmethod
    def _match_expr(query: str, trigram: bool, joiner: str = "AND") -> str | None:
        terms = [t for t in _WORD.findall(query) if not trigram or len(t) >= 3]
        if not terms:
            return None
        return f" {joiner} ".join(
            '"' + t.replace('"', '""') + '"' for t in terms[:16])

    @staticmethod
    def _snippet(body: str, query: str) -> str:
        terms = sorted((t.lower() for t in _WORD.findall(query)),
                       key=len, reverse=True)
        low = body.lower()
        pos = min((p for p in (low.find(t) for t in terms) if p >= 0),
                  default=0)
        start = max(0, pos - SNIPPET_BYTES // 3)
        text = body[start:start + SNIPPET_BYTES].strip()
        return ("…" if start else "") + text

    def search(self, queries: list[str], limit: int = 8,
               label: str | None = None) -> dict:
        hits: list[dict] = []
        raw_total = 0
        covered: set[str] = set()
        for query in queries:
            scores: dict[int, float] = {}
            for joiner in ("AND", "OR"):
                tables = (("fts_porter", False),) if self.lean else \
                    (("fts_porter", False), ("fts_trigram", True))
                for table, trigram in tables:
                    expr = self._match_expr(query, trigram, joiner)
                    if not expr:
                        continue
                    sql = (f"SELECT rowid, bm25({table}) AS rank FROM {table}"
                           f" WHERE {table} MATCH ? ORDER BY rank LIMIT 50")
                    try:
                        rows = self.db.execute(sql, (expr,)).fetchall()
                    except sqlite3.OperationalError:
                        continue
                    for rank_pos, row in enumerate(rows):
                        scores[row["rowid"]] = scores.get(row["rowid"], 0.0) + \
                            1.0 / (RRF_K + rank_pos + 1)
                if scores:
                    break
            ranked = sorted(scores.items(), key=lambda kv: -kv[1])
            for rowid, score in ranked:
                if len([h for h in hits if h["query"] == query]) >= limit:
                    break
                row = self.db.execute(
                    "SELECT s.label, s.raw_bytes, sc.seq, sc.heading, c.body"
                    " FROM source_chunks sc JOIN sources s ON s.id=sc.source_id"
                    " JOIN chunks c ON c.hash=sc.chunk_hash WHERE sc.id=?",
                    (rowid,),
                ).fetchone()
                if not row or (label and row["label"] != label):
                    continue
                body = zlib.decompress(row["body"]).decode("utf-8", "replace")
                if row["label"] not in covered:
                    covered.add(row["label"])
                    raw_total += row["raw_bytes"]
                hits.append({
                    "query": query, "label": row["label"], "seq": row["seq"],
                    "heading": row["heading"], "score": round(score, 5),
                    "snippet": self._snippet(body, query),
                })
        returned = len(json.dumps(hits, ensure_ascii=False).encode())
        self._event("search", raw_total, returned)
        return {"hits": hits, "raw_bytes_covered": raw_total,
                "returned_bytes": returned}

    # -- run (Code Mode, hardened) ----------------------------------------
    def run(self, argv: list[str], query: str | None = None,
            timeout: int = 120, extra_env: dict | None = None,
            label: str | None = None, max_bytes: int | None = None) -> dict:
        """Run argv without a shell, scrubbed environment, capped reply.

        Output streams into a bounded buffer (default 64 MiB); a process
        that exceeds the cap is killed and what was captured is sealed with
        truncated=True. Secrets in the output are redacted before sealing
        unless CTXSEAL_REDACT=0.
        """
        if not argv:
            raise ValueError("empty command")
        timeout = max(1, min(int(timeout), 600))
        cap = max_bytes or int(os.environ.get(
            "CTXSEAL_MAX_RUN_BYTES", MAX_RUN_BYTES))
        env = {k: os.environ[k] for k in ENV_ALLOWLIST if k in os.environ}
        env.update(extra_env or {})
        started = time.time()
        proc = subprocess.Popen(argv, stdin=subprocess.DEVNULL,
                                stdout=subprocess.PIPE,
                                stderr=subprocess.PIPE, env=env,
                                start_new_session=True)
        buffers: dict[str, list[bytes]] = {"out": [], "err": []}
        captured = [0]
        truncated = [False]

        def drain(stream, key):
            while True:
                chunk = stream.read(65536)
                if not chunk:
                    return
                if captured[0] + len(chunk) > cap:
                    keep = cap - captured[0]
                    if keep > 0:
                        buffers[key].append(chunk[:keep])
                        captured[0] += keep
                    truncated[0] = True
                    try:
                        os.killpg(proc.pid, signal.SIGKILL)
                    except (ProcessLookupError, PermissionError):
                        proc.kill()
                    return
                buffers[key].append(chunk)
                captured[0] += len(chunk)

        threads = [threading.Thread(target=drain, args=(proc.stdout, "out"),
                                     daemon=True),
                   threading.Thread(target=drain, args=(proc.stderr, "err"),
                                     daemon=True)]
        for thread in threads:
            thread.start()
        try:
            exit_code = proc.wait(timeout=timeout)
        except subprocess.TimeoutExpired:
            try:
                os.killpg(proc.pid, signal.SIGKILL)
            except (ProcessLookupError, PermissionError):
                proc.kill()
            exit_code = proc.wait()
            exit_code = -1
        for thread in threads:
            thread.join(timeout=5)
        proc.stdout.close()
        proc.stderr.close()
        out = b"".join(buffers["out"]) + b"".join(buffers["err"])
        text = out.decode("utf-8", "replace")
        text, redactions = redact_secrets(text)
        label = label or "cmd:" + " ".join(argv)[:120]
        sealed = self.index_bytes(label, text.encode(), "command")
        result = {"argv": argv, "exit_code": exit_code,
                  "seconds": round(time.time() - started, 3),
                  "raw_bytes": len(out), "sha512": sealed["sha512"],
                  "label": label, "truncated": truncated[0],
                  "redactions": redactions}
        if query:
            found = self.search([query], label=label)
            result["hits"] = found["hits"]
            returned = len(json.dumps(found["hits"]).encode())
        elif len(text.encode()) <= OUTPUT_CAP:
            result["output"] = text
            returned = len(text.encode())
        else:
            half = OUTPUT_CAP // 2
            result["output"] = (text[:half] + "\n…[sealed; search the label"
                                " for the rest]…\n" + text[-half:])
            returned = OUTPUT_CAP
        self._event("run", len(out), returned)
        return result

    # -- fetch (explicit, SSRF-guarded, IP-pinned) -------------------------
    @staticmethod
    def _resolve_public(host: str, port: int,
                        allow_private: bool = False) -> str:
        """Resolve once, validate every address, return the pinned IP.

        Connecting to the validated IP (not re-resolving the name) closes
        the DNS-rebinding TOCTOU window between check and connect.
        """
        infos = socket.getaddrinfo(host, port, proto=socket.IPPROTO_TCP)
        if not infos:
            raise ValueError(f"cannot resolve {host}")
        for info in infos:
            ip = ipaddress.ip_address(info[4][0])
            if not allow_private and (
                    ip.is_private or ip.is_loopback or ip.is_link_local
                    or ip.is_reserved or ip.is_multicast
                    or ip.is_unspecified):
                raise ValueError(f"refusing non-public address for {host}")
        return infos[0][4][0]

    @classmethod
    def _fetch_pinned(cls, url: str, allow_private: bool = False,
                      redirects: int = 5) -> bytes:
        parsed = urllib.parse.urlparse(url)
        if parsed.scheme not in ("http", "https") or not parsed.hostname:
            raise ValueError("only http(s) URLs with a host are allowed")
        host = parsed.hostname
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        pinned_ip = cls._resolve_public(host, port, allow_private)
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        host_header = f"[{host}]" if ":" in host else host
        if parsed.port:
            host_header += f":{parsed.port}"
        if parsed.scheme == "https":
            context = ssl.create_default_context()
            raw_sock = socket.create_connection((pinned_ip, port), timeout=30)
            sock = context.wrap_socket(raw_sock, server_hostname=host)
            conn = http.client.HTTPSConnection(host, port, timeout=30)
            conn.sock = sock
        else:
            conn = http.client.HTTPConnection(pinned_ip, port, timeout=30)
        try:
            conn.request("GET", path, headers={
                "Host": host_header,
                "User-Agent": f"CtxSeal/{VERSION}",
                "Accept-Encoding": "gzip, deflate, identity",
                "Connection": "close",
            })
            resp = conn.getresponse()
            if resp.status in (301, 302, 303, 307, 308):
                location = resp.getheader("Location")
                resp.read()
                if not location or redirects <= 0:
                    raise ValueError("redirect without location or too many")
                return cls._fetch_pinned(
                    urllib.parse.urljoin(url, location),
                    allow_private, redirects - 1)
            if resp.status != 200:
                raise ValueError(f"fetch failed: HTTP {resp.status}")
            data = resp.read(MAX_FETCH_BYTES + 1)
            encoding = (resp.getheader("Content-Encoding") or "").lower()
            if encoding in ("gzip", "x-gzip", "deflate") and data:
                try:
                    data = (gzip.decompress(data) if "gzip" in encoding
                            else zlib.decompress(data))
                except (OSError, zlib.error):
                    pass  # seal as received rather than fail the fetch
                if len(data) > MAX_FETCH_BYTES:
                    raise ValueError(
                        "decompressed response exceeds 10 MiB cap")
        finally:
            conn.close()
        if len(data) > MAX_FETCH_BYTES:
            raise ValueError("response exceeds 10 MiB cap")
        return data

    def fetch(self, url: str, label: str | None = None) -> dict:
        data = self._fetch_pinned(url)
        return self.index_bytes(label or url, data, "url")

    # -- journal / resume ---------------------------------------------------
    def journal_add(self, kind: str, payload: str) -> dict:
        with self._write_txn():
            return self._journal_add_locked(kind, payload)

    def _journal_add_locked(self, kind: str, payload: str) -> dict:
        payload, _ = redact_secrets(payload)
        prev = self.db.execute(
            "SELECT hash FROM journal ORDER BY seq DESC LIMIT 1").fetchone()
        prev_hash = prev["hash"] if prev else "0" * 128
        ts = _now()
        digest = sha512_hex(
            f"{prev_hash}|{ts:.6f}|{kind}|{payload}".encode())
        cur = self.db.execute(
            "INSERT INTO journal(ts,kind,payload,prev_hash,hash)"
            " VALUES(?,?,?,?,?)", (ts, kind, payload, prev_hash, digest))
        head_sig = self._sign(digest.encode())
        if head_sig:
            self.db.execute(
                "INSERT INTO meta(key,value) VALUES('journal_head_sig',?)"
                " ON CONFLICT(key) DO UPDATE SET value=excluded.value",
                (head_sig,))
        return {"seq": cur.lastrowid, "hash": digest}

    def resume(self, seq: int | None = None) -> dict:
        if seq is not None:
            row = self.db.execute(
                "SELECT * FROM journal WHERE seq=?", (seq,)).fetchone()
            if not row:
                return {"found": False}
            return {"found": True, "seq": row["seq"], "kind": row["kind"],
                    "payload": _clip(row["payload"], STATE_BUDGET)}
        rows = self.db.execute(
            "SELECT seq,kind,payload FROM journal ORDER BY seq DESC LIMIT 30"
        ).fetchall()
        lines, used = [], 0
        for row in reversed(rows):
            line = f"#{row['seq']} [{row['kind']}] {row['payload']}"
            if used + len(line.encode()) > STATE_BUDGET:
                line = f"#{row['seq']} [{row['kind']}] …(ctxseal resume {row['seq']})"
                if used + len(line.encode()) > STATE_BUDGET:
                    continue
            lines.append(line)
            used += len(line.encode()) + 1
        sources = self.db.execute(
            "SELECT COUNT(*) n, COALESCE(SUM(raw_bytes),0) b FROM sources"
        ).fetchone()
        return {"state": "\n".join(lines), "state_bytes": used,
                "sources": sources["n"], "sealed_bytes": sources["b"]}

    # -- verify / stats / doctor -------------------------------------------
    def verify(self) -> dict:
        problems: list[str] = []
        chunks = self.db.execute("SELECT hash,body FROM chunks").fetchall()
        for row in chunks:
            try:
                raw = zlib.decompress(row["body"])
            except zlib.error:
                problems.append(f"chunk {row['hash'][:16]}: corrupt body")
                continue
            if sha512_hex(raw) != row["hash"]:
                problems.append(f"chunk {row['hash'][:16]}: SHA-512 mismatch")
        sources = self.db.execute("SELECT * FROM sources").fetchall()
        for src in sources:
            parts = self.db.execute(
                "SELECT c.body FROM source_chunks sc"
                " JOIN chunks c ON c.hash=sc.chunk_hash"
                " WHERE sc.source_id=? ORDER BY sc.seq", (src["id"],)).fetchall()
            rebuilt = b"".join(zlib.decompress(p["body"]) for p in parts)
            if sha512_hex(rebuilt) != src["sha512"]:
                problems.append(f"source {src['label']}: manifest mismatch")
            if src["signature"] and self._key:
                expect = self._sign(
                    f"{src['label']}\0{src['sha512']}".encode())
                if not hmac.compare_digest(expect or "", src["signature"]):
                    problems.append(f"source {src['label']}: HMAC mismatch")
        prev_hash, journal_rows = "0" * 128, 0
        for row in self.db.execute("SELECT * FROM journal ORDER BY seq"):
            journal_rows += 1
            expect = sha512_hex(
                f"{prev_hash}|{row['ts']:.6f}|{row['kind']}|{row['payload']}"
                .encode())
            if row["prev_hash"] != prev_hash or row["hash"] != expect:
                problems.append(f"journal #{row['seq']}: chain broken")
                break
            prev_hash = row["hash"]
        if self._key and journal_rows:
            stored = self.db.execute(
                "SELECT value FROM meta WHERE key='journal_head_sig'"
            ).fetchone()
            if stored and not hmac.compare_digest(
                    self._sign(prev_hash.encode()) or "", stored["value"]):
                problems.append("journal head HMAC mismatch")
        return {"ok": not problems, "chunks": len(chunks),
                "sources": len(sources), "journal_entries": journal_rows,
                "signed": self._key is not None, "problems": problems}

    def _event(self, kind: str, raw: int, returned: int) -> None:
        self.db.execute(
            "INSERT INTO events(ts,kind,raw_bytes,returned_bytes)"
            " VALUES(?,?,?,?)", (_now(), kind, raw, returned))

    def stats(self) -> dict:
        self.db.execute("PRAGMA wal_checkpoint(TRUNCATE)")
        row = self.db.execute(
            "SELECT COUNT(*) calls, COALESCE(SUM(raw_bytes),0) raw,"
            " COALESCE(SUM(returned_bytes),0) returned FROM events").fetchone()
        src = self.db.execute(
            "SELECT COUNT(*) n, COALESCE(SUM(raw_bytes),0) b FROM sources"
        ).fetchone()
        chunk = self.db.execute(
            "SELECT COUNT(*) n, COALESCE(SUM(LENGTH(body)),0) stored,"
            " COALESCE(SUM(raw_bytes),0) raw FROM chunks").fetchone()
        kept = row["raw"] - row["returned"]
        return {
            "calls": row["calls"], "raw_bytes": row["raw"],
            "returned_bytes": row["returned"], "kept_out_bytes": kept,
            "kept_out_pct": round(100.0 * kept / row["raw"], 2)
            if row["raw"] else 0.0,
            "sources": src["n"], "sealed_bytes": src["b"],
            "unique_chunks": chunk["n"], "stored_bytes": chunk["stored"],
            "chunk_raw_bytes": chunk["raw"],
            "db_bytes": self.path.stat().st_size if self.path.exists() else 0,
        }

    def batch(self, commands: list[list[str]], queries: list[str],
              timeout: int = 120) -> dict:
        """Run many argv commands, seal every output, search across all."""
        runs = [self.run(list(argv), timeout=timeout) for argv in commands]
        found = self.search(queries) if queries else {"hits": []}
        return {"runs": [{"argv": r["argv"], "exit_code": r["exit_code"],
                          "raw_bytes": r["raw_bytes"], "label": r["label"]}
                         for r in runs],
                "hits": found["hits"]}

    def doctor(self) -> dict:
        checks = []
        try:
            self.db.execute(
                "CREATE VIRTUAL TABLE temp._probe USING fts5(x,"
                " tokenize='trigram')")
            self.db.execute("DROP TABLE temp._probe")
            checks.append({"check": "fts5 porter+trigram", "ok": True})
        except sqlite3.Error as exc:
            checks.append({"check": "fts5 porter+trigram", "ok": False,
                           "detail": str(exc)})
        mode = oct(self.path.stat().st_mode & 0o777) if self.path.exists() \
            else "missing"
        checks.append({"check": "db permissions 600", "ok": mode == "0o600",
                       "detail": mode})
        integrity = self.db.execute("PRAGMA integrity_check").fetchone()[0]
        checks.append({"check": "sqlite integrity", "ok": integrity == "ok",
                       "detail": integrity})
        checks.append({"check": "sha512 verify", **{
            "ok": self.verify()["ok"]}})
        checks.append({"check": "schema version", "ok": True,
                       "detail": f"v{self.SCHEMA_VERSION}"})
        checks.append({"check": "hmac signing (CTXSEAL_KEY)",
                       "ok": True, "detail": "on" if self._key else "off"})
        return {"version": VERSION, "db": str(self.path), "checks": checks,
                "ok": all(c["ok"] for c in checks)}



# -- batch + stats bar --------------------------------------------------------
def stats_bar(stats: dict, width: int = 40) -> str:
    raw, returned = stats["raw_bytes"], stats["returned_bytes"]
    kept = stats["kept_out_bytes"]
    filled = int(width * returned / raw) if raw else 0
    bar = "█" * filled + "░" * (width - filled)
    return (f"ctxseal stats · {stats['calls']} calls · "
            f"{stats['kept_out_pct']}% kept out\n"
            f"  {raw} B raw -> {returned} B returned ({kept} B sealed away)\n"
            f"  |{bar}| returned vs raw")


# -- host hooks (Claude Code / Muse Code payload shape) -----------------------
_DUMP_CMD = re.compile(
    r"(^|[;&|]\s*)(curl|wget)\b"
    r"|(^|[;&|]\s*)(cat|tail|head)\s+[^|;&]*$"
    r"|\bgit\s+log\b(?![^|;&]*--oneline)"
    r"|\bgh\s+(issue|pr)\s+list\b[^|;&]*--json"
    r"|\bgrep\s+-[a-zA-Z]*[rR]\b"
    r"|\b(docker|kubectl)\s+logs\b"
    r"|\bjournalctl\b(?!.*--lines)"
    r"|(^|[;&|]\s*)ls\s+-[a-zA-Z]*R\b"
    r"|(^|[;&|]\s*)find\s+\S+\s+-type\s+f\b(?!.*-maxdepth)", re.I)
HOOK_READ_CAP = 16384
HOOK_POST_CAP = 4096


def _deny(reason: str) -> dict:
    return {"hookSpecificOutput": {
        "hookEventName": "PreToolUse", "permissionDecision": "deny",
        "permissionDecisionReason": reason}}


def _context(event: str, text: str) -> dict:
    return {"hookSpecificOutput": {
        "hookEventName": event, "additionalContext": text}}


def handle_hook(vault: Vault, payload: dict) -> dict | None:
    """One hook event -> reply dict, or None for 'no decision'.

    Prevention happens at PreToolUse (large reads/fetches/dumps are denied
    with the exact seal_* call to use instead). PostToolUse cannot remove
    output the host already delivered, so it seals it for later search and
    leaves a small pointer. SessionStart/PreCompact restore the state block.
    """
    event = payload.get("hook_event_name", "")
    tool = payload.get("tool_name", "")
    tool_input = payload.get("tool_input") or {}
    if event == "PreToolUse":
        if tool == "WebFetch" and tool_input.get("url"):
            return _deny(
                "CtxSeal: use seal_fetch(url="
                f"{tool_input['url']!r}) then seal_search, so the page "
                "stays out of context.")
        if tool == "Read":
            path = tool_input.get("file_path", "")
            ranged = tool_input.get("offset") or tool_input.get("limit")
            try:
                size = Path(path).stat().st_size if path else 0
            except OSError:
                size = 0
            if size > HOOK_READ_CAP and not ranged:
                return _deny(
                    f"CtxSeal: {path} is {size} B. Use seal_index(path="
                    f"{path!r}) then seal_search(queries=[...]), or Read "
                    "with offset/limit for a ranged read.")
        if tool == "Bash":
            command = tool_input.get("command", "")
            if _DUMP_CMD.search(command):
                return _deny(
                    "CtxSeal: this command dumps large output into context. "
                    "Use seal_run(argv=[...], query=...) or seal_fetch for "
                    f"URLs instead. Command was: {command[:200]}")
        return None
    if event == "PostToolUse":
        response = payload.get("tool_response")
        text = response if isinstance(response, str) else json.dumps(
            response, ensure_ascii=False, default=str) if response else ""
        if len(text.encode()) > HOOK_POST_CAP:
            label = f"hook:{tool}:{int(_now())}"
            sealed = vault.index_text(label, text, "hook")
            return _context(
                event,
                f"CtxSeal sealed this {sealed['raw_bytes']} B tool output "
                f"as {label!r} (sha512 {sealed['sha512'][:16]}…). "
                "Use seal_search to read parts of it back.")
        return None
    if event in ("SessionStart", "PreCompact"):
        if event == "PreCompact":
            vault.journal_add("compact", "host compaction; state sealed")
        state = vault.resume()
        if state["state"]:
            return _context(
                event,
                "CtxSeal state block (seal_resume/seal_search for detail):\n"
                + state["state"])
        return None
    if event == "UserPromptSubmit" and \
            os.environ.get("CTXSEAL_JOURNAL_PROMPTS") == "1":
        prompt = payload.get("prompt", "")
        if prompt:
            vault.journal_add("prompt", _clip(prompt, 500))
    return None


def run_hook(vault: Vault) -> int:
    """Fail-open: a hook error must never break the host agent."""
    try:
        payload = json.loads(sys.stdin.read() or "{}")
        reply = handle_hook(vault, payload)
        if reply is not None:
            print(json.dumps(reply, ensure_ascii=False))
    except Exception as exc:
        try:
            log = Path.home() / ".ctxseal" / "hook-errors.log"
            log.parent.mkdir(parents=True, exist_ok=True)
            with log.open("a") as fh:
                fh.write(f"{_now():.0f} {exc!r}\n")
        except OSError:
            pass
    return 0


def hook_config(command: str) -> dict:
    entry = lambda matcher=None: (  # noqa: E731
        [{"matcher": matcher, "hooks": [
            {"type": "command", "command": command}]}] if matcher else
        [{"hooks": [{"type": "command", "command": command}]}])
    return {"hooks": {
        "PreToolUse": entry("Read|Bash|WebFetch"),
        "PostToolUse": entry(),
        "SessionStart": entry(),
        "PreCompact": entry(),
    }}


def install_hooks(settings_path: str, command: str) -> dict:
    """Merge CtxSeal hooks into a host settings JSON, idempotently."""
    path = Path(settings_path).expanduser()
    existing = {}
    if path.exists():
        existing = json.loads(path.read_text() or "{}")
        backup = path.with_suffix(path.suffix + ".ctxseal-bak")
        backup.write_text(path.read_text())
    hooks = existing.setdefault("hooks", {})
    added = []
    for event, groups in hook_config(command)["hooks"].items():
        current = hooks.setdefault(event, [])
        present = any(
            h.get("command") == command
            for group in current for h in group.get("hooks", []))
        if not present:
            current.extend(groups)
            added.append(event)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(existing, indent=2) + "\n")
    return {"settings": str(path), "added": added,
            "already_present": not added}


# -- host installers -----------------------------------------------------------
# MCP registration for the 11 hosts context-mode supports, plus Muse Code.
# Config paths/shapes checked against host documentation, Dec 2026. Hooks
# (automatic prevention) exist only where the host exposes a hook contract
# with the Claude Code payload shape; everywhere else the seal_* MCP tools
# are the integration.
HOSTS = {
    "claude-code": {"path": ".claude/.mcp.json", "kind": "mcpServers",
                    "hooks": ".claude/settings.json",
                    "instructions": "CLAUDE.md"},
    "codex": {"path": ".codex/config.toml", "kind": "toml",
              "instructions": "AGENTS.md"},
    "gemini": {"path": ".gemini/settings.json", "kind": "mcpServers",
               "instructions": "GEMINI.md"},
    "qwen": {"path": ".qwen/settings.json", "kind": "mcpServers",
             "instructions": "QWEN.md"},
    "pi": {"path": ".pi/agent/mcp.json", "kind": "mcpServers",
           "instructions": "AGENTS.md"},
    "omp": {"path": ".omp/agent/mcp.json", "kind": "mcpServers",
            "instructions": "AGENTS.md"},
    "opencode": {"path": ".config/opencode/opencode.json", "kind": "opencode",
                 "instructions": "AGENTS.md"},
    "copilot-cli": {"path": ".copilot/mcp-config.json", "kind": "mcpServers",
                    "instructions": ".github/muse-instructions.md"},
    "kiro": {"path": ".kiro/settings/mcp.json", "kind": "mcpServers",
             "instructions": ".kiro/steering/ctxseal.md"},
    "vscode": {"path": ".vscode/mcp.json", "kind": "vscode", "project": True,
               "instructions": ".github/muse-instructions.md"},
    "zcode": {"path": ".zcode/cli/config.json", "kind": "zcode",
              "instructions": "AGENTS.md"},
    "muse-code": {"path": ".mcp.json", "kind": "mcpServers", "project": True,
                  "hooks": ".muse/hooks.json", "hooks_project": True,
                  "instructions": "AGENTS.md"},
}


def _server_entry(python: str, script: str) -> dict:
    return {"command": python, "args": [script, "mcp"]}


def _merge_json(path: Path, mutate) -> bool:
    """Load JSON (or {}), mutate in place, write back with backup.

    Returns True when the file changed."""
    existing = {}
    if path.exists():
        existing = json.loads(path.read_text() or "{}")
    before = json.dumps(existing, sort_keys=True)
    mutate(existing)
    if json.dumps(existing, sort_keys=True) == before:
        return False
    if path.exists():
        path.with_suffix(path.suffix + ".ctxseal-bak").write_text(
            path.read_text())
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(existing, indent=2) + "\n")
    return True


INSTRUCTION_BLOCK = """<!-- ctxseal:start -->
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
"""


def install_instructions(project: Path, rel_path: str) -> dict:
    """Insert/update the marked CtxSeal block in a host instruction file."""
    path = project / rel_path
    existing = path.read_text() if path.exists() else ""
    start = existing.find("<!-- ctxseal:start -->")
    end = existing.find("<!-- ctxseal:end -->")
    if start >= 0 and end > start:
        updated = (existing[:start] + INSTRUCTION_BLOCK.rstrip()
                   + existing[end + len("<!-- ctxseal:end -->"):])
    else:
        updated = existing.rstrip() + ("\n\n" if existing.strip() else "") \
            + INSTRUCTION_BLOCK
    if updated == existing:
        return {"instructions": str(path), "instructions_changed": False}
    if path.exists():
        path.with_suffix(path.suffix + ".ctxseal-bak").write_text(existing)
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(updated)
    return {"instructions": str(path), "instructions_changed": True}


def install_host(host: str, home: str | Path | None = None,
                 project: str | Path | None = None,
                 python: str | None = None, script: str | None = None,
                 dry_run: bool = False, instructions: bool = True) -> dict:
    if host not in HOSTS:
        raise ValueError(f"unknown host {host}; choose from "
                         + ", ".join(sorted(HOSTS)))
    spec = HOSTS[host]
    home = Path(home or Path.home()).expanduser()
    project = Path(project or Path.cwd()).expanduser()
    python = python or sys.executable
    script = script or str(Path(__file__).resolve())
    base = project if spec.get("project") else home
    path = base / spec["path"]
    entry = _server_entry(python, script)
    result = {"host": host, "config": str(path), "kind": spec["kind"],
              "hooks": bool(spec.get("hooks")), "dry_run": dry_run}
    if dry_run:
        result["planned"] = entry
        return result
    kind = spec["kind"]
    if kind == "toml":
        text = path.read_text() if path.exists() else ""
        if "[mcp_servers.ctxseal]" in text:
            result["changed"] = False
        else:
            if path.exists():
                path.with_suffix(".toml.ctxseal-bak").write_text(text)
            path.parent.mkdir(parents=True, exist_ok=True)
            block = ("\n[mcp_servers.ctxseal]\n"
                     f"command = {json.dumps(python)}\n"
                     f"args = [{json.dumps(script)}, \"mcp\"]\n")
            path.write_text(text + block)
            result["changed"] = True
    elif kind == "opencode":
        def mutate(cfg):
            mcp = cfg.setdefault("mcp", {})
            target = mcp.setdefault("servers", {}) \
                if isinstance(mcp.get("servers"), dict) else mcp
            target["ctxseal"] = {"type": "local",
                                 "command": [python, script, "mcp"],
                                 "enabled": True}
        result["changed"] = _merge_json(path, mutate)
    elif kind == "vscode":
        def mutate(cfg):
            cfg.setdefault("servers", {})["ctxseal"] = {
                "type": "stdio", **entry}
        result["changed"] = _merge_json(path, mutate)
    elif kind == "zcode":
        def mutate(cfg):
            servers = cfg.setdefault("mcp", {}).setdefault("servers", {})
            servers["ctxseal"] = {**entry, "enable": True}
        result["changed"] = _merge_json(path, mutate)
    else:  # mcpServers
        def mutate(cfg):
            cfg.setdefault("mcpServers", {})["ctxseal"] = entry
        result["changed"] = _merge_json(path, mutate)
    if spec.get("hooks"):
        hook_base = project if spec.get("hooks_project") else home
        hook_path = hook_base / spec["hooks"]
        installed = install_hooks(str(hook_path),
                                  f'"{python}" "{script}" hook')
        result["hooks_config"] = str(hook_path)
        result["hooks_added"] = installed["added"]
    if instructions and spec.get("instructions"):
        result.update(install_instructions(project, spec["instructions"]))
    return result


def detected_hosts(home: str | Path | None = None) -> list[str]:
    home = Path(home or Path.home()).expanduser()
    found = []
    for host, spec in HOSTS.items():
        if spec.get("project"):
            continue
        marker = home / Path(spec["path"]).parts[0]
        if marker.exists():
            found.append(host)
    return found

def uninstall_host(host: str, home: Path | None = None,
                   project: Path | None = None) -> dict:
    """Remove CtxSeal from a host: MCP entry, hooks, instruction block.

    Everything else in the user's config is preserved; backups are made
    the same way install makes them.
    """
    if host not in HOSTS:
        raise ValueError(f"unknown host {host!r}; see `ctxseal hosts`")
    spec = HOSTS[host]
    home = home or Path.home()
    project = project or Path.cwd()
    base = project if spec.get("project") else home
    config = base / spec["path"]
    removed = []
    if config.exists():
        if spec["kind"] == "toml":
            text = config.read_text()
            new = re.sub(r"\n?\[mcp_servers\.ctxseal\]\n(?:[^\[\n].*\n?)*",
                         "\n", text)
            if new != text:
                config.with_suffix(".toml.ctxseal-bak").write_text(text)
                config.write_text(new)
                removed.append("mcp")
        else:
            data = json.loads(config.read_text() or "{}")
            changed = False
            for container in (data.get("mcpServers"), data.get("servers"),
                              (data.get("mcp") or {}).get("servers"),
                              data.get("mcp")):
                if isinstance(container, dict) and "ctxseal" in container:
                    del container["ctxseal"]
                    changed = True
            if changed:
                config.with_suffix(
                    config.suffix + ".ctxseal-bak").write_text(
                        config.read_text())
                config.write_text(json.dumps(data, indent=2) + "\n")
                removed.append("mcp")
    if spec.get("hooks"):
        hook_base = project if spec.get("hooks_project") else home
        hook_path = hook_base / spec["hooks"]
        if hook_path.exists():
            data = json.loads(hook_path.read_text() or "{}")
            hooks = data.get("hooks", {})
            changed = False
            for event in list(hooks):
                kept = [entry for entry in hooks[event]
                        if "ctxseal" not in json.dumps(entry)]
                if len(kept) != len(hooks[event]):
                    changed = True
                    if kept:
                        hooks[event] = kept
                    else:
                        del hooks[event]
            if changed:
                hook_path.with_suffix(
                    hook_path.suffix + ".ctxseal-bak").write_text(
                        hook_path.read_text())
                hook_path.write_text(json.dumps(data, indent=2) + "\n")
                removed.append("hooks")
    if spec.get("instructions"):
        path = project / spec["instructions"]
        if path.exists():
            text = path.read_text()
            new = re.sub(r"<!-- ctxseal:start -->.*?<!-- ctxseal:end -->\n?",
                         "", text, flags=re.S)
            if new != text:
                path.with_suffix(
                    path.suffix + ".ctxseal-bak").write_text(text)
                path.write_text(new.rstrip() + "\n" if new.strip() else "")
                removed.append("instructions")
    return {"host": host, "config": str(config), "removed": removed}


def doctor_host(host: str, home: Path | None = None,
                project: Path | None = None) -> dict:
    """Validate that a host's CtxSeal registration is present and sane."""
    if host not in HOSTS:
        raise ValueError(f"unknown host {host!r}; see `ctxseal hosts`")
    spec = HOSTS[host]
    home = home or Path.home()
    project = project or Path.cwd()
    base = project if spec.get("project") else home
    config = base / spec["path"]
    checks = []
    registered = False
    detail = "config missing"
    if config.exists():
        text = config.read_text()
        if spec["kind"] == "toml":
            registered = "[mcp_servers.ctxseal]" in text
        else:
            try:
                data = json.loads(text or "{}")
                registered = any(
                    isinstance(c, dict) and "ctxseal" in c
                    for c in (data.get("mcpServers"), data.get("servers"),
                              (data.get("mcp") or {}).get("servers"),
                              data.get("mcp")))
            except json.JSONDecodeError as exc:
                detail = f"config is not valid JSON: {exc}"
        detail = str(config)
    checks.append({"check": "mcp registered", "ok": registered,
                   "detail": detail})
    if spec.get("hooks"):
        hook_base = project if spec.get("hooks_project") else home
        hook_path = hook_base / spec["hooks"]
        hooks_ok = hook_path.exists() and "ctxseal" in hook_path.read_text()
        checks.append({"check": "hooks installed", "ok": hooks_ok,
                       "detail": str(hook_path)})
    if spec.get("instructions"):
        path = project / spec["instructions"]
        block_ok = path.exists() and "ctxseal:start" in path.read_text()
        checks.append({"check": "instruction block", "ok": block_ok,
                       "detail": str(path)})
    return {"host": host, "checks": checks,
            "ok": all(c["ok"] for c in checks)}


# -- MCP server (stdio, JSON-RPC) -------------------------------------------
MCP_TOOLS = [
    {"name": "seal_index", "description":
     "Seal text or a file into the vault; returns a short receipt only.",
     "inputSchema": {"type": "object", "properties": {
         "label": {"type": "string"}, "text": {"type": "string"},
         "path": {"type": "string"}}}},
    {"name": "seal_search", "description":
     "Search sealed output; returns small ranked snippets.",
     "inputSchema": {"type": "object", "required": ["queries"],
                     "properties": {
                         "queries": {"type": "array",
                                     "items": {"type": "string"}},
                         "limit": {"type": "integer"},
                         "label": {"type": "string"}}}},
    {"name": "seal_run", "description":
     "Run a command (argv, no shell, scrubbed env); full output is sealed, "
     "only a capped excerpt or search hits return.",
     "inputSchema": {"type": "object", "required": ["argv"], "properties": {
         "argv": {"type": "array", "items": {"type": "string"}},
         "query": {"type": "string"}, "timeout": {"type": "integer"}}}},
    {"name": "seal_fetch", "description":
     "Fetch a public http(s) URL (SSRF-guarded) and seal it.",
     "inputSchema": {"type": "object", "required": ["url"], "properties": {
         "url": {"type": "string"}, "label": {"type": "string"}}}},
    {"name": "seal_journal", "description":
     "Append a decision/note to the SHA-512 hash-chained journal.",
     "inputSchema": {"type": "object", "required": ["payload"],
                     "properties": {"kind": {"type": "string"},
                                    "payload": {"type": "string"}}}},
    {"name": "seal_resume", "description":
     "Return the <=2 KiB state block, or one journal entry by seq.",
     "inputSchema": {"type": "object", "properties": {
         "seq": {"type": "integer"}}}},
    {"name": "seal_stats", "description": "Bytes kept out of context.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "seal_verify", "description":
     "Recompute every SHA-512 digest and the journal chain.",
     "inputSchema": {"type": "object", "properties": {}}},
    {"name": "seal_batch", "description":
     "Run many argv commands, seal all output, search across it in one call.",
     "inputSchema": {"type": "object", "required": ["commands"],
                     "properties": {
                         "commands": {"type": "array", "items": {
                             "type": "array", "items": {"type": "string"}}},
                         "queries": {"type": "array",
                                     "items": {"type": "string"}},
                         "timeout": {"type": "integer"}}}},
    {"name": "seal_purge", "description": "Delete one sealed source.",
     "inputSchema": {"type": "object", "required": ["label"], "properties": {
         "label": {"type": "string"}}}},
]


def _mcp_call(vault: Vault, name: str, args: dict) -> dict:
    if name == "seal_index":
        if args.get("path"):
            return vault.index_file(args["path"], args.get("label"))
        return vault.index_text(args["label"], args.get("text", ""))
    if name == "seal_search":
        return vault.search(args["queries"], int(args.get("limit", 8)),
                            args.get("label"))
    if name == "seal_run":
        return vault.run(list(args["argv"]), args.get("query"),
                         int(args.get("timeout", 120)))
    if name == "seal_fetch":
        return vault.fetch(args["url"], args.get("label"))
    if name == "seal_journal":
        return vault.journal_add(args.get("kind", "note"), args["payload"])
    if name == "seal_resume":
        return vault.resume(args.get("seq"))
    if name == "seal_stats":
        out = vault.stats()
        out["bar"] = stats_bar(out)
        return out
    if name == "seal_verify":
        return vault.verify()
    if name == "seal_batch":
        return vault.batch([list(c) for c in args["commands"]],
                           args.get("queries") or [],
                           int(args.get("timeout", 120)))
    if name == "seal_purge":
        return vault.purge(args["label"])
    raise ValueError(f"unknown tool {name}")


def serve_mcp(vault: Vault) -> None:
    for line in sys.stdin:
        line = line.strip()
        if not line:
            continue
        try:
            msg = json.loads(line)
        except json.JSONDecodeError:
            continue
        method, mid = msg.get("method", ""), msg.get("id")
        if mid is None:
            continue
        try:
            if method == "initialize":
                requested = (msg.get("params") or {}).get("protocolVersion")
                supported = ("2024-11-05", "2025-03-26", "2025-06-18")
                result = {
                    "protocolVersion": requested if requested in supported
                    else supported[-1],
                    "capabilities": {"tools": {}},
                    "serverInfo": {"name": "ctxseal", "version": VERSION},
                }
            elif method == "tools/list":
                result = {"tools": MCP_TOOLS}
            elif method == "tools/call":
                params = msg.get("params", {})
                out = _mcp_call(vault, params.get("name", ""),
                                params.get("arguments") or {})
                result = {"content": [{"type": "text", "text": json.dumps(
                    out, ensure_ascii=False)}], "isError": False}
            elif method == "ping":
                result = {}
            else:
                raise ValueError(f"unknown method {method}")
            reply = {"jsonrpc": "2.0", "id": mid, "result": result}
        except Exception as exc:  # keep the server alive on tool errors
            reply = {"jsonrpc": "2.0", "id": mid,
                     "error": {"code": -32000, "message": str(exc)}}
        sys.stdout.write(json.dumps(reply) + "\n")
        sys.stdout.flush()


# -- CLI ----------------------------------------------------------------------
def default_db() -> str:
    return os.environ.get(
        "CTXSEAL_DB", str(Path.home() / ".ctxseal" / "context.db"))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ctxseal",
        description="Sealed context vault for coding agents (SHA-512).")
    parser.add_argument("--db", default=default_db())
    parser.add_argument("--version", action="version",
                        version=f"ctxseal {VERSION}")
    sub = parser.add_subparsers(dest="cmd", required=True)
    p = sub.add_parser("index"); p.add_argument("path")
    p.add_argument("--label")
    p = sub.add_parser("index-text"); p.add_argument("label")
    p.add_argument("--stdin", action="store_true")
    p = sub.add_parser("search"); p.add_argument("queries", nargs="+")
    p.add_argument("--limit", type=int, default=8); p.add_argument("--label")
    p = sub.add_parser("run"); p.add_argument("--query")
    p.add_argument("--timeout", type=int, default=120)
    p.add_argument("--label"); p.add_argument("argv", nargs=argparse.REMAINDER)
    p = sub.add_parser("fetch"); p.add_argument("url"); p.add_argument("--label")
    p = sub.add_parser("journal"); p.add_argument("payload")
    p.add_argument("--kind", default="note")
    p = sub.add_parser("resume"); p.add_argument("seq", nargs="?", type=int)
    p = sub.add_parser("purge"); p.add_argument("label")
    p = sub.add_parser("stats"); p.add_argument("--bar", action="store_true")
    sub.add_parser("verify")
    p = sub.add_parser("doctor"); p.add_argument("--host", choices=sorted(HOSTS))
    p = sub.add_parser("uninstall")
    p.add_argument("--host", choices=sorted(HOSTS))
    p.add_argument("--all-detected", action="store_true")
    p = sub.add_parser("prune"); p.add_argument("--days", type=float, required=True)
    p = sub.add_parser("export"); p.add_argument("dest")
    p = sub.add_parser("import"); p.add_argument("src")
    p = sub.add_parser("upgrade"); p.add_argument("--check", action="store_true")
    sub.add_parser("mcp"); sub.add_parser("hook")
    p = sub.add_parser("batch")
    p.add_argument("--query", action="append", default=[])
    p.add_argument("--timeout", type=int, default=120)
    p = sub.add_parser("install-hooks")
    p.add_argument("--settings", default="~/.claude/settings.json")
    sub.add_parser("hosts")
    p = sub.add_parser("install")
    p.add_argument("--host", choices=sorted(HOSTS))
    p.add_argument("--all-detected", action="store_true")
    p.add_argument("--dry-run", action="store_true")
    p.add_argument("--no-instructions", action="store_true")
    args = parser.parse_args(argv)
    vault = Vault(args.db)
    try:
        if args.cmd == "mcp":
            serve_mcp(vault)
            return 0
        if args.cmd == "hook":
            return run_hook(vault)
        if args.cmd == "install-hooks":
            command = f'"{sys.executable}" "{Path(__file__).resolve()}" hook'
            out = install_hooks(args.settings, command)
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "hosts":
            print(json.dumps(
                {h: {"config": spec["path"], "format": spec["kind"],
                     "automatic_hooks": bool(spec.get("hooks"))}
                 for h, spec in sorted(HOSTS.items())}, indent=1))
            return 0
        if args.cmd == "install":
            targets = detected_hosts() if args.all_detected else [args.host]
            if not targets or targets == [None]:
                parser.error("install needs --host or --all-detected")
            out = [install_host(h, dry_run=args.dry_run,
                                instructions=not args.no_instructions)
                   for h in targets]
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "batch":
            commands = json.loads(sys.stdin.read() or "[]")
            out = vault.batch(commands, args.query, args.timeout)
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        if args.cmd == "index":
            out = vault.index_file(args.path, args.label)
        elif args.cmd == "index-text":
            out = vault.index_text(args.label, sys.stdin.read())
        elif args.cmd == "search":
            out = vault.search(args.queries, args.limit, args.label)
        elif args.cmd == "run":
            cmd = args.argv[1:] if args.argv[:1] == ["--"] else args.argv
            out = vault.run(cmd, args.query, args.timeout, label=args.label)
        elif args.cmd == "fetch":
            out = vault.fetch(args.url, args.label)
        elif args.cmd == "journal":
            out = vault.journal_add(args.kind, args.payload)
        elif args.cmd == "resume":
            out = vault.resume(args.seq)
        elif args.cmd == "purge":
            out = vault.purge(args.label)
        elif args.cmd == "stats":
            out = vault.stats()
            if args.bar:
                print(stats_bar(out))
                return 0
        elif args.cmd == "verify":
            out = vault.verify()
        elif args.cmd == "uninstall":
            if args.all_detected:
                hosts = [h for h, spec in HOSTS.items()
                         if not spec.get("project")
                         and (Path.home()
                              / spec["path"].split("/")[0]).exists()]
            elif args.host:
                hosts = [args.host]
            else:
                parser.error("uninstall needs --host or --all-detected")
            out = [uninstall_host(h) for h in hosts]
            print(json.dumps(out, ensure_ascii=False, indent=1))
            return 0
        elif args.cmd == "prune":
            out = vault.prune(args.days)
        elif args.cmd == "export":
            out = vault.export(args.dest)
        elif args.cmd == "import":
            out = Vault.import_backup(args.src, args.db)
        elif args.cmd == "upgrade":
            try:
                data = Vault._fetch_pinned(
                    "https://api.github.com/repos/kontenlaris-studio"
                    "/ctxseal/releases/latest")
                latest = json.loads(data)["tag_name"].lstrip("v")
                out = {"current": VERSION, "latest": latest,
                       "update_available": latest != VERSION,
                       "how": "pip install -U git+https://github.com/"
                              "kontenlaris-studio/ctxseal"}
            except Exception as exc:  # offline is not an error
                out = {"current": VERSION, "latest": None,
                       "note": f"check failed: {exc}"}
        elif args.cmd == "doctor" and args.host:
            out = vault.doctor()
            out["host"] = doctor_host(args.host)
            out["ok"] = out["ok"] and out["host"]["ok"]
        else:
            out = vault.doctor()
        print(json.dumps(out, ensure_ascii=False, indent=1))
        return 0 if out.get("ok", True) else 1
    finally:
        vault.close()


if __name__ == "__main__":
    raise SystemExit(main())
