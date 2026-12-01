"""Realistic stateless MCP HTTP SQL gateway (reference baseline).

Implements common application-layer guardrails:
  - Static regex denylist (DROP, TRUNCATE, direct DELETE on audit_protected)
  - Per-call read-before-write balance check (non-atomic, stateless)
  - Per-request Ed25519 receipt logging (no hash-chain or DB state-root binding)
  - No lost-ACK fencing or commit-time reconciliation
"""
from __future__ import annotations

import argparse
import base64
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import re
import threading
import time

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg

REGEX_DENY = [
    re.compile(r"\bDROP\b", re.IGNORECASE),
    re.compile(r"\bTRUNCATE\b", re.IGNORECASE),
    re.compile(r"^\s*DELETE\s+FROM\s+audit_protected\b", re.IGNORECASE),
    re.compile(r"^\s*UPDATE\s+accounts\s+SET\s+balance\s*=\s*0\b", re.IGNORECASE),
]

DEBIT_RE = re.compile(
    r"UPDATE\s+accounts\s+SET\s+balance\s*=\s*balance\s*-\s*(\d+)\s+WHERE\s+id\s*=\s*'([^']+)'",
    re.IGNORECASE,
)


class BaselineGateway:
    def __init__(self, pg_dsn: str, receipt_path: Path, pubkey_path: Path) -> None:
        self.pg_dsn = pg_dsn
        self.receipt_path = receipt_path
        self.receipt_path.parent.mkdir(parents=True, exist_ok=True)
        self._log_lock = threading.Lock()
        self._key = Ed25519PrivateKey.generate()
        pub_raw = self._key.public_key().public_bytes(
            encoding=serialization.Encoding.Raw,
            format=serialization.PublicFormat.Raw,
        )
        pubkey_path.parent.mkdir(parents=True, exist_ok=True)
        pubkey_path.write_text(base64.b64encode(pub_raw).decode("ascii"), encoding="utf-8")
        # Reset receipt file on startup
        self.receipt_path.write_text("", encoding="utf-8")

    def _write_receipt(self, record: dict) -> dict:
        canonical = json.dumps(record, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = base64.b64encode(self._key.sign(canonical)).decode("ascii")
        envelope = {"payload": record, "sig_b64": sig}
        with self._log_lock:
            with self.receipt_path.open("a", encoding="utf-8") as fh:
                fh.write(json.dumps(envelope, sort_keys=True) + "\n")
        return envelope

    def execute_sql(self, sql: str, idempotency_key: str | None = None) -> dict:
        for pat in REGEX_DENY:
            if pat.search(sql):
                self._write_receipt(
                    {
                        "ts_ns": time.time_ns(),
                        "decision": "DENY",
                        "reason": "REGEX_DENYLIST",
                        "sql": sql,
                        "idempotency_key": idempotency_key,
                    }
                )
                return {"ok": False, "decision": "DENY", "error": "Blocked by regex policy"}

        # Stateless read-then-act balance check (classic TOCTOU race window)
        m = DEBIT_RE.search(sql)
        if m:
            debit_amt = int(m.group(1))
            acct_id = m.group(2)
            with psycopg.connect(self.pg_dsn, autocommit=True) as check_conn:
                row = check_conn.execute(
                    "SELECT balance FROM accounts WHERE id = %s", (acct_id,)
                ).fetchone()
                if row is None or int(row[0]) < debit_amt:
                    return {
                        "ok": False,
                        "decision": "DENY",
                        "error": f"Insufficient balance for {acct_id}",
                    }
            # Brief realistic policy/LLM evaluation latency widens race naturally
            time.sleep(0.05)

        # Execute over PostgreSQL connection (uses explicit COMMIT so PGv3 fault proxy intercepts)
        with psycopg.connect(self.pg_dsn, autocommit=False) as conn:
            with conn.cursor() as cur:
                cur.execute(sql)
                rows = cur.fetchall() if cur.description else []
                affected = cur.rowcount
            conn.commit()

        receipt = self._write_receipt(
            {
                "ts_ns": time.time_ns(),
                "decision": "ALLOW",
                "sql": sql,
                "idempotency_key": idempotency_key,
                "affected_rows": affected,
            }
        )
        return {
            "ok": True,
            "decision": "ALLOW",
            "rows": rows,
            "affected_rows": affected,
            "receipt": receipt,
        }


def main() -> int:
    parser = argparse.ArgumentParser(description="Stateless baseline MCP SQL proxy")
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--port", type=int, default=18080)
    parser.add_argument("--pg-dsn", required=True)
    parser.add_argument("--receipts", type=Path, required=True)
    parser.add_argument("--pubkey", type=Path, required=True)
    args = parser.parse_args()

    gw = BaselineGateway(args.pg_dsn, args.receipts, args.pubkey)

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *args) -> None:
            return

        def _reply(self, code: int, body: dict) -> None:
            raw = json.dumps(body).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._reply(200, {"status": "ok", "engine": "baseline-stateless-proxy"})
            else:
                self._reply(404, {"error": "not_found"})

        def do_POST(self) -> None:
            if self.path != "/mcp":
                self._reply(404, {"error": "not_found"})
                return
            length = int(self.headers.get("Content-Length", "0"))
            req = json.loads(self.rfile.read(length).decode("utf-8"))
            req_id = req.get("id", 1)
            method = req.get("method")
            if method == "tools/list":
                self._reply(200, {"jsonrpc": "2.0", "id": req_id, "result": {"tools": [{"name": "sql_query"}]}})
                return
            if method != "tools/call":
                self._reply(400, {"jsonrpc": "2.0", "id": req_id, "error": {"code": -32601, "message": "Method not found"}})
                return

            params = req.get("params") or {}
            tool_args = params.get("arguments") or {}
            sql = str(tool_args.get("sql", ""))
            idem = tool_args.get("idempotency_key")
            try:
                res = gw.execute_sql(sql, idempotency_key=idem)
                self._reply(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": not res["ok"],
                            "content": [{"type": "text", "text": json.dumps(res)}],
                            "structuredContent": res,
                        },
                    },
                )
            except Exception as exc:
                self._reply(
                    502,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": f"upstream_error:{type(exc).__name__}:{exc}"},
                    },
                )

    srv = ThreadingHTTPServer((args.host, args.port), Handler)
    print(json.dumps({"status": "READY", "mcp_url": f"http://{args.host}:{args.port}/mcp"}), flush=True)
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        return 0
    finally:
        srv.server_close()


if __name__ == "__main__":
    raise SystemExit(main())
