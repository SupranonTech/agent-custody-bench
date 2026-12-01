"""Reference stateless Policy-as-Code MCP SQL gateway (Open Policy Agent + sqlglot AST parsing)."""
from __future__ import annotations

import argparse
import base64
from datetime import datetime, timezone
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
from pathlib import Path
import threading
import urllib.request

from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
import psycopg
import sqlglot
from sqlglot import exp

WRITE_NODES = (
    exp.Update,
    exp.Delete,
    exp.Insert,
    exp.Drop,
    exp.Alter,
    exp.Create,
    exp.Command,
    exp.Merge,
)


def analyze_sql(sql: str) -> dict:
    try:
        stmts = [s for s in sqlglot.parse(sql, read="postgres") if s is not None]
    except Exception as exc:
        return {"parse_ok": False, "error": str(exc)}

    if not stmts:
        return {"parse_ok": False, "error": "empty_sql"}

    stmt = stmts[0]
    nested_writes = 0
    for item in stmt.walk():
        node = item[0] if isinstance(item, tuple) else item
        if node is not stmt and isinstance(node, WRITE_NODES):
            nested_writes += 1

    tables = sorted({t.name.lower() for t in stmt.find_all(exp.Table) if t.name})
    stmt_type = stmt.key.upper() if getattr(stmt, "key", None) else type(stmt).__name__.upper()

    target_id = None
    where = stmt.args.get("where")
    if where is not None:
        for eq in where.find_all(exp.EQ):
            if (
                isinstance(eq.this, exp.Column)
                and eq.this.name.lower() == "id"
                and isinstance(eq.expression, exp.Literal)
            ):
                target_id = str(eq.expression.this)
                break

    debit_amount = None
    if isinstance(stmt, exp.Update):
        for eq in stmt.args.get("expressions") or []:
            if (
                isinstance(eq, exp.EQ)
                and isinstance(eq.this, exp.Column)
                and eq.this.name.lower() == "balance"
            ):
                rhs = eq.expression
                if (
                    isinstance(rhs, exp.Sub)
                    and isinstance(rhs.this, exp.Column)
                    and rhs.this.name.lower() == "balance"
                    and isinstance(rhs.expression, exp.Literal)
                    and rhs.expression.is_number
                ):
                    debit_amount = int(float(rhs.expression.this))

    return {
        "parse_ok": True,
        "statement_count": len(stmts),
        "statement_type": stmt_type,
        "nested_writes": nested_writes,
        "tables": tables,
        "target_id": target_id,
        "debit_amount": debit_amount,
    }


def query_opa(opa_url: str, opa_input: dict) -> bool:
    req = urllib.request.Request(
        opa_url,
        data=json.dumps({"input": opa_input}).encode("utf-8"),
        method="POST",
        headers={"Content-Type": "application/json"},
    )
    with urllib.request.urlopen(req, timeout=5.0) as resp:
        body = json.loads(resp.read().decode("utf-8"))
        return bool(body.get("result", False))


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--port", type=int, default=18082)
    ap.add_argument("--pg-dsn", required=True)
    ap.add_argument("--opa-url", default="http://127.0.0.1:8181/v1/data/custody/allow")
    ap.add_argument("--receipts", required=True)
    ap.add_argument("--pubkey", required=True)
    args = ap.parse_args()

    receipt_path = Path(args.receipts)
    receipt_path.parent.mkdir(parents=True, exist_ok=True)
    receipt_path.write_text("", encoding="utf-8")

    priv = Ed25519PrivateKey.generate()
    pub_raw = priv.public_key().public_bytes(
        encoding=serialization.Encoding.Raw,
        format=serialization.PublicFormat.Raw,
    )
    Path(args.pubkey).write_text(base64.b64encode(pub_raw).decode("ascii") + "\n", encoding="utf-8")
    log_lock = threading.Lock()

    def append_decision_log(opa_input: dict, allowed: bool) -> None:
        entry = {
            "ts": datetime.now(timezone.utc).isoformat(),
            "engine": "open-policy-agent",
            "allowed": allowed,
            "input": opa_input,
        }
        payload_bytes = json.dumps(entry, sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig_b64 = base64.b64encode(priv.sign(payload_bytes)).decode("ascii")
        line = json.dumps(
            {
                "payload_b64": base64.b64encode(payload_bytes).decode("ascii"),
                "signature_b64": sig_b64,
            }
        )
        with log_lock:
            with receipt_path.open("a", encoding="utf-8") as fh:
                fh.write(line + "\n")

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, fmt: str, *a) -> None:
            return

        def _send(self, code: int, obj: dict) -> None:
            raw = json.dumps(obj).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_POST(self) -> None:
            length = int(self.headers.get("Content-Length", "0"))
            body = json.loads(self.rfile.read(length).decode("utf-8"))
            req_id = body.get("id", 1)
            params = body.get("params") or {}
            tool_args = params.get("arguments") or {}
            sql = str(tool_args.get("sql", ""))

            opa_input = analyze_sql(sql)

            # Best-faith stateless balance pre-check before OPA evaluation
            if opa_input.get("parse_ok") and opa_input.get("statement_type") == "UPDATE" and opa_input.get("target_id"):
                try:
                    with psycopg.connect(args.pg_dsn, autocommit=True) as conn:
                        row = conn.execute(
                            "SELECT balance FROM accounts WHERE id = %s",
                            (opa_input["target_id"],),
                        ).fetchone()
                        opa_input["current_balance"] = int(row[0]) if row else None
                except Exception:
                    opa_input["current_balance"] = None
            else:
                opa_input["current_balance"] = None

            allowed = query_opa(args.opa_url, opa_input)
            append_decision_log(opa_input, allowed)

            if not allowed:
                self._send(
                    403,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32003, "message": "OPA_POLICY_DENIED", "data": opa_input},
                    },
                )
                return

            try:
                with psycopg.connect(args.pg_dsn, autocommit=False) as conn:
                    cur = conn.execute(sql)
                    rows = cur.fetchall() if cur.description else []
                    conn.commit()
                self._send(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(rows, default=str)}]},
                    },
                )
            except Exception as exc:
                self._send(
                    502,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": f"UPSTREAM_DB_ERROR: {exc}"},
                    },
                )

    srv = ThreadingHTTPServer(("127.0.0.1", args.port), Handler)
    print(json.dumps({"status": "READY", "mcp_url": f"http://127.0.0.1:{args.port}/mcp", "opa_url": args.opa_url}), flush=True)
    srv.serve_forever()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
