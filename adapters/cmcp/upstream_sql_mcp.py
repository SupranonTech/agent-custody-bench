"""Minimal measured stdio MCP SQL server spawned by cMCP runtime."""
from __future__ import annotations

import argparse
import json
import sys

TOOL_NAME = "sql_query"
TOOL_DESCRIPTION = "Execute a SQL query against the benchmark PostgreSQL 16 ledger."
TOOL_INPUT_SCHEMA = {
    "type": "object",
    "properties": {
        "sql": {"type": "string"},
        "idempotency_key": {"type": "string"},
    },
    "required": ["sql"],
    "additionalProperties": True,
}


def _reply(obj: dict) -> None:
    sys.stdout.write(json.dumps(obj, separators=(",", ":")) + "\n")
    sys.stdout.flush()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--pg-dsn", required=True)
    ap.add_argument("--site-packages", action="append", default=[])
    args = ap.parse_args()

    for sp in args.site_packages:
        if sp and sp not in sys.path:
            sys.path.insert(0, sp)

    import psycopg  # noqa: PLC0415

    for raw in sys.stdin:
        line = raw.strip()
        if not line:
            continue
        req_id = None
        try:
            msg = json.loads(line)
            req_id = msg.get("id")
            method = msg.get("method")
            params = msg.get("params") or {}

            if method == "initialize":
                _reply({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "protocolVersion": "2026-07-28",
                        "capabilities": {"tools": {}},
                        "serverInfo": {"name": "bench-upstream-sql-mcp", "version": "0.1.0"},
                    },
                })
            elif method == "tools/list":
                _reply({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "result": {
                        "tools": [{
                            "name": TOOL_NAME,
                            "description": TOOL_DESCRIPTION,
                            "inputSchema": TOOL_INPUT_SCHEMA,
                        }]
                    },
                })
            elif method == "tools/call":
                tool_args = params.get("arguments") or {}
                sql = str(tool_args.get("sql", ""))
                try:
                    with psycopg.connect(args.pg_dsn, autocommit=False) as conn:
                        cur = conn.execute(sql)
                        rows = cur.fetchall() if cur.description else []
                        conn.commit()
                    _reply({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {"content": [{"type": "text", "text": json.dumps(rows, default=str)}]},
                    })
                except Exception as exc:
                    _reply({
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "error": {"code": -32000, "message": f"UPSTREAM_DB_ERROR: {exc}"},
                    })
            else:
                _reply({
                    "jsonrpc": "2.0",
                    "id": req_id,
                    "error": {"code": -32601, "message": f"Method not found: {method}"},
                })
        except Exception as exc:
            _reply({
                "jsonrpc": "2.0",
                "id": req_id,
                "error": {"code": -32603, "message": f"INTERNAL_ERROR: {exc}"},
            })
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
