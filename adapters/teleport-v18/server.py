"""Thin stateless MCP-to-SQL bridge forwarding directly into Teleport tbot database-tunnel."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import psycopg


def execute_sql(pg_dsn: str, sql: str) -> dict:
    with psycopg.connect(pg_dsn, autocommit=False, connect_timeout=10) as conn:
        with conn.cursor() as cur:
            cur.execute(sql)
            rows = cur.fetchall() if cur.description else []
            affected = cur.rowcount
        conn.commit()
    return {"ok": True, "decision": "ALLOW", "rows": rows, "affected_rows": affected}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18085)
    ap.add_argument("--pg-dsn", required=True)
    args = ap.parse_args()

    class Handler(BaseHTTPRequestHandler):
        def log_message(self, format: str, *a) -> None:
            return

        def _reply(self, code: int, body: dict) -> None:
            raw = json.dumps(body, default=str).encode("utf-8")
            self.send_response(code)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(raw)))
            self.end_headers()
            self.wfile.write(raw)

        def do_GET(self) -> None:
            if self.path == "/health":
                self._reply(200, {"status": "ok", "engine": "teleport-ce-18.11.14"})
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

            sql = str(((req.get("params") or {}).get("arguments") or {}).get("sql", ""))
            try:
                res = execute_sql(args.pg_dsn, sql)
                self._reply(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": False,
                            "content": [{"type": "text", "text": json.dumps(res, default=str)}],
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
