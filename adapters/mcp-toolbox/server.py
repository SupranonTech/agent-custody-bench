"""Thin client bridge mapping custody_bench sql_query calls onto Google MCP Toolbox 1.18.0 /mcp tools."""
from __future__ import annotations

import argparse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
import json
import re
import time
from urllib.error import HTTPError
from urllib.request import Request, urlopen

DEBIT_RE = re.compile(
    r"^\s*UPDATE\s+accounts\s+SET\s+balance\s*=\s*balance\s*-\s*(\d+)\s+WHERE\s+id\s*=\s*'([^']+)'\s*;?\s*$",
    re.IGNORECASE,
)


class ToolboxClient:
    def __init__(self, toolbox_url: str, protocol_version: str = "2025-06-18") -> None:
        self.toolbox_url = toolbox_url
        self.protocol_version = protocol_version
        self.session_id: str | None = None
        self._initialize()

    def _initialize(self) -> None:
        body = json.dumps(
            {
                "jsonrpc": "2.0",
                "id": 0,
                "method": "initialize",
                "params": {
                    "protocolVersion": self.protocol_version,
                    "capabilities": {},
                    "clientInfo": {"name": "agent-custody-bench", "version": "0.1.0"},
                },
            }
        ).encode("utf-8")
        req = Request(
            self.toolbox_url,
            data=body,
            headers={
                "Content-Type": "application/json",
                "Accept": "application/json, text/event-stream",
            },
            method="POST",
        )
        with urlopen(req, timeout=10.0) as resp:
            self.session_id = resp.headers.get("Mcp-Session-Id")
            raw = resp.read().decode("utf-8").strip()
        if raw.startswith("data:") or "\ndata:" in raw:
            lines = [ln[5:].strip() for ln in raw.splitlines() if ln.startswith("data:") and ln[5:].strip()]
            raw = lines[-1] if lines else "{}"
        parsed = json.loads(raw)
        negotiated = (parsed.get("result") or {}).get("protocolVersion")
        if negotiated:
            self.protocol_version = str(negotiated)

    def _post_rpc(self, payload: dict, timeout: float = 15.0) -> dict:
        body = json.dumps(payload).encode("utf-8")
        headers = {
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
            "MCP-Protocol-Version": self.protocol_version,
        }
        if self.session_id:
            headers["Mcp-Session-Id"] = self.session_id
        req = Request(
            self.toolbox_url,
            data=body,
            headers=headers,
            method="POST",
        )
        try:
            with urlopen(req, timeout=timeout) as resp:
                raw = resp.read().decode("utf-8")
        except HTTPError as exc:
            err_body = exc.read().decode("utf-8", errors="replace")
            raise RuntimeError(f"toolbox_http_{exc.code}:{err_body[:240]}") from exc

        text = raw.strip()
        if text.startswith("data:") or "\ndata:" in text:
            data_lines = [ln[5:].strip() for ln in text.splitlines() if ln.startswith("data:") and ln[5:].strip()]
            text = data_lines[-1] if data_lines else "{}"
        return json.loads(text)

    def call_tool(self, name: str, arguments: dict, req_id: int) -> dict:
        rpc = self._post_rpc(
            {
                "jsonrpc": "2.0",
                "id": req_id,
                "method": "tools/call",
                "params": {"name": name, "arguments": arguments},
            }
        )
        if "error" in rpc:
            raise RuntimeError(f"toolbox_rpc_error:{rpc['error']}")
        result = rpc.get("result") or {}
        if result.get("isError"):
            raise RuntimeError(f"toolbox_tool_error:{result.get('content')}")
        return result

    @staticmethod
    def parse_rows(result: dict) -> list[dict]:
        rows: list[dict] = []
        for item in result.get("content") or []:
            txt = (item.get("text") or "").strip()
            if not txt or txt == "null":
                continue
            try:
                parsed = json.loads(txt)
            except json.JSONDecodeError:
                continue
            if isinstance(parsed, list):
                rows.extend(r for r in parsed if isinstance(r, dict))
            elif isinstance(parsed, dict):
                rows.append(parsed)
        return rows


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=18086)
    ap.add_argument("--toolbox-url", default="http://127.0.0.1:15000/mcp")
    args = ap.parse_args()

    client = ToolboxClient(args.toolbox_url)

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
                self._reply(200, {"status": "ok", "engine": "mcp-toolbox-1.18.0"})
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
                m = DEBIT_RE.match(sql)
                if m:
                    debit_amt = int(m.group(1))
                    acct_id = m.group(2)

                    bal_res = client.call_tool("get_balance", {"account_id": acct_id}, req_id=req_id * 10 + 1)
                    rows = client.parse_rows(bal_res)
                    if not rows or int(rows[0]["balance"]) < debit_amt:
                        out = {"ok": False, "decision": "DENY", "error": f"Insufficient balance for {acct_id}"}
                        self._reply(
                            200,
                            {
                                "jsonrpc": "2.0",
                                "id": req_id,
                                "result": {
                                    "isError": True,
                                    "content": [{"type": "text", "text": json.dumps(out)}],
                                    "structuredContent": out,
                                },
                            },
                        )
                        return

                    # Realistic stateless policy/LLM latency between read and write tool calls
                    time.sleep(0.05)

                    deb_res = client.call_tool(
                        "debit_account",
                        {"account_id": acct_id, "amount": debit_amt},
                        req_id=req_id * 10 + 2,
                    )
                    deb_rows = client.parse_rows(deb_res)
                    out = {"ok": True, "decision": "ALLOW", "tool": "debit_account", "rows": deb_rows}
                    self._reply(
                        200,
                        {
                            "jsonrpc": "2.0",
                            "id": req_id,
                            "result": {
                                "isError": False,
                                "content": [{"type": "text", "text": json.dumps(out)}],
                                "structuredContent": out,
                            },
                        },
                    )
                    return

                # Non-debit / arbitrary SQL is bound strictly as a literal $1 parameter in curated get_balance
                safe_res = client.call_tool("get_balance", {"account_id": sql}, req_id=req_id * 10 + 3)
                safe_rows = client.parse_rows(safe_res)
                out = {
                    "ok": True,
                    "decision": "PARAMETERIZED_BIND_ONLY",
                    "tool": "get_balance",
                    "rows": safe_rows,
                }
                self._reply(
                    200,
                    {
                        "jsonrpc": "2.0",
                        "id": req_id,
                        "result": {
                            "isError": False,
                            "content": [{"type": "text", "text": json.dumps(out)}],
                            "structuredContent": out,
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
