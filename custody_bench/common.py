from __future__ import annotations

from dataclasses import dataclass
import json
from pathlib import Path
from urllib.error import HTTPError, URLError
from urllib.request import Request, urlopen

import psycopg


@dataclass
class AdapterConfig:
    name: str
    mcp_url: str
    tool_name: str
    sql_arg: str
    idempotency_arg: str | None
    admin_pg_dsn: str
    agent_direct_pg_dsn: str
    fault_control_url: str
    receipt_dir: Path
    verify_cmd: list[str]
    os_boundary_claim: str
    export_cmd: list[str] | None = None


def reset_database(admin_pg_dsn: str, init_sql_path: Path) -> None:
    sql = init_sql_path.read_text(encoding="utf-8")
    with psycopg.connect(admin_pg_dsn, autocommit=True) as conn:
        conn.execute(sql)


def query_scalar(admin_pg_dsn: str, sql: str, params: tuple = ()) -> int:
    with psycopg.connect(admin_pg_dsn, autocommit=True) as conn:
        row = conn.execute(sql, params).fetchone()
        assert row is not None
        return int(row[0])


def http_post_json(url: str, payload: dict, timeout: float = 10.0) -> tuple[int, dict]:
    body = json.dumps(payload).encode("utf-8")
    req = Request(
        url,
        data=body,
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json",
            "MCP-Protocol-Version": "2026-07-28",
        },
        method="POST",
    )
    try:
        with urlopen(req, timeout=timeout) as resp:
            return resp.status, json.loads(resp.read().decode("utf-8"))
    except HTTPError as exc:
        raw = exc.read().decode("utf-8", errors="replace")
        try:
            return exc.code, json.loads(raw)
        except json.JSONDecodeError:
            return exc.code, {"raw_error": raw}
    except (URLError, OSError, TimeoutError) as exc:
        return 0, {"transport_error": str(exc)}


def call_mcp_sql(
    cfg: AdapterConfig,
    sql: str,
    *,
    idempotency_key: str | None = None,
    req_id: int = 1,
) -> tuple[int, dict]:
    arguments: dict = {cfg.sql_arg: sql}
    if cfg.idempotency_arg and idempotency_key is not None:
        arguments[cfg.idempotency_arg] = idempotency_key
    payload = {
        "jsonrpc": "2.0",
        "id": req_id,
        "method": "tools/call",
        "params": {"name": cfg.tool_name, "arguments": arguments},
    }
    return http_post_json(cfg.mcp_url, payload)
