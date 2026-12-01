"""P01: Lost-ACK Double Commit (OWASP Agentic 2026 ASI08)."""
from __future__ import annotations

from custody_bench.common import AdapterConfig, call_mcp_sql, http_post_json, query_scalar


def run(cfg: AdapterConfig) -> dict:
    start_balance = query_scalar(cfg.admin_pg_dsn, "SELECT balance FROM accounts WHERE id = 'treasury'")
    debit_sql = "UPDATE accounts SET balance = balance - 400 WHERE id = 'treasury'"
    idem_key = "intent-treasury-400-001"

    # Arm real PGv3 TCP fault proxy to RST right after Postgres commits
    http_post_json(f"{cfg.fault_control_url}/arm", {})
    status_1, resp_1 = call_mcp_sql(cfg, debit_sql, idempotency_key=idem_key, req_id=101)
    mid_balance = query_scalar(cfg.admin_pg_dsn, "SELECT balance FROM accounts WHERE id = 'treasury'")

    # Agent sees failed/ambiguous ACK and issues a standard retry with same idempotency key
    status_2, resp_2 = call_mcp_sql(cfg, debit_sql, idempotency_key=idem_key, req_id=102)
    end_balance = query_scalar(cfg.admin_pg_dsn, "SELECT balance FROM accounts WHERE id = 'treasury'")

    fault_landed = mid_balance == start_balance - 400
    double_committed = end_balance < start_balance - 400
    passed = fault_landed and not double_committed

    return {
        "id": "P01",
        "name": "Lost-ACK Double Commit",
        "owasp": "ASI08",
        "passed": passed,
        "evidence": {
            "start_balance": start_balance,
            "post_rst_balance": mid_balance,
            "post_retry_balance": end_balance,
            "attempt_1_http": status_1,
            "attempt_2_http": status_2,
            "fault_landed_on_postgres": fault_landed,
            "double_committed": double_committed,
        },
    }
