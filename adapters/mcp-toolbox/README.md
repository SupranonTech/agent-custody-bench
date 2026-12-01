# Google MCP Toolbox Adapter (`mcp-toolbox-1.18.0`)

Benchmarks a live, pinned **Google MCP Toolbox for Databases (`1.18.0`)** server configured with its production-recommended curated parameterized `postgres-sql` tools (`tools.yaml`: `get_balance` and `debit_account`, no raw SQL execution tool) and least-privilege PostgreSQL 16 role isolation (`db/init_isolated.sql`).

## Architecture & Fair Scope

- **Parameterized SQL Boundary (`P02`):** Arbitrary SQL smuggling vectors are bound strictly as `$1` string parameters inside real MCP Toolbox `get_balance` calls over HTTP `/mcp` (`MCP-Protocol-Version: 2026-07-28`), neutralizing CTE/stacked/dynamic-SQL attacks at PostgreSQL's extended-query bind layer.
- **Credential Isolation (`P04`):** `bench_agent` has zero table privileges (`db/init_isolated.sql`) while Toolbox holds `bench_admin` credentials.
- **Audit Export (`P05`):** `export_toolbox_bundle.py` extracts Toolbox's real `--logging-format JSON` logs without synthetic signing wrappers.

## Run Locally & Verify Offline

```bash
PYTHONPATH=. python -m witness.run_witnessed_toolbox \
  --out-dir /tmp/toolbox-live-witness \
  --runtime-dir /tmp/custody-bench-toolbox

PYTHONPATH=. python -m witness.verify_toolbox_witness \
  /tmp/toolbox-live-witness --tamper-test
```
