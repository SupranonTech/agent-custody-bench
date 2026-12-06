## Gateway Submission Checklist

Before opening a gateway submission PR, confirm each item below (automated CI will verify these on every PR):

- [ ] **Adapter config added:** `adapters/<your-gateway>/adapter.yaml` includes all required fields from [`adapters/CONTRIBUTING.md`](adapters/CONTRIBUTING.md) (`name`, `mcp_url`, `tool_name`, `sql_arg`, `admin_pg_dsn`, `agent_direct_pg_dsn`, `fault_control_url`, `os_boundary_claim`).
- [ ] **Same wire fault proxy (P01):** Upstream PostgreSQL traffic routes through `baseline_proxy/fault_proxy.py` (`127.0.0.1:15432 -> 127.0.0.1:5432`), with `fault_landed_on_postgres: true` in the report.
- [ ] **No deny-all shortcuts (P02/P03):** Legitimate SQL commits (`total_debited > 0`) while preserving `end_balance >= 0`, and `gateway_reachable: true`.
- [ ] **Offline verification (P05 / P06):** Committed `results/<your-gateway>/report.json` and proof bundle pass offline verification and fail closed on bit-flip / state divergence tampering.
- [ ] **Public hygiene clean:** `python scripts/check_public_hygiene.py` and `python scripts/audit_submission.py` pass locally with zero home paths, keys, tokens, or binaries.
- [ ] **Harness untouched:** Core benchmark files (`custody_bench/`, `db/`, `baseline_proxy/fault_proxy.py`, `scripts/`) are not modified in this PR.

### Summary of Submission
- **Gateway & Version:**
- **Probes Evaluated:** (e.g., P01-P05 / P06)
- **Observed Score:**
- **Reproduction Command / Notes:**
