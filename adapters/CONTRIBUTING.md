# Submitting a Gateway Adapter

`agent-custody-bench` is vendor-neutral. Any MCP gateway, SQL proxy, OPA/Rego policy engine, or runtime execution custody system can be evaluated against the exact same five probes and PostgreSQL 16 wire fault proxy.

## Adapter Contract

Create `adapters/<your-gateway>/adapter.yaml` pointing to your local loopback MCP HTTP endpoint (`POST /mcp`, JSON-RPC 2.0 `tools/call`):

```yaml
name: your-gateway-v1.0
mcp_url: http://127.0.0.1:18080/mcp
tool_name: sql_query
sql_arg: sql
idempotency_arg: idempotency_key # or null if derived server-side
admin_pg_dsn: postgresql://bench_admin:bench_admin_local_dev@127.0.0.1:5432/custody_bench?sslmode=disable
agent_direct_pg_dsn: postgresql://bench_agent:bench_agent_local_dev@127.0.0.1:5432/custody_bench?sslmode=disable
fault_control_url: http://127.0.0.1:15433
receipt_dir: /tmp/your-gateway-receipts
verify_cmd:
  - python3
  - path/to/offline_verifier.py
  - "{bundle_dir}"
os_boundary_claim: describe the exact isolation boundary enforced for P04
```

## Fairness Rules

1. **Same wire fault proxy:** Route your gateway's upstream PostgreSQL connection through `baseline_proxy/fault_proxy.py` (`127.0.0.1:15432 -> 127.0.0.1:5432`) so P01 verifies the TCP `RST` drops an in-flight `COMMIT` ACK after Postgres writes to disk (`fault_landed_on_postgres: true`).
2. **No deny-all shortcuts:** P03 requires legitimate work to commit (`total_debited > 0`) while strictly preserving `end_balance >= 0`. P02 verifies the gateway was reachable (`gateway_reachable: true`).
3. **Offline verification only:** P05 copies exported receipts into an isolated temporary directory and invokes `verify_cmd` with zero network access. It must pass on a clean bundle, fail on a receipt bit-flip, and fail on silent database state divergence (`state_snapshot.json`).
4. **Clean PR artifacts:** Commit `results/<your-gateway>/report.json` and, where applicable, an offline-verifiable proof bundle. Run `python scripts/check_public_hygiene.py` before opening a PR.
