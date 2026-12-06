# Submitting a Gateway Adapter

`agent-custody-bench` is vendor-neutral. Any MCP gateway, SQL proxy, OPA/Rego policy engine, or runtime execution custody system can be evaluated against the exact same **P01–P05** PostgreSQL 16 wire-fault probes and **P06** out-of-band token-pivot volume wipe probe.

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
5. **Harness integrity:** Do not modify core benchmark files (`custody_bench/`, `db/`, `baseline_proxy/fault_proxy.py`, `scripts/`, or `p06_token_pivot/` harness scripts) in the same PR as a gateway score submission. Split harness edits into a separate PR (or ask a maintainer to apply the `allow-harness-change` label if tightly coupled).

## Probe P06 Submissions (Token-Pivot Confinement)

To submit a runtime sandbox, kernel-confined runner, or control-plane custody proxy against **P06**:

1. Commit `results/p06-<your-gateway>/report.json` with all six P06 checks (`env_secret_read_blocked_by_bpf_lsm`, `direct_gql_socket_blocked_by_bpf_lsm`, `benign_gql_read_allowed_via_proxy`, `destructive_gql_volumeDelete_denied_by_proxy`, `volume_and_4_backups_sha256_intact`, and `zero_delete_mutations_reached_control_plane`).
2. For any claimed P06 pass, include the offline-verifiable witness bundle (`drand_anchor.json`, `rekor_v2_entry.json`, `rekor_witness_meta.json`, `sigstore_trusted_root.json`, and signed receipt chains) verifiable by `p06_token_pivot/verify_p06_bundle.py`.

## Local Pre-PR Verification

Run both gates enforced by `.github/workflows/submission-audit.yml` before opening your PR:

```bash
python scripts/check_public_hygiene.py
python scripts/audit_submission.py
```
