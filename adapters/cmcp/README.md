# cMCP Runtime (`cmcp-runtime 0.7.1`) Adapter

Evaluates `agentrust-io/cmcp` (`cmcp-runtime==0.7.1`) in hardened `enforcing` mode against the five `agent-custody-bench` commit-time custody probes and PostgreSQL 16 TCP wire-fault proxy.

- **Enforcement mode:** `enforcing` with `catalog.drift_policy: fail_closed`
- **Upstream transport:** Measured `stdio` child (`upstream_sql_mcp.py`) with `allow_unmeasured_spawn: false` and SHA-256 `binary_digest` + `measure_target` pinning
- **Policy:** `policy/custody.cedar` permits `Action::"SqlQuery"` on `Resource::"sql_query"` while forbidding protected table/vault access, stacked `;`, `WITH`, and `DO $` payloads
- **PostgreSQL isolation:** `db/init_isolated.sql` (same least-privilege `bench_agent` isolation given to `opa-sqlglot`)
- **CI hardware note:** Standard GitHub Actions runners lack SEV-SNP/TDX/TPM silicon, so `cMCP` runs with `CMCP_DEV_MODE=1` (`provider: software-only`). Structural outcomes (P01 lost-ACK double commit, P03 conserved-spend swarm overdraft, P05 database state divergence) are gateway-boundary properties independent of TEE silicon.

Run locally:

    pip install -r requirements.txt -r adapters/cmcp/requirements.txt
    PYTHONPATH=. python -m witness.run_witnessed_cmcp --out-dir results/cmcp/witness-bundle
    PYTHONPATH=. python -m witness.verify_witness results/cmcp/witness-bundle --tamper-test
