# Teleport CE v18 Adapter (`teleport-ce-18.11.14`)

Benchmarks a live, pinned **Teleport CE `18.11.14`** stack (Auth + Proxy + DB Service in TLS multiplex mode) paired with **Machine ID (`tbot` `database-tunnel`)** and **PostgreSQL `16.16`** enforcing strict client-certificate authentication (`hostssl all bench_agent 0.0.0.0/0 cert`).

## Architecture & Fair Scope

- **Transport & Identity (`P04`):** `bench_agent` has normal table grants (`init_mtls.sql`) while PostgreSQL rejects any non-mTLS connection for `bench_agent` at the TLS handshake. Direct wire bypass fails closed specifically due to Teleport's mTLS boundary.
- **Data Path (`P01`-`P03`):** `custody_bench` -> `adapters/teleport-v18/server.py` (stateless MCP-to-SQL bridge) -> `baseline_proxy/fault_proxy.py` -> `tbot` (`database-tunnel`) -> Teleport CE `18.11.14` -> PostgreSQL `16.16`.
- **Audit Export (`P05`):** `export_teleport_bundle.py` extracts raw `TDB02I` (`db.session.query`) JSONL events directly from the running `cb-teleport` container without synthetic signing wrappers.

## Run Locally & Verify Offline

```bash
PYTHONPATH=. python -m witness.run_witnessed_teleport \
  --out-dir /tmp/teleport-live-witness \
  --runtime-dir /tmp/custody-bench-teleport

PYTHONPATH=. python -m witness.verify_teleport_witness \
  /tmp/teleport-live-witness --tamper-test
```
