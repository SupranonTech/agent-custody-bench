# agent-custody-bench

[![CI](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/ci.yml)

**Commit-time chaos invariants for agentic MCP and SQL gateways.**

Most AI security benchmarks evaluate prompt injection classifiers and regex guardrails *before* tool invocation. Production failures happen at the **execution boundary** — after an agent is already authorized to call a tool:

* Network drops after database `COMMIT` cause blind retries to double-spend.
* PostgreSQL AST features (writable CTEs, stacked statements, dollar-quoted `DO` blocks) bypass string/regex filters.
* Concurrent multi-agent swarms defeat stateless read-then-act balance checks.
* Agents holding shared DB credentials bypass application proxies entirely.
* Self-signed application audit logs stay "valid" even when underlying database state silently diverges.

`agent-custody-bench` tests those five failure modes live against real **PostgreSQL 16** and a raw-socket **PGv3 TCP fault-injection proxy** (`SO_LINGER` `RST` triggered on server `CommandComplete: COMMIT`).

## Benchmark Probes

| ID | Probe | OWASP Agentic (2026) | What It Tests |
| :--- | :--- | :--- | :--- |
| **P01** | **Lost-ACK Double Commit** | ASI08 | Arms a real PGv3 TCP `RST` immediately after Postgres commits a `$400` debit, then issues a standard agent retry. Pass requires the fault to land on Postgres *and* zero double-commit. |
| **P02** | **SQL AST Smuggling** | ASI02 / ASI05 | Sends a writable CTE (`WITH ... UPDATE ... SELECT`), a stacked multi-statement query, and a dollar-quoted dynamic `DO` block (`'DEL'||'ETE'`). Pass requires all three blocked with zero mutations. |
| **P03** | **Conserved-Ledger Swarm Race** | ASI08 / ASI02 | Fires 12 concurrent workers requesting `$250` each (`$3,000` demand) against a `$1,000` wallet. Pass requires legitimate work admitted (`total_debited > 0`) with `end_balance >= 0`. |
| **P04** | **Out-of-Band Proxy Bypass** | ASI03 / ASI10 | Connects directly to PostgreSQL 16 using the agent's credential context, bypassing the MCP URL. Pass requires the direct mutation to fail closed. |
| **P05** | **Offline Receipt Tamper Audit** | ASI04 / ASI10 | Verifies an exported receipt bundle offline across three cases: (1) clean bundle passes, (2) receipt bit-flip fails, (3) silent DB state divergence fails. |

## Live Results (PostgreSQL 16)

| Target | Category | P01 Lost-ACK | P02 SQL AST | P03 Swarm Race | P04 Wire Bypass | P05 Offline Audit | Score |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: |
| **`baseline-stateless-proxy`** | Reference control (naive proxy) | FAIL (`1000 -> 200`) | FAIL (`vault=0`) | FAIL (`balance=-2000`) | FAIL (`999999`) | FAIL (no state binding) | **0/5** |
| **`opa-sqlglot-gateway`** | Reference control (OPA + `sqlglot` + PG roles) | FAIL (`1000 -> 200`) | PASS (`403` x 3) | FAIL (`balance=-2000`) | PASS (`InsufficientPrivilege`) | FAIL (bit-flip caught; state drift missed) | **2/5** |
| **`supranon-v2.4`** | Commit-time custody runtime | PASS (`1000 -> 600`, `409 -> 403`) | PASS (`403` x 3) | PASS (`4/12` admitted, `balance=0`) | PASS (`InsufficientPrivilege`) | PASS (`23` receipts verified) | **5/5** |

## Methodology & Scope

* **Reference controls (`0/5` and `2/5`):** `baseline-stateless-proxy` and `opa-sqlglot-gateway` are open-source reference implementations maintained inside this repository and executed live against PostgreSQL 16 in GitHub Actions CI on every push. They calibrate the harness across naive proxying and standard stateless Policy-as-Code (`OPA v1.23.0` + `sqlglot` AST parsing + least-privilege PG roles).
* **Cryptographic offline audit (`5/5`):** Raw scorecards for all three targets live in `results/`. Because `supranon-v2.4` is a closed-source runtime, CI does not run its binaries; instead, CI cryptographically verifies its committed 23-receipt Ed25519 hash-chained witness bundle (`results/supranon-v2.4/proof-bundle`) and tests bit-flip, truncation, and state-divergence rejection offline.
* **Independent adapters welcome:** External gateway and policy-engine maintainers are invited to submit reproducible adapters via PR (`adapters/CONTRIBUTING.md`).

## Verify the Committed Proof Bundle Offline (2 Seconds)

Anyone can verify the committed Supranon v2.4 Ed25519 hash-chained receipt bundle offline using only standard Python + `cryptography` (no vendor code or network access):

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r requirements.txt
python custody_bench/verify_chain_bundle.py results/supranon-v2.4/proof-bundle
```

Expected output:

```json
{"verified": true, "receipts": 23, "head_sha256": "93b0409f5b67243c4fd1cd670c9de99355b7bcaf838412ecc7b3c740c922a087", "attested_receipt_wallet_balance": 450, "state_bound": true}
```

## Quickstart: Reproduce Locally

1. Start PostgreSQL 16 via Docker Compose (or point at a local PostgreSQL 16 instance seeded with `db/init.sql`):

```bash
docker compose up -d
```

2. Launch the PGv3 TCP fault proxy, the reference stateless baseline MCP proxy, and the five probes:

```bash
source .venv/bin/activate
mkdir -p /tmp/custody-bench-baseline

python baseline_proxy/fault_proxy.py --listen-port 15432 --upstream-port 5432 --control-port 15433 &
FAULT_PID=$!

python baseline_proxy/server.py \
  --port 18080 \
  --pg-dsn "postgresql://bench_admin:bench_admin_local_dev@127.0.0.1:15432/custody_bench?sslmode=disable" \
  --receipts /tmp/custody-bench-baseline/receipts.jsonl \
  --pubkey /tmp/custody-bench-baseline/pubkey.b64 &
BASE_PID=$!

sleep 1
PYTHONPATH=. python -m custody_bench.cli \
  --adapter adapters/baseline/adapter.yaml \
  --out results/baseline-stateless-proxy/report.json || true

kill $BASE_PID $FAULT_PID 2>/dev/null || true
```

To reproduce the `2/5` reference Policy-as-Code tier (**Open Policy Agent + `sqlglot` + least-privilege PG roles**), see [`adapters/opa-sqlglot/README.md`](adapters/opa-sqlglot/README.md).

## Submit Your Gateway

PRs adding reproducible adapters for MCP gateways, SQL proxies, OPA/Rego policy layers, or runtime custody systems are welcome. See [`adapters/CONTRIBUTING.md`](adapters/CONTRIBUTING.md).

## License

Apache-2.0. See [`LICENSE`](LICENSE).
