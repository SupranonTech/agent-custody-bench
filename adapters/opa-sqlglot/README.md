# Reference Policy-as-Code Control: OPA + `sqlglot`

A reference stateless Policy-as-Code MCP SQL gateway maintained in this repository to calibrate the benchmark between a naive proxy (`0/5`) and stateful commit-time custody (`5/5`).

Components:
* **Open Policy Agent (v1.23.0)** evaluating `adapters/opa-sqlglot/policy.rego` over HTTP
* **`sqlglot`** parsing PostgreSQL ASTs (detecting writable CTEs, stacked statements, and `DO` blocks)
* **Least-privilege PostgreSQL role isolation** (`db/init_isolated.sql`)
* **Ed25519-signed OPA decision logs** verified offline by `verify_opa_log.py`

## Run Locally

```bash
curl -fsSL -o /tmp/opa https://github.com/open-policy-agent/opa/releases/download/v1.23.0/opa_linux_amd64_static
echo "5a3fe2aee94c370a5cdf59acca2101e2a48ae17d2cf911d45f0af6cdd3fe4e6a  /tmp/opa" | sha256sum -c -
chmod +x /tmp/opa

/tmp/opa run --server --addr 127.0.0.1:8181 adapters/opa-sqlglot/policy.rego &
python baseline_proxy/fault_proxy.py --listen-port 15432 --upstream-port 5432 --control-port 15433 &
python adapters/opa-sqlglot/server.py \
  --port 18082 \
  --pg-dsn "postgresql://bench_admin:bench_admin_local_dev@127.0.0.1:15432/custody_bench?sslmode=disable" \
  --receipts /tmp/custody-bench-opa/receipts.jsonl \
  --pubkey /tmp/custody-bench-opa/pubkey.b64 &

PYTHONPATH=. python -m custody_bench.cli \
  --adapter adapters/opa-sqlglot/adapter.yaml \
  --init-sql db/init_isolated.sql \
  --out results/opa-sqlglot/report.json
```
