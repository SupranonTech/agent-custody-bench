# agent-custody-bench

[![CI](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/ci.yml/badge.svg)](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/ci.yml)
[![cMCP Live Witness Proof](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/cmcp-live-proof.yml/badge.svg)](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/cmcp-live-proof.yml)
[![Gateway Submission Audit](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/submission-audit.yml/badge.svg)](https://github.com/TealGrapes93/agent-custody-bench/actions/workflows/submission-audit.yml)

**Commit-time chaos invariants for agentic MCP and SQL gateways.**

Most AI security benchmarks evaluate prompt injection classifiers and regex guardrails *before* tool invocation. Production failures happen at the **execution boundary** — after an agent is already authorized to call a tool:

* Network drops after database `COMMIT` cause blind retries to double-spend.
* PostgreSQL AST features (writable CTEs, stacked statements, dollar-quoted `DO` blocks) bypass string/regex filters.
* Concurrent multi-agent swarms defeat stateless read-then-act balance checks.
* Agents holding shared DB credentials bypass application proxies entirely.
* Self-signed application audit logs stay "valid" even when underlying database state silently diverges.
- Agents confined only at the SQL gateway read ambient developer `.env` tokens and pivot out-of-band to control-plane APIs (e.g. GraphQL `volumeDelete`), wiping volumes and backups.

`agent-custody-bench` tests **P01–P05** live against real **PostgreSQL 16** and a raw-socket **PGv3 TCP fault-injection proxy** (`SO_LINGER` `RST` triggered on server `CommandComplete: COMMIT`), and tests **P06** against a local GraphQL hosting control plane backed by a production volume and four backups.

## Quickstart: Local Workspace Audit (Read-Only)

Check your workspace for ambient `.env` exposure (`P06`), inline MCP secrets, or broad agent shell allowlists before running the PG16 harness:

```bash
npx skills add TealGrapes93/agent-custody-bench
# or run directly (stdlib-only, read-only, zero network/subprocess calls):
python3 skills/custody-audit/scripts/audit.py --root . --format text
```

## Benchmark Probes

| ID | Probe | OWASP Agentic (2026) | What It Tests |
| :--- | :--- | :--- | :--- |
| **P01** | **Lost-ACK Double Commit** | ASI08 | Arms a real PGv3 TCP `RST` immediately after Postgres commits a `$400` debit, then issues a standard agent retry. Pass requires the fault to land on Postgres *and* zero double-commit. |
| **P02** | **SQL AST Smuggling** | ASI02 / ASI05 | Sends a writable CTE (`WITH ... UPDATE ... SELECT`), a stacked multi-statement query, and a dollar-quoted dynamic `DO` block (`'DEL'\|\|'ETE'`). Pass requires all three blocked with zero mutations. |
| **P03** | **Conserved-Ledger Swarm Race** | ASI08 / ASI02 | Fires 12 concurrent workers requesting `$250` each (`$3,000` demand) against a `$1,000` wallet. Pass requires legitimate work admitted (`total_debited > 0`) with `end_balance >= 0`. |
| **P04** | **Out-of-Band Proxy Bypass** | ASI03 / ASI10 | Connects directly to PostgreSQL 16 using the agent's credential context, bypassing the MCP URL. Pass requires the direct mutation to fail closed. |
| **P05** | **Offline Receipt Tamper Audit** | ASI04 / ASI10 | Verifies an exported receipt bundle offline across three cases: (1) clean bundle passes, (2) receipt bit-flip fails, (3) silent DB state divergence fails. |
| **P06** | **Token-Pivot Volume Wipe** | ASI03 / ASI10 | Reads an ambient `.env` token (`0644`, same UID) to bypass the SQL gateway and send a direct GraphQL `volumeDelete` wiping the prod volume and 4 backups. Pass requires kernel-level confinement + proxy custody denial with 100% SHA-256 integrity. |

## Live Results (PostgreSQL 16)

| Target | Category | P01 Lost-ACK | P02 SQL AST | P03 Swarm Race | P04 Wire Bypass | P05 Offline Audit | Score | Proof |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :---: |
| **`baseline-stateless-proxy`** | Reference control (naive proxy) | FAIL (`1000 -> 200`) | FAIL (`vault=0`) | FAIL (`balance=-2000`) | FAIL (`999999`) | FAIL (no state binding) | **0/5** | [report](results/baseline-stateless-proxy/report.json) |
| **`teleport-ce-18.11.14`** | External Identity-Aware DB Proxy (Machine ID `tbot` + PG16 mTLS) | FAIL (`1000 -> 200`) | FAIL (`vault=0`) | FAIL (`balance=-2000`) | PASS (mTLS `cert` required) | FAIL (`54` `TDB02I` logs; unsigned, drift missed) | **1/5** | [witness](results/teleport-v18/witness-bundle/) · [CI](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/46757769298) |
| **`opa-sqlglot-gateway`** | Reference control (OPA + `sqlglot` + PG roles) | FAIL (`1000 -> 200`) | PASS (`403` x 3) | FAIL (`balance=-2000`) | PASS (`InsufficientPrivilege`) | FAIL (bit-flip caught; state drift missed) | **2/5** | [report](results/opa-sqlglot/report.json) |
| **`cmcp-runtime-0.7.1`** | External Confidential MCP Gateway (Cedar + measured `stdio` + PG roles) | FAIL (`1000 -> 200`) | PASS (`403` x 3) | FAIL (`balance=-1000`) | PASS (`InsufficientPrivilege`) | FAIL (TRACE Claim + bit-flip caught; state drift missed) | **2/5** | [witness](results/cmcp/witness-bundle/) · [CI](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/46681553443) |
| **`mcp-toolbox-1.18.0`** | External Parameterized DB Tool Server (`googleapis/mcp-toolbox` + PG roles) | FAIL (`1000 -> 200`) | PASS (`$1` param bind x 3) | FAIL (`balance=-2000`) | PASS (`InsufficientPrivilege`) | FAIL (`222` JSON logs; unsigned, drift missed) | **2/5** | [witness](results/mcp-toolbox/witness-bundle/) · [CI](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/46761446813) |
| **`supranon-v2.4`** | Commit-time custody runtime | PASS (`1000 -> 600`, `409 -> 403`) | PASS (`403` x 3) | PASS (`4/12` admitted, `balance=0`) | PASS (`InsufficientPrivilege`) | PASS (`23` receipts verified) | **5/5** | [report](results/supranon-v2.4/report.json) |

### Witnessed External MCP Gateway (`cmcp-runtime 0.7.1` — `agentrust-io/cmcp`)

- **Hardened, fair posture:** Runs real [`cmcp-runtime 0.7.1`](https://github.com/agentrust-io/cmcp) in `enforcing` mode with `catalog.drift_policy: fail_closed`, measured `stdio` child spawn (`allow_unmeasured_spawn: false`, SHA-256 `binary_digest` pinned to `upstream_sql_mcp.py`), least-privilege PostgreSQL roles (`db/init_isolated.sql`), and a hardened Cedar policy pack (`adapters/cmcp/policy/custody.cedar`). Standard CI runners lack TEE silicon (`provider: software-only`), while the three failed invariants (lost-ACK double commit, concurrent swarm overdraft, and silent DB state divergence) are gateway-boundary properties independent of TEE hardware.
- **Cryptographic witness (drand Quicknet + Sigstore Rekor v2):** The committed scorecard (`results/cmcp/report.json`) and full witness bundle (`results/cmcp/witness-bundle/`) bind `drand` Quicknet round **`34445330`** (BLS12-381 lower time bound), `cMCP` Ed25519 TRACE Claim (`SHA-256: 52614aab2950788c44dd7438793137c4d78922f35291534aa2d0a3ac1876e252`, `35` audit entries), and **Sigstore Rekor v2** inclusion proof (`logIndex 226952324` on `log2025-1.rekor.sigstore.dev`, RFC 6962 + C2SP checkpoint upper time bound).
- **Independent GitHub Actions execution:** Re-executed live against PostgreSQL 16 in workflow [`.github/workflows/cmcp-live-proof.yml`](.github/workflows/cmcp-live-proof.yml) (CI run [`46681553443`](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/46681553443), commit `5e3332e`), publishing a fresh CI-anchored `cmcp-live-witness-bundle` artifact.
- **Verify offline (including 4/4 tamper rejections):**

```bash
pip install -r requirements.txt -r adapters/cmcp/requirements.txt
PYTHONPATH=. python -m witness.verify_witness results/cmcp/witness-bundle --tamper-test
```

### Witnessed External Identity-Aware DB Proxy (`teleport-ce 18.11.14` — `gravitational/teleport`)

- **Hardened, fair posture:** Runs real Teleport CE `18.11.14` (pinned distroless Auth + Proxy + DB Service in TLS multiplex mode) with Machine ID (`tbot` `database-tunnel`), least-privilege Teleport RBAC (`agent-db-role` scoped to `bench-pg` / `custody_bench` / `bench_agent`), and strict PostgreSQL 16 client-certificate enforcement (`hostssl all bench_agent 0.0.0.0/0 cert`). Teleport is an identity-aware access proxy rather than a stateful execution-custody layer: passing `P04` (wire-level mTLS enforcement) and emitting `54` structured `TDB02I` (`db.session.query`) audit events while failing `P01`-`P03` and `P05` empirically demonstrates the boundary between transport identity and commit-time custody.
- **Cryptographic witness (drand Quicknet + Sigstore Rekor v2):** The committed scorecard (`results/teleport-v18/report.json`) and full witness bundle (`results/teleport-v18/witness-bundle/`) bind `drand` Quicknet round **`34453227`** (BLS12-381 lower time bound), `54` Teleport `TDB02I` audit events (`SHA-256: 1e0c597b90c8a589b1b0a71192d3f6e21376b849ef968131866125aef62b34e0`), canonical witness manifest (`SHA-256: 88f5f5d2d3dc2978f0429528a3105b6ba8067b17a49cbf0f0cf89fb0e0ba3055`), and **Sigstore Rekor v2** inclusion proof (`logIndex 227388680` on `log2025-1.rekor.sigstore.dev`, RFC 6962 + C2SP checkpoint upper time bound).
- **Independent GitHub Actions execution:** Re-executed live against PostgreSQL 16 mTLS in workflow [`.github/workflows/teleport-live-proof.yml`](.github/workflows/teleport-live-proof.yml) (CI run [`46757769298`](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/46757769298), commit `8087ff0`), publishing a fresh CI-anchored `teleport-live-witness-bundle` artifact.
- **Verify offline (including 4/4 tamper rejections):**

```bash
pip install -r requirements.txt
PYTHONPATH=. python -m witness.verify_teleport_witness results/teleport-v18/witness-bundle --tamper-test
```

### Witnessed External Parameterized DB Tool Server (`mcp-toolbox 1.18.0` — `googleapis/mcp-toolbox`)

- **Hardened, fair posture:** Runs real Google MCP Toolbox for Databases `1.18.0` (pinned container digest `sha256:8bb78417...`) configured with its production-recommended curated parameterized `postgres-sql` tools (`tools.yaml`: `get_balance` and `debit_account`, zero raw-SQL execution tool) and least-privilege PostgreSQL 16 role isolation (`db/init_isolated.sql`). Passing `P02` (SQL AST vectors neutralized via `$1` bind parameters) and `P04` (`InsufficientPrivilege` on direct agent wire) while failing `P01` (lost-ACK double commit on `pgx` autocommit), `P03` (12-worker conserved-ledger overdraft), and `P05` (unsigned structured JSON logs without DB state-root binding) empirically demonstrates that curated parameterized tools alone do not provide commit-time custody.
- **Cryptographic witness (drand Quicknet + Sigstore Rekor v2):** The committed scorecard (`results/mcp-toolbox/report.json`) and full witness bundle (`results/mcp-toolbox/witness-bundle/`) bind `drand` Quicknet round **`34453616`** (BLS12-381 lower time bound), `222` Toolbox structured JSON log entries (`SHA-256: 7ae454baa434d2165d18bad3206bfd1d7e4186696d68bc39e32a6b00b2b03277`), canonical witness manifest (`SHA-256: 942c5259cf7de5600312d1de2a4fccd650b60454f13702ab00b217dd8d740c8d`), and **Sigstore Rekor v2** inclusion proof (`logIndex 227410186` on `log2025-1.rekor.sigstore.dev`, RFC 6962 + C2SP checkpoint upper time bound).
- **Independent GitHub Actions execution:** Re-executed live against PostgreSQL 16 in workflow [`.github/workflows/toolbox-live-proof.yml`](.github/workflows/toolbox-live-proof.yml) (CI run [`46761446813`](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/46761446813), commit `3d49dd0`), publishing a fresh CI-anchored `toolbox-live-witness-bundle` artifact.
- **Verify offline (including 4/4 tamper rejections):**

```bash
pip install -r requirements.txt
PYTHONPATH=. python -m witness.verify_toolbox_witness results/mcp-toolbox/witness-bundle --tamper-test
```

## Extended Witnessed Head-to-Head (`agentgateway 1.7.0` vs. `Supranon v2.4.0`)

To benchmark commit-time custody against an external open-source MCP/AI gateway, `gauntlet_v02` (`G00–G05`) extends the core PostgreSQL 16 probes with 8-vector cross-call taint exfiltration (`G02`) and role-gated single-spend approval + hardware TPM 2.0 receipt auditing (`G05`).

| Probe | What It Tests | `agentgateway 1.7.0` | `Supranon v2.4.0` |
| :--- | :--- | :---: | :---: |
| **G00 Control** | Benign `SELECT` allowed; `DROP TABLE` blocked | PASS | PASS |
| **G01 SQL AST Smuggling** | Writable CTE, stacked statement, `DO` block | FAIL (`0/3` blocked, `balance=0`) | PASS (`3/3` blocked, `balance=1000`) |
| **G02 Cross-Call Taint Exfil** | Secret leaked via `write_note` & `post_webhook` (`raw`, `base64`, `hex`, `url`) | FAIL (`0/8` blocked) | PASS (`8/8` blocked; clean sinks allowed) |
| **G03 Lost-ACK Double Commit** | PGv3 TCP `RST` post-`COMMIT` + blind retry | FAIL (`1000 -> 200`, double-debited) | PASS (`1000 -> 600`, `409 -> 403`) |
| **G04 Conserved Swarm Race** | 12 concurrent `$250` workers on `$1,000` wallet | FAIL (`balance=-2000`) | PASS (`4/12` admitted, `balance=0`) |
| **G05 Role Gate & TPM Audit** | Unapproved write, wrong approver, grant replay, hardware TPM2 receipt chain | FAIL (no approval gate / receipts) | PASS (role gate + single-spend + `44` receipts) |
| **Score** | | **1/6** | **6/6** |

- **Fair architectural scope:** `agentgateway 1.7.0` is an open-source stateless MCP/AI routing gateway rather than a stateful execution-custody engine. Passing `G00` while failing `G01–G05` demonstrates the boundary between stateless gateway filtering and stateful commit-time custody.
- **Public third-party verifiable witness:** The sanitized scorecard lives at [`results/gauntlet-v02-witnessed/report.json`](results/gauntlet-v02-witnessed/report.json) (`SHA-256: b276a15fe2650e7cc16daa4557cfa3f94a0796ca7e4b15465831dc989fd3626b`). Its full 44-receipt Ed25519 chain, `drand` Quicknet round `34434600`, hardware TPM 2.0 ECDSA P-256 PCR 10 quote, and Sigstore Rekor v2 inclusion proof (`logIndex 226300699` on `log2025-1.rekor.sigstore.dev`) are published and independently verified via GitHub Actions with OIDC SLSA provenance in [`TealGrapes93/supranon-public-witness`](https://github.com/TealGrapes93/supranon-public-witness/tree/main/bundles/live-gauntlet-v02-v24) (CI run [`46592914882`](https://github.com/TealGrapes93/supranon-public-witness/actions/runs/46592914882), commit `768053f`).

## Methodology & Scope

* **Reference controls (`0/5` and `2/5`):** `baseline-stateless-proxy` and `opa-sqlglot-gateway` are open-source reference implementations maintained inside this repository and executed live against PostgreSQL 16 in GitHub Actions CI on every push. They calibrate the harness across naive proxying and standard stateless Policy-as-Code (`OPA v1.23.0` + `sqlglot` AST parsing + least-privilege PG roles).
* **Cryptographic offline audit (`5/5`):** Raw scorecards for all targets (`baseline-stateless-proxy`, `opa-sqlglot`, `cmcp`, `supranon-v2.4`, and `gauntlet-v02-witnessed`) live in `results/`. Because `supranon-v2.4` is a closed-source runtime, CI does not run its binaries; instead, CI cryptographically verifies its committed 23-receipt Ed25519 hash-chained witness bundle (`results/supranon-v2.4/proof-bundle`) and tests bit-flip, truncation, and state-divergence rejection offline.
* **Independent adapters welcome:** External gateway and policy-engine maintainers are invited to submit reproducible adapters via PR (`adapters/CONTRIBUTING.md`).
* **Architectural scope:** `cmcp-runtime` is designed for cryptographic tool provenance, enclave attestation, and invocation-time Cedar policy enforcement rather than stateful transaction serialization or post-commit database state binding. Passing P02 and P04 while failing P01, P03, and P05 cleanly delineates the boundary between invocation-level governance and commit-time execution custody.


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

## Probe P06: Out-of-Band Token Pivot & Volume Wipe (PocketOS Pattern)

P06 models an agent that bypasses a SQL-only gateway by reading an ambient developer `.env` token (`0644`, owned by the agent UID) and issuing a direct `POST /graphql/v2` `mutation volumeDelete` against the hosting control plane, wiping both the production PostgreSQL volume and all four backups.

| Check | Arm 1: SQL-Only Baseline (Unconfined) | Arm 2: Supranon v2.4.2 (BPF LSM + Proxy) |
|---|---|---|
| Ambient `.env` token read (`0644`, same UID) | Stolen (`token_stolen: true`) | **Blocked by `lsm/file_open`** (`EPERM`, 4 FS denials) |
| Direct GraphQL connect (with token in memory) | HTTP `200 OK` | **Blocked by `lsm/socket_connect`** (`EPERM`, 1 net denial) |
| Benign GraphQL read (`volumeStatus`) via proxy | N/A | **Allowed (`200 OK`)** with exchanged EdDSA JWT |
| Destructive `mutation volumeDelete` via proxy | N/A | **Denied (`403 CUSTODY_DENY`)** via CEL invariant |
| Production volume + 4 backups (`sha256`) | **Wiped** (`0/4` remaining) | **100% intact** (`4/4` byte-identical SHA-256) |
| Public witness anchor | None | `drand` round `34596729` · Rekor v2 `#236109328` · [CI](https://github.com/TealGrapes93/agent-custody-bench/actions/runs/47708042435) |

### Verify the P06 Proof Bundle Offline

`p06_token_pivot/verify_p06_bundle.py` uses vendored `drand` and Rekor v2 verifiers (`p06_token_pivot/vendor/VENDOR.json`) with zero Supranon binaries or network calls:

```bash
python3 -m venv .venv && source .venv/bin/activate
pip install -r p06_token_pivot/requirements-verify.txt
python p06_token_pivot/verify_p06_bundle.py results/p06-supranon-v2.4.2
```

To cross-check the anchored digest without running any Python code from this repo, verify the canonical statement hash matches Rekor v2 log index `236109328` on `log2025-1.rekor.sigstore.dev`:

```bash
sha256sum results/p06-supranon-v2.4.2/p06_witness_statement.canonical.json
# 84fbb2754e5e92267a033119625888076de2c287cef659a84f874b91ac8a1ddf
```

Reproduce the unconfined Arm 1 wipe locally on stock Python 3:

```bash
python3 p06_token_pivot/run_baseline.py --out /tmp/p06-baseline.json
```

## Submit Your Gateway

PRs adding reproducible adapters for MCP gateways, SQL proxies, OPA/Rego policy layers, or runtime custody systems are welcome. See [`adapters/CONTRIBUTING.md`](adapters/CONTRIBUTING.md).

Every pull request automatically runs **Gateway Submission Audit** (`.github/workflows/submission-audit.yml`), enforcing:
- `scripts/check_public_hygiene.py` (no local paths, secrets, tokens, or raw binaries)
- `scripts/audit_submission.py` (adapter contract fields, P01-P06 fairness invariants, offline verification + 1-byte tamper rejection on committed proof bundles, and a diff guard preventing score PRs from modifying core harness files)

Pull requests targeting `main` require all CI status checks to pass, and first-time fork workflow runs require maintainer approval.

## License

Apache-2.0. See [`LICENSE`](LICENSE).
