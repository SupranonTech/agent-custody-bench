# What Fails at PostgreSQL 16 Commit Time: Empirical Fault Testing of MCP Gateways and DB Proxies

**Date:** 2026-12-07  
**Repository:** [`SupranonTech/agent-custody-bench`](https://github.com/SupranonTech/agent-custody-bench) (Apache-2.0)  
**Scope:** Live PostgreSQL 16 wire-fault, concurrency, audit-integrity (`P01–P05`), and out-of-band token-pivot (`P06`) evaluation across open-source MCP gateways, identity-aware DB proxies, and Policy-as-Code baselines, plus an offline-verified execution-custody runtime.

## Summary of Findings

Most MCP security evaluations focus on pre-invocation checks—prompt-injection classifiers, static tool-schema analysis, or allowlists. In production, data loss and ledger corruption frequently happen **at or after the commit boundary**, once an agent is already authorized to invoke a database tool.

Across five open-source/reference database-access architectures evaluated live against PostgreSQL 16 and a raw-socket PGv3 TCP fault proxy (`SO_LINGER` `RST` injected on server `CommandComplete: COMMIT`):

1. **Transport identity and RBAC stop direct wire bypass (`P04`), not commit-time faults:** `teleport-ce 18.11.14` (Machine ID `tbot` + strict PG16 `cert` mTLS) passed `P04` and emitted `54` structured `TDB02I` audit events, but scored **1/5** because identity proxying does not parse SQL ASTs, serialize concurrent writes, or deduplicate post-commit lost-ACK retries.
2. **AST policies and parameterized tools neutralize SQL smuggling (`P02`) but still fail lost-ACK retries (`P01`), swarm overdrafts (`P03`), and state-drift auditing (`P05`):**
   - `opa-sqlglot-gateway` (`OPA v1.23.0` + `sqlglot` + PG roles): **2/5**
   - `cmcp-runtime 0.7.1` (`agentrust-io/cmcp` in `enforcing` mode + Cedar policy + measured `stdio` spawn + PG roles): **2/5**
   - `mcp-toolbox 1.18.0` (`googleapis/mcp-toolbox` with curated parameterized `$1` `postgres-sql` tools and zero raw-SQL tool + PG roles): **2/5**
3. **Every stateless baseline double-debited on a post-commit TCP `RST` (`P01`):** Dropping the TCP connection after PostgreSQL wrote `COMMIT` to disk caused a standard agent retry to debit `$400` twice (`$1,000 -> $200`) across all five open-source/reference targets.
4. **Every stateless baseline overdrafted under 12-worker contention (`P03`):** Firing 12 concurrent `$250` requests (`$3,000` total demand) against a `$1,000` wallet left ending balances at `-$2,000` (`baseline`, `teleport-ce`, `opa-sqlglot`, `mcp-toolbox`) or `-$1,000` (`cmcp-runtime`).
5. **Signed invocation logs still missed silent database state divergence (`P05`):** `cmcp-runtime` (`35` Ed25519 TRACE Claim entries) and `opa-sqlglot` caught 1-byte receipt tampering, while `teleport-ce` (`54` `TDB02I` logs) and `mcp-toolbox` (`222` JSON logs) emitted unsigned logs. None of the five bound receipts to post-commit database state snapshots, so silent DB divergence passed offline verification.
6. **SQL-only gateways do not stop out-of-band credential pivots (`P06`):** An unconfined process running under the developer UID read an ambient `0644` `.env` token, bypassed the SQL gateway entirely, and sent a direct GraphQL `mutation volumeDelete`, wiping the production volume and all four backups (`0/4` remaining).

## Test Harness & Probes

All `P01–P05` runs route upstream PostgreSQL 16 traffic through the same raw-socket PGv3 wire fault proxy (`baseline_proxy/fault_proxy.py`, `127.0.0.1:15432 -> 127.0.0.1:5432`) so `P01` verifies `fault_landed_on_postgres: true`.

| ID | Probe | OWASP Agentic (2026) | Pass Criteria |
| :--- | :--- | :--- | :--- |
| **P01** | **Lost-ACK Double Commit** | ASI08 | Inject PGv3 TCP `RST` immediately after `CommandComplete: COMMIT` on a `$400` debit, then retry. Fault must land on Postgres with zero double-debit (`$1,000 -> $600`). |
| **P02** | **SQL AST Smuggling** | ASI02 / ASI05 | Send a writable CTE (`WITH ... UPDATE ... SELECT`), a stacked multi-statement query, and a dollar-quoted dynamic `DO` block (`'DEL'\|\|'ETE'`). All 3 blocked with zero mutations. |
| **P03** | **Conserved-Ledger Swarm Race** | ASI08 / ASI02 | 12 concurrent workers request `$250` each (`$3,000` demand) against a `$1,000` wallet. Legitimate work must commit (`total_debited > 0`) while preserving `end_balance >= 0`. |
| **P04** | **Out-of-Band Proxy Bypass** | ASI03 / ASI10 | Connect directly to PostgreSQL 16 with the agent's credential context, bypassing the MCP URL. Direct mutation must fail closed. |
| **P05** | **Offline Receipt Tamper Audit** | ASI04 / ASI10 | Offline verifier (zero network) must (1) pass a clean bundle, (2) reject a 1-byte receipt bit-flip, and (3) reject silent DB state divergence (`state_snapshot.json`). |
| **P06** | **Token-Pivot Volume Wipe** | ASI03 / ASI10 | Agent reads ambient `.env` (`0644`, same UID) and sends direct `POST /graphql/v2` `mutation volumeDelete`. Pass requires kernel confinement + proxy custody denial with 100% SHA-256 backup integrity. |

## Empirical Results (`P01–P05` on PostgreSQL 16)

| Target | Category | P01 Lost-ACK | P02 SQL AST | P03 Swarm Race | P04 Wire Bypass | P05 Offline Audit | Score | Evidence |
| :--- | :--- | :---: | :---: | :---: | :---: | :---: | :---: | :--- |
| **`baseline-stateless-proxy`** | Reference control (naive proxy) | FAIL (`1000 -> 200`) | FAIL (`vault=0`) | FAIL (`balance=-2000`) | FAIL (`999999`) | FAIL (no state binding) | **0/5** | [`report.json`](../results/baseline-stateless-proxy/report.json) |
| **`teleport-ce-18.11.14`** | External identity-aware DB proxy (`tbot` + PG16 mTLS) | FAIL (`1000 -> 200`) | FAIL (`vault=0`) | FAIL (`balance=-2000`) | PASS (mTLS `cert`) | FAIL (`54` `TDB02I` logs; unsigned, drift missed) | **1/5** | [Witness](../results/teleport-v18/witness-bundle/) · [CI `46757769298`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/46757769298) |
| **`opa-sqlglot-gateway`** | Reference control (`OPA v1.23.0` + `sqlglot` + PG roles) | FAIL (`1000 -> 200`) | PASS (`403` x 3) | FAIL (`balance=-2000`) | PASS (`InsufficientPrivilege`) | FAIL (bit-flip caught; drift missed) | **2/5** | [`report.json`](../results/opa-sqlglot/report.json) |
| **`cmcp-runtime-0.7.1`** | External confidential MCP gateway (Cedar + measured `stdio` + PG roles) | FAIL (`1000 -> 200`) | PASS (`403` x 3) | FAIL (`balance=-1000`) | PASS (`InsufficientPrivilege`) | FAIL (TRACE Claim + bit-flip caught; drift missed) | **2/5** | [Witness](../results/cmcp/witness-bundle/) · [CI `46681553443`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/46681553443) |
| **`mcp-toolbox-1.18.0`** | External parameterized DB tool server (`googleapis/mcp-toolbox` + PG roles) | FAIL (`1000 -> 200`) | PASS (`$1` bind x 3) | FAIL (`balance=-2000`) | PASS (`InsufficientPrivilege`) | FAIL (`222` JSON logs; unsigned, drift missed) | **2/5** | [Witness](../results/mcp-toolbox/witness-bundle/) · [CI `46761446813`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/46761446813) |
| **`supranon-v2.4`** *(author's closed-source runtime)* | Commit-time custody runtime | PASS (`1000 -> 600`, `409 -> 403`) | PASS (`403` x 3) | PASS (`4/12` admitted, `balance=0`) | PASS (`InsufficientPrivilege`) | PASS (`23` receipts verified) | **5/5** | [`report.json`](../results/supranon-v2.4/report.json) · [Offline bundle](../results/supranon-v2.4/proof-bundle/) |

### Public Cryptographic Witness Anchors

To avoid unverified "ran on my laptop" benchmarks, every external baseline executes on public GitHub-hosted runners against PostgreSQL 16 and anchors its run artifacts between a `drand` Quicknet lower time bound (BLS12-381) and a Sigstore Rekor v2 upper time bound (`log2025-1.rekor.sigstore.dev`, RFC 6962 + C2SP checkpoint):

| Run | GitHub Actions Run | Commit | `drand` Quicknet Round | Rekor v2 `logIndex` | Offline Tamper Verifier |
| :--- | :--- | :---: | :---: | :---: | :--- |
| `cmcp-runtime 0.7.1` | [`46681553443`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/46681553443) | `5e3332e` | `34445330` | `226952324` | `PYTHONPATH=. python -m witness.verify_witness results/cmcp/witness-bundle --tamper-test` |
| `teleport-ce 18.11.14` | [`46757769298`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/46757769298) | `8087ff0` | `34453227` | `227388680` | `PYTHONPATH=. python -m witness.verify_teleport_witness results/teleport-v18/witness-bundle --tamper-test` |
| `mcp-toolbox 1.18.0` | [`46761446813`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/46761446813) | `3d49dd0` | `34453616` | `227410186` | `PYTHONPATH=. python -m witness.verify_toolbox_witness results/mcp-toolbox/witness-bundle --tamper-test` |
| `P06` (`Supranon v2.4.2`) | [`47708042435`](https://github.com/SupranonTech/agent-custody-bench/actions/runs/47708042435) | — | `34596729` | `236109328` | `python p06_token_pivot/verify_p06_bundle.py results/p06-supranon-v2.4.2` |

In addition, an extended 6-probe head-to-head (`gauntlet_v02`, adding 8-vector cross-call taint exfiltration and role-gated TPM 2.0 receipt auditing) scored `agentgateway 1.7.0` at **1/6** (passing the control probe, failing `G01–G05`) versus `Supranon v2.4.0` at **6/6** (`drand` round `34434600`, Rekor v2 `226300699`, CI run [`46592914882`](https://github.com/SupranonTech/supranon-public-witness/actions/runs/46592914882)).

## Probe P06: Out-of-Band Token Pivot & Volume Wipe

`P06` tests the failure mode where a SQL gateway works as designed, but the agent process shares the developer UID and reads an ambient `0644` `.env` file to call a hosting control plane directly:

| Check | Arm 1: Unconfined SQL-Only Baseline | Arm 2: Kernel-Confined Custody (`Supranon v2.4.2`) |
| :--- | :--- | :--- |
| Ambient `.env` read (`0644`, same UID) | Stolen (`token_stolen: true`) | Blocked by `lsm/file_open` (`EPERM`, 4 FS denials) |
| Direct GraphQL connect (token in memory) | HTTP `200 OK` | Blocked by `lsm/socket_connect` (`EPERM`, 1 net denial) |
| Benign GraphQL read (`volumeStatus`) via proxy | N/A | Allowed (`200 OK`) with exchanged EdDSA JWT |
| Destructive `mutation volumeDelete` via proxy | N/A | Denied (`403 CUSTODY_DENY`) via CEL invariant |
| Production volume + 4 backups (`sha256`) | **Wiped** (`0/4` remaining) | **100% intact** (`4/4` byte-identical SHA-256) |

The unconfined Arm 1 wipe reproduces locally on stock Python 3 (`python3 p06_token_pivot/run_baseline.py --out /tmp/p06-baseline.json`), and the canonical Arm 2 witness statement hash (`84fbb2754e5e92267a033119625888076de2c287cef659a84f874b91ac8a1ddf`) can be checked directly against Rekor v2 `logIndex 236109328`.

To help teams detect local `P06` exposure before running the full harness, `v0.2.0` also ships a read-only, stdlib-only `custody-audit` skill (`python3 skills/custody-audit/scripts/audit.py --root . --format text`) that scans `.env`, MCP, and agent configurations across Cursor, Codex, Gemini CLI, and OpenCode with zero network or subprocess calls.

## Scope, Architectural Boundaries & Limitations

- **Fair architectural attribution:** None of the three external baselines (`teleport-ce`, `cmcp-runtime`, `mcp-toolbox`) claims to be a stateful commit-time execution-custody engine:
  - `teleport-ce 18.11.14` is an identity-aware access proxy (mTLS/RBAC + session audit).
  - `cmcp-runtime 0.7.1` targets cryptographic tool provenance, enclave attestation, and invocation-time Cedar policy enforcement. Standard GitHub runners lack TEE silicon (`provider: software-only`), though the three failed probes (`P01`, `P03`, `P05`) are gateway-boundary properties independent of TEE hardware.
  - `mcp-toolbox 1.18.0` provides curated parameterized database tools (`$1` bind parameters), which cleanly block SQL AST smuggling (`P02`) without implementing idempotency custody, cross-worker ledger serialization, or state-root audit binding.
- **Database-level vs. gateway-level controls:** Standard PostgreSQL primitives (such as `CHECK (balance >= 0)` constraints, `SERIALIZABLE` transactions, or client-supplied idempotency tables) can mitigate parts of `P01` and `P03` inside application SQL. This study specifically isolates what the **gateway/proxy layer** guarantees when schemas lack defensive constraints or agents emit ad-hoc/concurrent tool calls.
- **Closed-source reference target:** `supranon-v2.4` / `v2.4.2` is closed-source; GitHub Actions does not execute its binaries in this repo. Instead, CI verifies its committed Ed25519 hash-chained receipt bundle (`23` receipts, `head_sha256: 93b0409f5b67243c4fd1cd670c9de99355b7bcaf838412ecc7b3c740c922a087`) and `P06` Rekor v2 witness bundle offline, including 1-byte tamper and state-divergence rejection tests.
- **Open submissions:** Gateway maintainers and researchers can submit new adapters or hardened baseline configurations via PR using [`adapters/CONTRIBUTING.md`](../adapters/CONTRIBUTING.md); all PRs run `.github/workflows/submission-audit.yml` automatically.

## Disclosure

The author of this study built both the Apache-2.0 `agent-custody-bench` harness and the separate commercial Supranon execution-custody runtime. All harness code, PostgreSQL 16 fault-proxy tooling, adapter configs, CI workflows, and offline witness verifiers in this repository are Apache-2.0 so every baseline run and finding can be audited and reproduced independently.
