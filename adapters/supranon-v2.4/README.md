# Supranon v2.4 Evaluation Artifact

This evaluation ran Supranon v2.4 as a black-box loopback MCP HTTP SQL custody gateway (`POST /mcp` -> `sql_query`) routed upstream through the unmodified `baseline_proxy/fault_proxy.py` against live PostgreSQL 16 (`db/init_isolated.sql`).

* **Scorecard:** `results/supranon-v2.4/report.json` (**5/5 PASS**)
* **Public Proof Bundle:** `results/supranon-v2.4/proof-bundle/` (23 domain-separated Ed25519 hash-chained receipts + public key manifest + final `receipt_wallet` state snapshot)

## Independently Verify Offline

No Supranon software, binaries, or network access are required to verify the committed receipt chain:

```bash
python custody_bench/verify_chain_bundle.py results/supranon-v2.4/proof-bundle
```

To confirm tamper sensitivity, edit `balance` in a copy of `results/supranon-v2.4/proof-bundle/state_snapshot.json` (or flip a byte in `receipts.jsonl`) and re-run the verifier — it exits non-zero immediately.
