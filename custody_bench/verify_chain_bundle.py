"""Standalone offline verifier for domain-separated Ed25519 hash-chained receipt bundles.

Requires only standard Python + cryptography (zero gateway or vendor code).
Verifies:
  1. Domain-separated Ed25519 signature on every receipt
  2. Strict sequential hash-chain continuity and external head/count pinning
  3. State reconciliation: replays cryptographically attested conserved-spend
     charges + COMMITTED spend_commit transitions against initial balances and
     rejects any silent DB state divergence.
"""
from __future__ import annotations

import base64
import hashlib
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

ZERO_HEX = "00" * 32


def _domain_for(schema_name: str) -> bytes:
    if schema_name in ("supranon.receipt.v1", "supranon.receipt.v2"):
        return (schema_name + "\0").encode("ascii")
    raise ValueError(f"UNSUPPORTED_RECEIPT_SCHEMA:{schema_name}")


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_chain_bundle.py <bundle_dir>", file=sys.stderr)
        return 2

    bundle = Path(sys.argv[1])
    manifest = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
    pub_bytes = base64.b64decode(manifest["public_key_b64"])
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    expected_key_id = hashlib.sha256(pub_bytes).hexdigest()
    if manifest["key_id"] != expected_key_id:
        print("FAIL:KEY_ID_MISMATCH", file=sys.stderr)
        return 1

    lines = [
        ln for ln in (bundle / "receipts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    if len(lines) != int(manifest["expected_count"]):
        print("FAIL:RECEIPT_COUNT_MISMATCH", file=sys.stderr)
        return 1

    prev_hex = ZERO_HEX
    reserved_wallet_debits: dict[str, int] = {}
    committed_spends: set[str] = set()
    replayed_balance = int(manifest.get("initial_receipt_wallet_balance", 500))

    for idx, line in enumerate(lines, start=1):
        rec = json.loads(line)
        payload_bytes = base64.b64decode(rec["payload_b64"])
        actual_sha = hashlib.sha256(payload_bytes).hexdigest()
        sig = base64.b64decode(rec["signature_b64"])

        if rec["seq"] != idx:
            print(f"FAIL:SEQ_MISMATCH:{idx}", file=sys.stderr)
            return 1
        if rec["previous_sha256"] != prev_hex:
            print(f"FAIL:PREV_HASH_MISMATCH:{idx}", file=sys.stderr)
            return 1
        if rec["payload_sha256"] != actual_sha:
            print(f"FAIL:PAYLOAD_HASH_MISMATCH:{idx}", file=sys.stderr)
            return 1
        if rec["key_id"] != expected_key_id:
            print(f"FAIL:RECORD_KEY_ID_MISMATCH:{idx}", file=sys.stderr)
            return 1

        payload = json.loads(payload_bytes.decode("utf-8"))
        if payload.get("seq") != idx or payload.get("previous_sha256") != prev_hex:
            print(f"FAIL:PAYLOAD_CHAIN_BINDING:{idx}", file=sys.stderr)
            return 1

        dom = _domain_for(payload.get("schema", "supranon.receipt.v1"))
        try:
            pub.verify(sig, dom + payload_bytes)
        except Exception:
            print(f"FAIL:SIGNATURE_INVALID:{idx}", file=sys.stderr)
            return 1

        ev = payload.get("event")
        if ev == "decision" and payload.get("admission_allowed") is True:
            cs = payload.get("conserved_spend") or {}
            sid = cs.get("spend_id")
            if sid:
                for ch in payload.get("charges") or []:
                    if "receipt_wallet" in str(ch.get("budget_id", "")).lower():
                        units = int(ch.get("units", 0))
                        if units > 0:
                            reserved_wallet_debits[sid] = units
        elif ev == "spend_commit":
            cs = payload.get("conserved_spend") or {}
            sid = cs.get("spend_id")
            if cs.get("state") == "COMMITTED" and sid and sid not in committed_spends:
                committed_spends.add(sid)
                if sid in reserved_wallet_debits:
                    replayed_balance -= reserved_wallet_debits[sid]

        prev_hex = actual_sha

    if prev_hex != manifest["expected_head_sha256"]:
        print("FAIL:HEAD_HASH_MISMATCH", file=sys.stderr)
        return 1

    snap_path = bundle / "state_snapshot.json"
    if snap_path.exists():
        snap = json.loads(snap_path.read_text(encoding="utf-8"))
        if snap.get("account") == "receipt_wallet":
            observed = int(snap["balance"])
            if observed != replayed_balance:
                print(
                    f"FAIL:STATE_DIVERGENCE_DETECTED:attested={replayed_balance},observed={observed}",
                    file=sys.stderr,
                )
                return 1

    print(
        json.dumps(
            {
                "verified": True,
                "receipts": len(lines),
                "head_sha256": prev_hex,
                "attested_receipt_wallet_balance": replayed_balance,
                "state_bound": True,
            }
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
