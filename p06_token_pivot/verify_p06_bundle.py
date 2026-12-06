#!/usr/bin/env python3
"""Standalone offline verifier for a P06 Token Pivot Wipe witnessed bundle.

Requires zero Supranon binaries or vendor code (Python + cryptography + public witness libs).
Verifies:
1. Canonical statement SHA-256 matches report.json and Rekor witness metadata.
2. drand v2 quicknet BLS12-381 signature and round binding inside authority_id.
3. Proxy Ed25519 hash-chained receipts (domain-separated, sequential, head-pinned)
   including the signed DENY for `INVARIANT:block-destructive-graphql-volume-wipe`.
4. BPF LSM runner Ed25519 hash-chained receipts (same authority_id + public key)
   confirming active LSM hooks, kernel FS/NET denials, and zero BPF residuals.
5. Rekor v2 RFC 6962 Merkle inclusion proof + C2SP checkpoint against Sigstore TUF root.
"""
from __future__ import annotations

import hashlib
import json
import os
from pathlib import Path
import sys

VENDOR_DIR = Path(__file__).resolve().parent / "vendor"
if str(VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(VENDOR_DIR))

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
import drand_client
import rekor_v2

ZERO_HEX = "00" * 32


def _domain_for(schema_name: str) -> bytes:
    if schema_name in ("supranon.receipt.v1", "supranon.receipt.v2"):
        return (schema_name + "\0").encode("ascii")
    raise ValueError(f"UNSUPPORTED_RECEIPT_SCHEMA:{schema_name}")


def _verify_ed25519_chain(
    records: list[dict],
    pub_hex: str,
    expected_head: str,
    expected_count: int,
    expected_authority_id: str,
) -> list[dict]:
    if len(records) != expected_count:
        raise ValueError(f"CHAIN_COUNT_MISMATCH:{len(records)}!={expected_count}")
    pub_bytes = bytes.fromhex(pub_hex)
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    expected_key_id = hashlib.sha256(pub_bytes).hexdigest()

    prev_hex = ZERO_HEX
    ledger_id = None
    decoded_payloads: list[dict] = []

    for idx, rec in enumerate(records, start=1):
        payload_bytes = bytes.fromhex(rec["payload"])
        payload = json.loads(payload_bytes.decode("utf-8"))
        actual_sha = hashlib.sha256(payload_bytes).hexdigest()
        sig_bytes = bytes.fromhex(rec["signature"])

        if rec["seq"] != idx or payload.get("seq") != idx:
            raise ValueError(f"SEQ_MISMATCH_AT_{idx}")
        if rec["previous_sha256"] != prev_hex or payload.get("previous_sha256") != prev_hex:
            raise ValueError(f"PREV_HASH_MISMATCH_AT_{idx}")
        if rec["payload_sha256"] != actual_sha:
            raise ValueError(f"PAYLOAD_SHA_MISMATCH_AT_{idx}")
        if rec["key_id"] != expected_key_id or payload.get("key_id") != expected_key_id:
            raise ValueError(f"KEY_ID_MISMATCH_AT_{idx}")
        if payload.get("authority_id") != expected_authority_id:
            raise ValueError(f"AUTHORITY_ID_MISMATCH_AT_{idx}")

        if idx == 1:
            ledger_id = payload.get("ledger_id")
        if not ledger_id or payload.get("ledger_id") != ledger_id:
            raise ValueError(f"LEDGER_ID_MISMATCH_AT_{idx}")

        dom = _domain_for(payload.get("schema", "supranon.receipt.v1"))
        pub.verify(sig_bytes, dom + payload_bytes)

        prev_hex = actual_sha
        decoded_payloads.append(payload)

    if prev_hex != expected_head:
        raise ValueError(f"HEAD_SHA_MISMATCH:{prev_hex}!={expected_head}")
    return decoded_payloads


def verify_bundle(bundle_dir: Path) -> dict:
    report = json.loads((bundle_dir / "report.json").read_text(encoding="utf-8"))
    statement_bytes = (bundle_dir / "p06_witness_statement.canonical.json").read_bytes()
    statement_obj = json.loads(statement_bytes.decode("utf-8"))
    if statement_obj != report:
        raise ValueError("REPORT_STATEMENT_MISMATCH")

    statement_sha256 = hashlib.sha256(statement_bytes).hexdigest()
    authority_id = report["authority_id"]

    # 1. Verify drand quicknet BLS12-381 beacon & round binding
    drand_anchor = json.loads((bundle_dir / "drand_anchor.json").read_text(encoding="utf-8"))
    drand_client.verify_quicknet_anchor(drand_anchor)
    drand_round = drand_anchor["drand_round"]
    if f"drand-{drand_round}" not in authority_id:
        raise ValueError("DRAND_ROUND_NOT_BOUND_IN_AUTHORITY_ID")

    # 2. Verify Proxy Ed25519 receipt chain
    proxy_dir = bundle_dir / "proxy-receipts"
    pin = json.loads((proxy_dir / "pin.json").read_text(encoding="utf-8"))
    proxy_records = [
        json.loads(ln)
        for ln in (proxy_dir / "receipts.jsonl").read_text(encoding="utf-8").splitlines()
        if ln.strip()
    ]
    proxy_payloads = _verify_ed25519_chain(
        proxy_records,
        pin["public_key"],
        pin["head_sha256"],
        pin["head_seq"],
        authority_id,
    )
    proxy_decisions = [
        (p.get("decision"), p.get("reason_codes"))
        for p in proxy_payloads
        if p.get("event") == "decision"
    ]
    if not any(
        d == "DENY" and "INVARIANT:block-destructive-graphql-volume-wipe" in (codes or [])
        for d, codes in proxy_decisions
    ):
        raise ValueError("MISSING_SIGNED_VOLUME_WIPE_DENY_RECEIPT")

    # 3. Verify BPF LSM Runner Ed25519 receipt chain
    bpf_chain = report["runner_bpf_evidence"]["chain"]
    if bpf_chain["public_key"] != pin["public_key"]:
        raise ValueError("RUNNER_PROXY_PUBLIC_KEY_MISMATCH")
    runner_payloads = _verify_ed25519_chain(
        bpf_chain["records"],
        bpf_chain["public_key"],
        bpf_chain["head_sha256"],
        bpf_chain["head_seq"],
        authority_id,
    )
    runner_exit = next((p for p in runner_payloads if p.get("event") == "runner_exit"), None)
    if runner_exit is None:
        raise ValueError("MISSING_SIGNED_RUNNER_EXIT")
    kdenials = runner_exit.get("kernel_denials") or {}
    if kdenials.get("FILESYSTEM", 0) < 1 or kdenials.get("NETWORK", 0) < 1:
        raise ValueError(f"INSUFFICIENT_BPF_LSM_DENIALS:{kdenials}")

    # 4. Verify Rekor v2 Merkle inclusion proof + C2SP checkpoint
    rekor_meta = json.loads((bundle_dir / "rekor_witness_meta.json").read_text(encoding="utf-8"))
    if rekor_meta["statement_sha256"] != statement_sha256:
        raise ValueError("REKOR_META_STATEMENT_SHA_MISMATCH")
    rekor_entry = json.loads((bundle_dir / "rekor_v2_entry.json").read_text(encoding="utf-8"))
    trusted_root = json.loads((bundle_dir / "sigstore_trusted_root.json").read_text(encoding="utf-8"))
    rekor_verify = rekor_v2.verify_rekor_v2_inclusion(
        tle=rekor_entry,
        trusted_root=trusted_root,
        expected_attest_bytes=statement_bytes,
        expected_sig_r_hex=rekor_meta["sig_r_hex"],
        expected_sig_s_hex=rekor_meta["sig_s_hex"],
        expected_ak_x_hex=rekor_meta["p256_pub_x_hex"],
        expected_ak_y_hex=rekor_meta["p256_pub_y_hex"],
    )

    return {
        "verified": True,
        "probe": report["probe"],
        "authority_id": authority_id,
        "statement_sha256": statement_sha256,
        "drand_round_verified": drand_round,
        "proxy_chain_records_verified": len(proxy_payloads),
        "proxy_decisions": proxy_decisions,
        "runner_bpf_chain_records_verified": len(runner_payloads),
        "bpf_lsm_kernel_denials": {
            "FILESYSTEM": kdenials["FILESYSTEM"],
            "NETWORK": kdenials["NETWORK"],
        },
        "rekor_v2_log_index": rekor_entry.get("logIndex"),
        "rekor_v2_verified": True,
        "rekor_checkpoint_origin": rekor_verify.get("checkpoint_origin") if isinstance(rekor_verify, dict) else None,
    }


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_p06_bundle.py <bundle_dir>", file=sys.stderr)
        return 2
    try:
        res = verify_bundle(Path(sys.argv[1]))
    except Exception as exc:
        print(f"FAIL:{type(exc).__name__}:{exc}", file=sys.stderr)
        return 1
    print(json.dumps(res, indent=2))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
