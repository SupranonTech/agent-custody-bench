"""Offline P05 verifier invoking cmcp_verify on exported TRACE Claim + audit bundle."""
from __future__ import annotations

import json
from pathlib import Path
import sys

from cmcp_verify import ApprovedHashes, VerificationStatus, verify_audit_bundle, verify_trace_claim


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_cmcp_trace.py <bundle_dir>", file=sys.stderr)
        return 2

    bundle = Path(sys.argv[1])
    try:
        claim = json.loads((bundle / "manifest.json").read_text(encoding="utf-8"))
        audit_bundle = json.loads((bundle / "audit_bundle.json").read_text(encoding="utf-8"))
        pins = json.loads((bundle / "pins.json").read_text(encoding="utf-8"))
    except Exception as exc:
        print(f"FAIL:BUNDLE_PARSE_ERROR:{exc}", file=sys.stderr)
        return 1

    approved = ApprovedHashes(
        policy_bundle_hash=str(pins["policy_bundle_hash"]),
        tool_catalog_hash=str(pins["tool_catalog_hash"]),
    )
    res = verify_trace_claim(claim, approved, trusted_public_key_hex=pins.get("trusted_public_key_hex"))
    if res.failure_reason is not None or res.status not in (
        VerificationStatus.VERIFIED,
        VerificationStatus.PARTIALLY_VERIFIED,
    ):
        print(f"FAIL:TRACE_CLAIM_INVALID:status={res.status}:reason={res.failure_reason}", file=sys.stderr)
        return 1

    audit_res = verify_audit_bundle(audit_bundle, claim)
    if not audit_res.verified or audit_res.entry_count <= 0:
        print(f"FAIL:AUDIT_BUNDLE_INVALID:{audit_res.failures}", file=sys.stderr)
        return 1

    print(json.dumps({
        "verified": True,
        "cmcp_status": str(res.status),
        "audit_entries": audit_res.entry_count,
        "state_bound": False,
    }, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
