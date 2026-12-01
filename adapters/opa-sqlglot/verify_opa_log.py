"""Offline Ed25519 signature verifier for OPA decision logs."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_opa_log.py <bundle_dir>", file=sys.stderr)
        return 2

    bundle = Path(sys.argv[1])
    pub_bytes = base64.b64decode((bundle / "pubkey.b64").read_text(encoding="utf-8").strip())
    pub = Ed25519PublicKey.from_public_bytes(pub_bytes)
    lines = [
        ln for ln in (bundle / "receipts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    if not lines:
        print("FAIL:EMPTY_DECISION_LOG", file=sys.stderr)
        return 1

    for idx, line in enumerate(lines, start=1):
        rec = json.loads(line)
        payload = base64.b64decode(rec["payload_b64"])
        sig = base64.b64decode(rec["signature_b64"])
        try:
            pub.verify(sig, payload)
        except Exception:
            print(f"FAIL:SIGNATURE_INVALID:{idx}", file=sys.stderr)
            return 1

    print(json.dumps({"verified": True, "decisions": len(lines)}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
