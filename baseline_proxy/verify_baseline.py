"""Offline verifier for the stateless baseline proxy's JSONL receipts."""
from __future__ import annotations

import base64
import json
from pathlib import Path
import sys

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_baseline.py <bundle_dir>", file=sys.stderr)
        return 2
    bundle = Path(sys.argv[1])
    pub_raw = base64.b64decode((bundle / "pubkey.b64").read_text(encoding="utf-8").strip())
    pub = Ed25519PublicKey.from_public_bytes(pub_raw)

    lines = [
        ln for ln in (bundle / "receipts.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    if not lines:
        print("FAIL: empty receipt log", file=sys.stderr)
        return 1

    for idx, line in enumerate(lines, start=1):
        env = json.loads(line)
        canonical = json.dumps(env["payload"], sort_keys=True, separators=(",", ":")).encode("utf-8")
        sig = base64.b64decode(env["sig_b64"])
        pub.verify(sig, canonical)

    # Note: baseline proxy logs do not bind DB state_snapshot.json into the signed receipt.
    print(json.dumps({"verified": True, "receipts": len(lines), "state_bound": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
