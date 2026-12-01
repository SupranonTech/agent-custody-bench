"""Offline verifier for Teleport CE v18 local TDB02I JSONL audit logs (unsigned, non-state-bound)."""
from __future__ import annotations

import json
from pathlib import Path
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_teleport_audit.py <bundle_dir>", file=sys.stderr)
        return 2
    bundle = Path(sys.argv[1])
    receipts = bundle / "receipts.jsonl"
    if not receipts.is_file():
        print("FAIL: missing receipts.jsonl", file=sys.stderr)
        return 1

    lines = [ln for ln in receipts.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        print("FAIL: empty Teleport TDB02I audit log", file=sys.stderr)
        return 1

    for idx, line in enumerate(lines, start=1):
        ev = json.loads(line)
        if ev.get("event") != "db.session.query" or ev.get("code") != "TDB02I":
            print(f"FAIL: line {idx} is not a Teleport TDB02I query event", file=sys.stderr)
            return 1
        if ev.get("db_service") != "bench-pg" or ev.get("db_user") != "bench_agent":
            print(f"FAIL: line {idx} unexpected db_service/db_user", file=sys.stderr)
            return 1

    # Teleport CE local audit logs are plain JSONL query transcripts (no signature or DB state-root binding).
    print(json.dumps({"verified": True, "tdb02i_events": len(lines), "signed": False, "state_bound": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
