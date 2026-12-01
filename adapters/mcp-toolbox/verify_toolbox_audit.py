"""Offline verifier for Google MCP Toolbox 1.18.0 structured JSON logs (unsigned, non-state-bound)."""
from __future__ import annotations

import json
from pathlib import Path
import sys


def main() -> int:
    if len(sys.argv) != 2:
        print("usage: verify_toolbox_audit.py <bundle_dir>", file=sys.stderr)
        return 2
    bundle = Path(sys.argv[1])
    receipts = bundle / "receipts.jsonl"
    if not receipts.is_file():
        print("FAIL: missing receipts.jsonl", file=sys.stderr)
        return 1

    lines = [ln for ln in receipts.read_text(encoding="utf-8").splitlines() if ln.strip()]
    if not lines:
        print("FAIL: empty Toolbox JSON log", file=sys.stderr)
        return 1

    for idx, line in enumerate(lines, start=1):
        ev = json.loads(line)
        if not isinstance(ev, dict) or not any(k in ev for k in ("message", "msg", "severity")):
            print(f"FAIL: line {idx} is not a structured Toolbox JSON log entry", file=sys.stderr)
            return 1

    # Toolbox structured JSON logs / OTel spans are neither signed nor bound to PostgreSQL state snapshots.
    print(json.dumps({"verified": True, "log_entries": len(lines), "signed": False, "state_bound": False}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
