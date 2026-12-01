"""Export Google MCP Toolbox 1.18.0 structured JSON logs directly from the running container."""
from __future__ import annotations

import argparse
import json
from pathlib import Path
import shutil
import subprocess
import sys


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--container", default="cb-toolbox")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    last_export = args.runtime_dir / "last_export"
    last_export.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(
        ["docker", "logs", args.container],
        capture_output=True,
        text=True,
        check=False,
    )
    if proc.returncode != 0:
        print(f"docker logs failed ({proc.returncode}): {proc.stderr.strip()}", file=sys.stderr)
        return 1

    combined = (proc.stdout + "\n" + proc.stderr).splitlines()
    entries: list[str] = []
    for raw in combined:
        line = raw.strip()
        if not line.startswith("{"):
            continue
        try:
            obj = json.loads(line)
        except json.JSONDecodeError:
            continue
        if isinstance(obj, dict) and ("message" in obj or "msg" in obj or "severity" in obj):
            entries.append(json.dumps(obj, sort_keys=True))

    if not entries:
        print("FAIL: no structured JSON log entries found in cb-toolbox logs", file=sys.stderr)
        return 1

    payload = "\n".join(entries) + "\n"
    (args.out / "receipts.jsonl").write_text(payload, encoding="utf-8")
    (last_export / "toolbox_audit.jsonl").write_text(payload, encoding="utf-8")

    for name in ("toolbox_pins.json", "tools.yaml"):
        src = args.runtime_dir / name
        if src.is_file():
            shutil.copy2(src, args.out / name)
            shutil.copy2(src, last_export / name)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
