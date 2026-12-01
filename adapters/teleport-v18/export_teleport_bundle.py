"""Export Teleport CE v18 TDB02I (db.session.query) audit events directly via docker cp."""
from __future__ import annotations

import argparse
import io
import json
from pathlib import Path
import shutil
import subprocess
import sys
import tarfile


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", type=Path, required=True)
    ap.add_argument("--out", type=Path, required=True)
    ap.add_argument("--container", default="cb-teleport")
    args = ap.parse_args()

    args.out.mkdir(parents=True, exist_ok=True)
    last_export = args.runtime_dir / "last_export"
    last_export.mkdir(parents=True, exist_ok=True)

    proc = subprocess.run(
        ["docker", "cp", f"{args.container}:/var/lib/teleport/log", "-"],
        capture_output=True,
        check=False,
    )
    if proc.returncode != 0:
        err = proc.stderr.decode("utf-8", errors="replace").strip()
        print(f"docker cp failed ({proc.returncode}): {err}", file=sys.stderr)
        return 1

    events: list[str] = []
    with tarfile.open(fileobj=io.BytesIO(proc.stdout), mode="r:*") as tf:
        for member in sorted(tf.getmembers(), key=lambda m: m.name):
            if not member.isfile() or not member.name.endswith((".log", ".jsonl")):
                continue
            fh = tf.extractfile(member)
            if fh is None:
                continue
            for raw_line in fh:
                line = raw_line.decode("utf-8", errors="replace").strip()
                if not line or '"db.session.query"' not in line:
                    continue
                try:
                    ev = json.loads(line)
                except json.JSONDecodeError:
                    continue
                if ev.get("event") == "db.session.query" and ev.get("code") == "TDB02I":
                    events.append(line)

    if not events:
        print("FAIL: no Teleport TDB02I db.session.query events found in /var/lib/teleport/log", file=sys.stderr)
        return 1

    payload = "\n".join(events) + "\n"
    (args.out / "receipts.jsonl").write_text(payload, encoding="utf-8")
    (last_export / "teleport_audit_tdb02i.jsonl").write_text(payload, encoding="utf-8")

    pins_src = args.runtime_dir / "teleport_pins.json"
    if pins_src.is_file():
        shutil.copy2(pins_src, args.out / "teleport_pins.json")
        shutil.copy2(pins_src, last_export / "teleport_pins.json")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
