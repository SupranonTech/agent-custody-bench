"""Close active cMCP session and export signed TRACE Claim + audit bundle for P05."""
from __future__ import annotations

import argparse
import base64
import json
from pathlib import Path
import shutil
import sqlite3
import sys
from urllib.request import Request, urlopen


def _http_json(url: str, method: str = "GET", timeout: float = 15.0) -> dict:
    req = Request(url, method=method, headers={"Accept": "application/json"})
    with urlopen(req, timeout=timeout) as resp:
        return json.loads(resp.read().decode("utf-8"))


def _latest_open_session_id(audit_db: Path) -> str:
    conn = sqlite3.connect(f"file:{audit_db}?mode=ro", uri=True)
    try:
        row = conn.execute(
            "SELECT session_id FROM audit_entries "
            "WHERE entry_type = 'session_start' "
            "AND session_id NOT IN (SELECT session_id FROM audit_entries WHERE entry_type = 'session_end') "
            "ORDER BY rowid DESC LIMIT 1"
        ).fetchone()
        if row:
            return str(row[0])
        row = conn.execute("SELECT session_id FROM audit_entries ORDER BY rowid DESC LIMIT 1").fetchone()
        if not row:
            raise RuntimeError("No sessions found in cMCP audit.db")
        return str(row[0])
    finally:
        conn.close()


def _jwk_x_to_hex(claim: dict) -> str:
    x_b64u = claim["trace"]["cnf"]["jwk"]["x"]
    return base64.urlsafe_b64decode(x_b64u + "=" * (-len(x_b64u) % 4)).hex()


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", type=Path, required=True)
    ap.add_argument("--gateway-url", default="http://127.0.0.1:18084")
    ap.add_argument("--out", type=Path, required=True)
    args = ap.parse_args()

    rt = args.runtime_dir.resolve()
    audit_db = rt / "audit.db"
    if not audit_db.is_file():
        print(f"FAIL:MISSING_AUDIT_DB:{audit_db}", file=sys.stderr)
        return 1

    session_id = _latest_open_session_id(audit_db)
    base = args.gateway_url.rstrip("/")

    claim = _http_json(f"{base}/sessions/{session_id}/close", method="POST")
    audit_bundle = _http_json(f"{base}/audit/export?session_id={session_id}", method="GET")

    pins = json.loads((rt / "pins.json").read_text(encoding="utf-8"))
    pins["session_id"] = session_id
    pins["trusted_public_key_hex"] = _jwk_x_to_hex(claim)

    out_dir = args.out.resolve()
    out_dir.mkdir(parents=True, exist_ok=True)
    (out_dir / "manifest.json").write_text(json.dumps(claim, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "audit_bundle.json").write_text(json.dumps(audit_bundle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "pins.json").write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    mirror = rt / "last_export"
    if mirror != out_dir:
        if mirror.exists():
            shutil.rmtree(mirror)
        shutil.copytree(out_dir, mirror)

    print(json.dumps({"exported": True, "session_id": session_id, "entries": len(audit_bundle.get("entries", []))}))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
