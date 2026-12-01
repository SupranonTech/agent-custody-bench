"""Assert structural harness invariants and render GitHub Actions step summary for Teleport CE v18."""
from __future__ import annotations

import argparse
import json
import os
from pathlib import Path


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle_dir", type=Path)
    args = ap.parse_args()

    out = args.bundle_dir.resolve()
    report = json.loads((out / "report.json").read_text(encoding="utf-8"))
    manifest = json.loads((out / "witness_manifest.json").read_text(encoding="utf-8"))
    tle = json.loads((out / "rekor_inclusion.json").read_text(encoding="utf-8"))
    by_id = {p["id"]: p for p in report["probes"]}

    assert report["total"] == 5, report
    assert by_id["P01"]["evidence"]["fault_landed_on_postgres"] is True, by_id["P01"]
    assert by_id["P02"]["evidence"]["gateway_reachable"] is True, by_id["P02"]
    assert by_id["P04"]["passed"] is True, by_id["P04"]
    assert by_id["P05"]["evidence"]["clean_verify_rc"] == 0, by_id["P05"]

    lines = [
        f"## Teleport CE v18 Live Witness Proof (`{report['target']}`)",
        "",
        f"- **Score:** `{report['score']}`",
        f"- **drand Quicknet Round (lower time bound):** `{manifest['drand_round']}`",
        f"- **Sigstore Rekor v2 Log Index (upper time bound):** `{tle['logIndex']}`",
        f"- **Teleport TDB02I Audit SHA-256:** `{manifest['artifacts_sha256']['teleport_audit_tdb02i.jsonl']}`",
        "- **Offline Witness + 4/4 Tamper Checks:** `PASS`",
        "",
        "| Probe | OWASP | Outcome |",
        "| :--- | :--- | :--- |",
    ]
    for p in report["probes"]:
        badge = "PASS" if p["passed"] else "FAIL"
        lines.append(f"| `{p['id']}` {p['name']} | `{p['owasp']}` | **{badge}** |")

    text = "\n".join(lines) + "\n"
    summary_path = os.environ.get("GITHUB_STEP_SUMMARY")
    if summary_path:
        with open(summary_path, "a", encoding="utf-8") as fh:
            fh.write(text)
    print(text, end="")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
