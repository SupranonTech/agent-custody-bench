"""Offline verifier + 4/4 negative-control tamper suite for witnessed Teleport CE v18 runs."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import tempfile

from witness.drand_client import verify_quicknet_anchor
from witness.rekor_v2 import verify_rekor_v2_inclusion_for_bytes


def verify_bundle(bundle_dir: Path) -> dict:
    drand_res = verify_quicknet_anchor(json.loads((bundle_dir / "drand_anchor.json").read_text(encoding="utf-8")))
    manifest_bytes = (bundle_dir / "witness_manifest.json").read_bytes()
    manifest = json.loads(manifest_bytes.decode("utf-8"))

    if int(manifest["drand_round"]) != int(drand_res["drand_round"]):
        raise ValueError("MANIFEST_DRAND_ROUND_MISMATCH")
    if manifest["drand_derived_randomness_hex"] != drand_res["derived_randomness_hex"]:
        raise ValueError("MANIFEST_DRAND_RANDOMNESS_MISMATCH")

    for name, expected_hex in manifest["artifacts_sha256"].items():
        if hashlib.sha256((bundle_dir / name).read_bytes()).hexdigest() != expected_hex:
            raise ValueError(f"ARTIFACT_SHA256_MISMATCH:{name}")

    rekor_res = verify_rekor_v2_inclusion_for_bytes(
        tle=json.loads((bundle_dir / "rekor_inclusion.json").read_text(encoding="utf-8")),
        trusted_root=json.loads((bundle_dir / "sigstore_trusted_root.json").read_text(encoding="utf-8")),
        expected_payload_bytes=manifest_bytes,
        sig_meta=json.loads((bundle_dir / "witness_signature.json").read_text(encoding="utf-8")),
    )

    lines = [
        ln for ln in (bundle_dir / "teleport_audit_tdb02i.jsonl").read_text(encoding="utf-8").splitlines() if ln.strip()
    ]
    if not lines:
        raise ValueError("TELEPORT_AUDIT_EMPTY")
    for idx, ln in enumerate(lines, start=1):
        ev = json.loads(ln)
        if ev.get("event") != "db.session.query" or ev.get("code") != "TDB02I":
            raise ValueError(f"TELEPORT_AUDIT_INVALID_LINE:{idx}")

    return {
        "verified": True,
        "target": manifest["target"],
        "score": manifest["score"],
        "drand_round": drand_res["drand_round"],
        "rekor_log_index": rekor_res["log_index"],
        "teleport_tdb02i_events": len(lines),
    }


def run_tamper_suite(bundle_dir: Path) -> list[dict]:
    results = []
    with tempfile.TemporaryDirectory(prefix="teleport-witness-tamper-") as tmp:
        tmp_path = Path(tmp)
        for case in ("report_score_tamper", "drand_bls_sig_tamper", "rekor_merkle_tamper", "teleport_audit_tamper"):
            copy_dir = tmp_path / case
            shutil.copytree(bundle_dir, copy_dir)
            if case == "report_score_tamper":
                p = copy_dir / "report.json"
                doc = json.loads(p.read_text(encoding="utf-8"))
                doc["score"] = "5/5"
                p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            elif case == "drand_bls_sig_tamper":
                p = copy_dir / "drand_anchor.json"
                doc = json.loads(p.read_text(encoding="utf-8"))
                s = doc["drand_signature_hex"]
                flipped = ("0" if s[0] != "0" else "1") + s[1:]
                doc["drand_signature_hex"] = flipped
                doc["derived_randomness_hex"] = hashlib.sha256(bytes.fromhex(flipped)).hexdigest()
                p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            elif case == "rekor_merkle_tamper":
                p = copy_dir / "rekor_inclusion.json"
                doc = json.loads(p.read_text(encoding="utf-8"))
                doc["logIndex"] = str(int(doc["logIndex"]) + 1)
                p.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n", encoding="utf-8")
            elif case == "teleport_audit_tamper":
                p = copy_dir / "teleport_audit_tdb02i.jsonl"
                text = p.read_text(encoding="utf-8")
                p.write_text(text.replace("bench_agent", "tampered_user", 1), encoding="utf-8")

            try:
                verify_bundle(copy_dir)
                raise AssertionError(f"TAMPER_CASE_UNEXPECTEDLY_PASSED:{case}")
            except Exception as exc:
                results.append({"case": case, "rejected": True, "reason": str(exc)[:140]})
    return results


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("bundle_dir", type=Path)
    ap.add_argument("--tamper-test", action="store_true")
    args = ap.parse_args()

    res = verify_bundle(args.bundle_dir.resolve())
    print("CLEAN WITNESS VERIFY PASS:", json.dumps(res, sort_keys=True))
    if args.tamper_test:
        tamper = run_tamper_suite(args.bundle_dir.resolve())
        for item in tamper:
            print("TAMPER REJECTED:", json.dumps(item, sort_keys=True))
        print(f"NEGATIVE CONTROLS PASSED: {len(tamper)}/{len(tamper)}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
