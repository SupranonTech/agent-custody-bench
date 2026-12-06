#!/usr/bin/env python3
"""Outer P06 Public Witness Orchestrator (runs in supranon-public-witness .venv).

1. Fetches & BLS12-381-verifies live drand v2 quicknet beacon.
2. Invokes run_supranon.py under Supranon v2.4.2's bundled CPython 3.14.7 runtime.
3. Anchors canonical P06 proof digest to active Rekor v2 shard via Sigstore TUF
   and immediately verifies the Merkle inclusion proof + C2SP checkpoint offline.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
from pathlib import Path
import secrets
import shutil
import subprocess
import sys

SUPRANON_ROOT = Path(os.environ.get("SUPRANON_ROOT", str(Path.home() / "supranon-v2.4.1")))
VENDOR_DIR = Path(__file__).resolve().parent / "vendor"
if str(VENDOR_DIR) not in sys.path:
    sys.path.insert(0, str(VENDOR_DIR))

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

import drand_client
import rekor_v2


def _p256_sign_bytes(data: bytes) -> tuple[str, str, str, str]:
    priv = ec.generate_private_key(ec.SECP256R1())
    sig_der = priv.sign(data, ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(sig_der)
    nums = priv.public_key().public_numbers()
    return f"{r:064x}", f"{s:064x}", f"{nums.x:064x}", f"{nums.y:064x}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, default=Path("results/p06-supranon-v2.4.2"))
    ap.add_argument("--skip-rekor", action="store_true")
    args = ap.parse_args()

    here = Path(__file__).resolve().parent
    out_dir = args.out_dir.resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    # 1. Fetch & verify live drand quicknet round BEFORE execution
    drand_anchor = drand_client.fetch_quicknet_latest()
    drand_client.verify_quicknet_anchor(drand_anchor)
    drand_path = out_dir / "drand_anchor.json"
    drand_path.write_text(json.dumps(drand_anchor, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    nonce_hex = secrets.token_hex(16)
    authority_id = f"supranon-p06:drand-{drand_anchor['drand_round']}:nonce-{nonce_hex}"

    # 2. Execute Arm 2 inside Supranon v2.4.2's bundled Python 3.14.7 runtime
    sup_py = SUPRANON_ROOT / ".runtime" / "python" / "bin" / "python3.14"
    env = os.environ.copy()
    env["LD_LIBRARY_PATH"] = str(SUPRANON_ROOT / ".runtime" / "native")
    inner_cmd = [
        "sudo", "-n",
        "env", f"LD_LIBRARY_PATH={SUPRANON_ROOT / '.runtime' / 'native'}", f"SUPRANON_ROOT={SUPRANON_ROOT}",
        str(sup_py),
        "-I", "-B", "-S",
        str(here / "run_supranon.py"),
        "--out-dir", str(out_dir),
        "--authority-id", authority_id,
        "--drand-anchor-json", str(drand_path),
        "--cp-python", sys.executable,
    ]
    res = subprocess.run(inner_cmd, env=env)
    if res.returncode != 0:
        print(f"Inner Supranon Arm 2 exited with code {res.returncode}", file=sys.stderr)
        return res.returncode

    report = json.loads((out_dir / "report.json").read_text(encoding="utf-8"))
    statement_bytes = (out_dir / "p06_witness_statement.canonical.json").read_bytes()

    # 3. Anchor canonical P06 proof statement to live Rekor v2 shard via Sigstore TUF
    rekor_summary = {"anchored": False}
    if not args.skip_rekor:
        tuf_state = rekor_v2.fetch_sigstore_tuf_state()
        rekor_url = tuf_state["rekor_v2_url"]
        (out_dir / "sigstore_trusted_root.json").write_text(
            json.dumps(tuf_state["trusted_root"], indent=2, sort_keys=True) + "\n",
            encoding="utf-8",
        )
        sig_r, sig_s, ak_x, ak_y = _p256_sign_bytes(statement_bytes)
        rekor_entry = rekor_v2.submit_tpm_attest_to_rekor_v2(
            attest_bytes=statement_bytes,
            sig_r_hex=sig_r,
            sig_s_hex=sig_s,
            ak_x_hex=ak_x,
            ak_y_hex=ak_y,
            rekor_url=rekor_url,
        )
        (out_dir / "rekor_v2_entry.json").write_text(
            json.dumps(rekor_entry, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        verify_res = rekor_v2.verify_rekor_v2_inclusion(
            tle=rekor_entry,
            trusted_root=tuf_state["trusted_root"],
            expected_attest_bytes=statement_bytes,
            expected_sig_r_hex=sig_r,
            expected_sig_s_hex=sig_s,
            expected_ak_x_hex=ak_x,
            expected_ak_y_hex=ak_y,
        )
        witness_meta = {
            "signing_scope": "wsl2_ed25519_custody_plus_ephemeral_p256_rekor_v2_anchor",
            "statement_sha256": hashlib.sha256(statement_bytes).hexdigest(),
            "p256_pub_x_hex": ak_x,
            "p256_pub_y_hex": ak_y,
            "sig_r_hex": sig_r,
            "sig_s_hex": sig_s,
            "rekor_v2_url": rekor_url,
            "rekor_verification": verify_res,
        }
        (out_dir / "rekor_witness_meta.json").write_text(
            json.dumps(witness_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )
        rekor_summary = {
            "anchored": True,
            "rekor_v2_url": rekor_url,
            "log_index": rekor_entry.get("logIndex"),
            "inclusion_verified": True,
            "statement_sha256": witness_meta["statement_sha256"],
        }

    print(json.dumps({
        "arm": report["arm"],
        "custody_passed": report["passed"],
        "checks": report["checks"],
        "drand_round": drand_anchor["drand_round"],
        "proxy_receipt_pin": report["proxy_receipt_pin"],
        "rekor_v2": rekor_summary,
        "out_dir": str(out_dir),
    }, indent=2))
    return 0 if report["passed"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
