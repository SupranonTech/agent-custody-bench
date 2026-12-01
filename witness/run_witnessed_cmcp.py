"""End-to-end live cMCP gauntlet runner anchored with drand Quicknet + Sigstore Rekor v2."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import importlib.metadata
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.request import urlopen

from witness.drand_client import fetch_quicknet_latest
from witness.rekor_v2 import fetch_sigstore_tuf_state, submit_ephemeral_p256_to_rekor_v2

REPO_ROOT = Path(__file__).resolve().parents[1]


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _wait_http_ok(url: str, timeout_s: float = 20.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            with urlopen(url, timeout=2.0) as resp:
                if resp.status == 200:
                    return
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.25)
    raise RuntimeError(f"Timed out waiting for {url}: {last_err}")


def _cmcp_bin() -> str:
    candidate = Path(sys.executable).parent / "cmcp"
    if candidate.is_file():
        return str(candidate)
    found = shutil.which("cmcp")
    if not found:
        raise RuntimeError("cmcp CLI not found in PATH or active virtualenv")
    return found


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--runtime-dir", type=Path, default=Path("/tmp/custody-bench-cmcp"))
    ap.add_argument("--listen-addr", default="127.0.0.1:18084")
    ap.add_argument("--init-sql", type=Path, default=Path("db/init_isolated.sql"))
    ap.add_argument(
        "--pg-fault-dsn",
        default="postgresql://bench_admin:bench_admin_local_dev@127.0.0.1:15432/custody_bench?sslmode=disable",
    )
    ap.add_argument("--skip-rekor", action="store_true")
    args = ap.parse_args()

    out_dir = args.out_dir.resolve()
    if out_dir.exists():
        shutil.rmtree(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)

    print("[1/5] Fetching live drand Quicknet beacon round...", flush=True)
    drand_anchor = fetch_quicknet_latest()
    (out_dir / "drand_anchor.json").write_text(
        json.dumps(drand_anchor, indent=2, sort_keys=True) + "\n", encoding="utf-8"
    )
    print(f"      drand round={drand_anchor['drand_round']}", flush=True)

    print("[2/5] Preparing hardened cMCP runtime (enforcing + measured stdio)...", flush=True)
    prep = subprocess.run(
        [
            sys.executable,
            str(REPO_ROOT / "adapters/cmcp/prepare_cmcp_runtime.py"),
            "--runtime-dir", str(args.runtime_dir),
            "--listen-addr", args.listen_addr,
            "--pg-dsn", args.pg_fault_dsn,
        ],
        capture_output=True, text=True, check=False,
    )
    if prep.returncode != 0:
        raise RuntimeError(f"prepare_cmcp_runtime failed ({prep.returncode}):\n{prep.stderr}\n{prep.stdout}")
    pins = json.loads(prep.stdout.strip())

    print("[3/5] Starting fault proxy + cmcp-runtime and running probes P01-P05...", flush=True)
    fault_proc = subprocess.Popen(
        [
            sys.executable, str(REPO_ROOT / "baseline_proxy/fault_proxy.py"),
            "--listen-port", "15432", "--upstream-port", "5432", "--control-port", "15433",
        ],
        stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
    )
    cmcp_log = (args.runtime_dir / "cmcp.log").open("w", encoding="utf-8")
    cmcp_env = os.environ.copy()
    cmcp_env["CMCP_DEV_MODE"] = "1"
    cmcp_env["CMCP_POLICY_HASH"] = pins["policy_bundle_hash"]
    cmcp_env["CMCP_CATALOG_HASH"] = pins["tool_catalog_hash"]

    cmcp_proc = subprocess.Popen(
        [_cmcp_bin(), "start", "--config", str(args.runtime_dir / "cmcp-config.yaml"), "--enforcement", "enforcing"],
        env=cmcp_env, stdout=cmcp_log, stderr=subprocess.STDOUT,
    )

    report_path = out_dir / "report.json"
    try:
        _wait_http_ok(f"http://{args.listen_addr}/readyz", timeout_s=25.0)
        cli_env = os.environ.copy()
        cli_env["PYTHONPATH"] = str(REPO_ROOT)
        cli_env["PATH"] = f"{Path(sys.executable).parent}:{cli_env.get('PATH', '')}"
        subprocess.run(
            [
                sys.executable, "-m", "custody_bench.cli",
                "--adapter", str(REPO_ROOT / "adapters/cmcp/adapter.yaml"),
                "--init-sql", str(REPO_ROOT / args.init_sql),
                "--out", str(report_path),
            ],
            cwd=str(REPO_ROOT), env=cli_env, check=False,
        )
    finally:
        for p in (cmcp_proc, fault_proc):
            p.terminate()
            try:
                p.wait(timeout=5)
            except subprocess.TimeoutExpired:
                p.kill()
        cmcp_log.close()

    if not report_path.is_file():
        tail = (args.runtime_dir / "cmcp.log").read_text(encoding="utf-8", errors="replace")[-1500:]
        raise RuntimeError(f"Benchmark report was not written. cMCP log tail:\n{tail}")

    export_dir = args.runtime_dir / "last_export"
    for src_name, dst_name in (
        ("manifest.json", "cmcp_trace_claim.json"),
        ("audit_bundle.json", "cmcp_audit_bundle.json"),
        ("pins.json", "cmcp_pins.json"),
    ):
        src = export_dir / src_name
        if not src.is_file():
            raise RuntimeError(f"Missing exported cMCP proof file: {src}")
        shutil.copy2(src, out_dir / dst_name)

    report = json.loads(report_path.read_text(encoding="utf-8"))
    cmcp_ver = importlib.metadata.version("cmcp-runtime")

    print("[4/5] Building canonical witness manifest...", flush=True)
    artifacts = ["drand_anchor.json", "report.json", "cmcp_trace_claim.json", "cmcp_audit_bundle.json", "cmcp_pins.json"]
    manifest = {
        "schema": "agent-custody-bench.live-witness.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target": report["target"],
        "cmcp_runtime_version": cmcp_ver,
        "score": report["score"],
        "probe_summary": {p["id"]: bool(p["passed"]) for p in report["probes"]},
        "drand_round": drand_anchor["drand_round"],
        "drand_round_utc_epoch": drand_anchor["round_utc_epoch"],
        "drand_derived_randomness_hex": drand_anchor["derived_randomness_hex"],
        "ci_context": {
            "github_repository": os.environ.get("GITHUB_REPOSITORY", "local"),
            "github_sha": os.environ.get("GITHUB_SHA", "local"),
            "github_run_id": os.environ.get("GITHUB_RUN_ID", "local"),
            "github_workflow": os.environ.get("GITHUB_WORKFLOW", "local"),
        },
        "artifacts_sha256": {name: _sha256_file(out_dir / name) for name in artifacts},
    }
    manifest_bytes = (json.dumps(manifest, indent=2, sort_keys=True) + "\n").encode("utf-8")
    (out_dir / "witness_manifest.json").write_bytes(manifest_bytes)

    if args.skip_rekor:
        print("[5/5] Skipping Rekor v2 anchoring (--skip-rekor set).", flush=True)
        return 0

    print("[5/5] Resolving Sigstore TUF & anchoring manifest to Rekor v2...", flush=True)
    tuf = fetch_sigstore_tuf_state()
    tle, sig_meta = submit_ephemeral_p256_to_rekor_v2(payload_bytes=manifest_bytes, rekor_url=tuf["rekor_v2_url"])
    (out_dir / "rekor_inclusion.json").write_text(json.dumps(tle, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "sigstore_trusted_root.json").write_text(json.dumps(tuf["trusted_root"], indent=2, sort_keys=True) + "\n", encoding="utf-8")
    (out_dir / "witness_signature.json").write_text(json.dumps(sig_meta, indent=2, sort_keys=True) + "\n", encoding="utf-8")

    print("WITNESS COMPLETE:", json.dumps({
        "target": report["target"],
        "score": report["score"],
        "drand_round": drand_anchor["drand_round"],
        "rekor_v2_url": tuf["rekor_v2_url"],
        "rekor_log_index": int(tle["logIndex"]),
        "manifest_sha256": sig_meta["payload_sha256"],
    }, sort_keys=True), flush=True)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
