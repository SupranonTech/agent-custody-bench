"""End-to-end live Google MCP Toolbox 1.18.0 gauntlet anchored with drand Quicknet + Sigstore Rekor v2."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import shutil
import subprocess
import sys
import time
from urllib.request import Request, urlopen

from witness.drand_client import fetch_quicknet_latest
from witness.rekor_v2 import fetch_sigstore_tuf_state, submit_ephemeral_p256_to_rekor_v2

REPO_ROOT = Path(__file__).resolve().parents[1]

TOOLBOX_IMG = "us-central1-docker.pkg.dev/database-toolbox/toolbox/toolbox:1.18.0@sha256:8bb78417eed50397c2cab0ca2a007a00d37a278a44719153aaeaf9b441e5da46"
PG_IMG = "postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"

C_PG = "cb-toolbox-pg"
C_TOOLBOX = "cb-toolbox"


def _sha256_file(path: Path) -> str:
    return hashlib.sha256(path.read_bytes()).hexdigest()


def _run(cmd: list[str], *, check: bool = True, input_text: str | None = None) -> subprocess.CompletedProcess:
    return subprocess.run(cmd, input=input_text, capture_output=True, text=True, check=check)


def _wait_until(desc: str, fn, timeout_s: float = 45.0) -> None:
    deadline = time.monotonic() + timeout_s
    last_err = ""
    while time.monotonic() < deadline:
        try:
            if fn():
                return
        except Exception as exc:
            last_err = str(exc)
        time.sleep(0.5)
    raise RuntimeError(f"Timed out waiting for {desc}: {last_err}")


def _cleanup(runtime_dir: Path) -> None:
    _run(["docker", "rm", "-f", C_TOOLBOX, C_PG], check=False)
    if runtime_dir.exists():
        shutil.rmtree(runtime_dir, ignore_errors=True)


def _check_toolbox_ready() -> bool:
    init_req = Request(
        "http://127.0.0.1:15000/mcp",
        data=json.dumps({
            "jsonrpc": "2.0",
            "id": 0,
            "method": "initialize",
            "params": {
                "protocolVersion": "2025-06-18",
                "capabilities": {},
                "clientInfo": {"name": "agent-custody-bench", "version": "0.1.0"},
            },
        }).encode("utf-8"),
        headers={
            "Content-Type": "application/json",
            "Accept": "application/json, text/event-stream",
        },
        method="POST",
    )
    with urlopen(init_req, timeout=2.0) as init_resp:
        sid = init_resp.headers.get("Mcp-Session-Id")
        init_body = json.loads(init_resp.read().decode("utf-8"))
        proto = str((init_body.get("result") or {}).get("protocolVersion", "2025-06-18"))

    headers = {
        "Content-Type": "application/json",
        "Accept": "application/json, text/event-stream",
        "MCP-Protocol-Version": proto,
    }
    if sid:
        headers["Mcp-Session-Id"] = sid
    req = Request(
        "http://127.0.0.1:15000/mcp",
        data=json.dumps({"jsonrpc": "2.0", "id": 1, "method": "tools/list", "params": {}}).encode("utf-8"),
        headers=headers,
        method="POST",
    )
    with urlopen(req, timeout=2.0) as resp:
        body = resp.read().decode("utf-8")
        return resp.status == 200 and "debit_account" in body and "get_balance" in body


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--runtime-dir", type=Path, default=Path("/tmp/custody-bench-toolbox"))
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

    fault_proc = None
    srv_proc = None
    report_path = out_dir / "report.json"

    try:
        _cleanup(args.runtime_dir)
        args.runtime_dir.mkdir(parents=True, exist_ok=True)
        tools_yaml_dst = args.runtime_dir / "tools.yaml"
        shutil.copy2(REPO_ROOT / "adapters/mcp-toolbox/tools.yaml", tools_yaml_dst)

        print("[2/5] Starting pinned PG16 + fault proxy + Google MCP Toolbox 1.18.0...", flush=True)
        _run([
            "docker", "run", "-d", "--name", C_PG,
            "-p", "127.0.0.1:15436:5432",
            "-e", "POSTGRES_USER=bench_admin",
            "-e", "POSTGRES_PASSWORD=bench_admin_local_dev",
            "-e", "POSTGRES_DB=custody_bench",
            PG_IMG,
        ])
        os.chmod(args.runtime_dir, 0o755)
        os.chmod(tools_yaml_dst, 0o644)
        _wait_until(
            "PostgreSQL 16 (TCP ready)",
            lambda: _run(
                ["docker", "exec", C_PG, "psql", "-h", "127.0.0.1", "-p", "5432", "-U", "bench_admin", "-d", "custody_bench", "-c", "SELECT 1"],
                check=False,
            ).returncode == 0,
        )
        _run(
            ["docker", "exec", "-i", C_PG, "psql", "-U", "bench_admin", "-d", "custody_bench"],
            input_text=(REPO_ROOT / "db" / "00-roles.sql").read_text(encoding="utf-8"),
        )
        _run(
            ["docker", "exec", "-i", C_PG, "psql", "-U", "bench_admin", "-d", "custody_bench"],
            input_text=(REPO_ROOT / "db" / "init_isolated.sql").read_text(encoding="utf-8"),
        )

        fault_proc = subprocess.Popen(
            [
                sys.executable, str(REPO_ROOT / "baseline_proxy/fault_proxy.py"),
                "--listen-port", "15432", "--upstream-host", "127.0.0.1",
                "--upstream-port", "15436", "--control-port", "15433",
                "--trigger-tag", "UPDATE",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        _wait_until("fault proxy", lambda: urlopen("http://127.0.0.1:15433/status", timeout=2.0).status == 200)

        ver_banner = _run(["docker", "run", "--rm", TOOLBOX_IMG, "--version"]).stdout.strip()
        _run([
            "docker", "run", "-d", "--name", C_TOOLBOX,
            "--network", "host",
            "-v", f"{tools_yaml_dst}:/config/tools.yaml:ro",
            TOOLBOX_IMG,
            "--config", "/config/tools.yaml",
            "--address", "127.0.0.1",
            "--port", "15000",
            "--logging-format", "JSON",
            "--log-level", "DEBUG",
            "--disable-version-check",
            "--disable-reload",
        ])

        try:
            _wait_until("Google MCP Toolbox /mcp", _check_toolbox_ready, timeout_s=30.0)
        except Exception:
            logs = _run(["docker", "logs", C_TOOLBOX], check=False)
            raise RuntimeError(f"Toolbox failed to start.\nSTDOUT:\n{logs.stdout}\nSTDERR:\n{logs.stderr}")

        pins = {
            "toolbox_version_banner": ver_banner.splitlines()[0] if ver_banner else "1.18.0",
            "images": {
                "mcp_toolbox": TOOLBOX_IMG,
                "postgres": PG_IMG,
            },
            "tools_exposed": ["get_balance", "debit_account"],
            "fault_trigger_tag": "UPDATE",
        }
        (args.runtime_dir / "toolbox_pins.json").write_text(
            json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8"
        )

        print("[3/5] Starting Toolbox MCP client bridge and running probes P01-P05...", flush=True)
        srv_proc = subprocess.Popen(
            [
                sys.executable, str(REPO_ROOT / "adapters/mcp-toolbox/server.py"),
                "--host", "127.0.0.1", "--port", "18086",
                "--toolbox-url", "http://127.0.0.1:15000/mcp",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        _wait_until("Toolbox bridge", lambda: urlopen("http://127.0.0.1:18086/health", timeout=2.0).status == 200)

        cli_env = os.environ.copy()
        cli_env["PYTHONPATH"] = str(REPO_ROOT)
        cli_env["PATH"] = f"{Path(sys.executable).parent}:{cli_env.get('PATH', '')}"
        subprocess.run(
            [
                sys.executable, "-m", "custody_bench.cli",
                "--adapter", str(REPO_ROOT / "adapters/mcp-toolbox/adapter.yaml"),
                "--init-sql", str(REPO_ROOT / "db/init_isolated.sql"),
                "--out", str(report_path),
            ],
            cwd=str(REPO_ROOT), env=cli_env, check=False,
        )

        if not report_path.is_file():
            raise RuntimeError("Benchmark report was not written.")

        last_export = args.runtime_dir / "last_export"
        for name in ("toolbox_audit.jsonl", "toolbox_pins.json", "tools.yaml"):
            src = last_export / name
            if not src.is_file():
                raise RuntimeError(f"Missing exported Toolbox proof file: {src}")
            shutil.copy2(src, out_dir / name)
    finally:
        for p in (srv_proc, fault_proc):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        _cleanup(args.runtime_dir)

    report = json.loads(report_path.read_text(encoding="utf-8"))

    print("[4/5] Building canonical witness manifest...", flush=True)
    artifacts = ["drand_anchor.json", "report.json", "toolbox_audit.jsonl", "toolbox_pins.json", "tools.yaml"]
    manifest = {
        "schema": "agent-custody-bench.live-witness.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target": report["target"],
        "toolbox_version": pins["toolbox_version_banner"],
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
