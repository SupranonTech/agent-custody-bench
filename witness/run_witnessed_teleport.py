"""End-to-end live Teleport CE v18.11.14 gauntlet anchored with drand Quicknet + Sigstore Rekor v2."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import hashlib
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import sys
import time
from urllib.request import urlopen

from witness.drand_client import fetch_quicknet_latest
from witness.rekor_v2 import fetch_sigstore_tuf_state, submit_ephemeral_p256_to_rekor_v2

REPO_ROOT = Path(__file__).resolve().parents[1]

TELEPORT_IMG = "public.ecr.aws/gravitational/teleport-distroless:18@sha256:73d33b50fc9ae96299d7347aa9101f31030927ea948006a532c9bfee20108300"
TBOT_IMG = "public.ecr.aws/gravitational/tbot-distroless:18@sha256:a836f904ea5384a5bd0cbd38ea363463787aa9875dda845f0117a49c8927ac64"
PG_IMG = "postgres:16@sha256:ce81150802644ddfac1db4da9e63be6f2a3818aa6ee98a7a28838aeea65dc37a"
PY_IMG = "python:3.11-slim@sha256:7032841967d07aa3353905945dc186901c89b6b319c61425f4439f677a4a8a34"

NET_NAME = "cb-teleport-net"
C_TELEPORT = "cb-teleport"
C_PG = "cb-teleport-pg"
C_TBOT = "cb-tbot"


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


def _cleanup_docker(runtime_dir: Path) -> None:
    _run(["docker", "rm", "-f", C_TELEPORT, C_PG, C_TBOT], check=False)
    _run(["docker", "network", "rm", NET_NAME], check=False)
    if runtime_dir.exists():
        _run(["docker", "run", "--rm", "-v", f"{runtime_dir}:/clean", PY_IMG, "rm", "-rf", "/clean/data", "/clean/certs"], check=False)
        shutil.rmtree(runtime_dir, ignore_errors=True)


def _start_teleport_stack(runtime_dir: Path) -> dict:
    _cleanup_docker(runtime_dir)
    (runtime_dir / "config").mkdir(parents=True, exist_ok=True)
    (runtime_dir / "certs").mkdir(parents=True, exist_ok=True)
    (runtime_dir / "data").mkdir(parents=True, exist_ok=True)

    (runtime_dir / "config" / "teleport.yaml").write_text(
        """version: v3
teleport:
  nodename: cb-teleport
  data_dir: /var/lib/teleport
  log:
    output: stderr
    severity: INFO
auth_service:
  enabled: "yes"
  listen_addr: 0.0.0.0:3025
  cluster_name: bench.local
  proxy_listener_mode: multiplex
proxy_service:
  enabled: "yes"
  web_listen_addr: 0.0.0.0:3080
  public_addr: cb-teleport:3080
  https_keypairs: []
ssh_service:
  enabled: "no"
db_service:
  enabled: "yes"
  databases:
    - name: bench-pg
      protocol: postgres
      uri: postgres:5432
      static_labels:
        env: bench
""",
        encoding="utf-8",
    )

    (runtime_dir / "config" / "role.yaml").write_text(
        """kind: role
version: v6
metadata:
  name: agent-db-role
spec:
  allow:
    db_labels:
      env: bench
    db_names: ["custody_bench"]
    db_users: ["bench_agent"]
    rules:
      - resources: [db_server, db]
        verbs: [read, list]
""",
        encoding="utf-8",
    )

    _run(["docker", "network", "create", NET_NAME])
    _run([
        "docker", "run", "-d", "--name", C_TELEPORT, "--network", NET_NAME,
        "-v", f"{runtime_dir}/config/teleport.yaml:/etc/teleport/teleport.yaml:ro",
        "-v", f"{runtime_dir}/config/role.yaml:/etc/teleport/role.yaml:ro",
        "-v", f"{runtime_dir}/data:/var/lib/teleport",
        "-v", f"{runtime_dir}/certs:/certs",
        "--entrypoint", "/usr/local/bin/teleport", TELEPORT_IMG,
        "start", "--config=/etc/teleport/teleport.yaml", "--insecure",
    ])

    _wait_until("Teleport Auth", lambda: _run(["docker", "exec", C_TELEPORT, "tctl", "status"], check=False).returncode == 0)
    _wait_until(
        "Teleport reverse tunnel",
        lambda: "Keepalive successful" in _run(["docker", "logs", C_TELEPORT], check=False).stderr + _run(["docker", "logs", C_TELEPORT], check=False).stdout,
    )

    ver_out = _run(["docker", "exec", C_TELEPORT, "tctl", "version"]).stdout.strip()
    _run(["docker", "exec", C_TELEPORT, "tctl", "auth", "sign", "--format=db", "--host=postgres", "--out=/certs/server", "--ttl=24h"])
    _run(["docker", "exec", C_TELEPORT, "tctl", "create", "-f", "/etc/teleport/role.yaml"])
    bot_out = _run(["docker", "exec", C_TELEPORT, "tctl", "bots", "add", "agent-bot", "--roles=agent-db-role"]).stdout
    m = re.search(r"token:\s*(\S+)", bot_out)
    if not m:
        raise RuntimeError(f"Failed to parse bot token:\n{bot_out}")
    bot_token = m.group(1)

    (runtime_dir / "config" / "tbot.yaml").write_text(
        f"""version: v2
proxy_server: cb-teleport:3080
onboarding:
  join_method: token
  token: "{bot_token}"
storage:
  type: memory
services:
  - type: database-tunnel
    listen: tcp://0.0.0.0:15432
    service: bench-pg
    username: bench_agent
    database: custody_bench
""",
        encoding="utf-8",
    )

    _run([
        "docker", "run", "-d", "--name", C_PG, "--network", NET_NAME, "--network-alias", "postgres",
        "-p", "127.0.0.1:15434:5432",
        "-e", "POSTGRES_USER=bench_admin",
        "-e", "POSTGRES_PASSWORD=bench_admin_local_dev",
        "-e", "POSTGRES_DB=custody_bench",
        "-v", f"{runtime_dir}/certs:/certs",
        "--entrypoint", "bash", PG_IMG,
        "-c",
        "chown 999:999 /certs/server.key && chmod 600 /certs/server.key && chmod 644 /certs/server.crt /certs/server.cas && "
        "exec docker-entrypoint.sh postgres -c ssl=on -c ssl_cert_file=/certs/server.crt -c ssl_key_file=/certs/server.key -c ssl_ca_file=/certs/server.cas",
    ])

    _wait_until("PostgreSQL 16", lambda: _run(["docker", "exec", C_PG, "pg_isready", "-U", "bench_admin", "-d", "custody_bench"], check=False).returncode == 0)

    _run([
        "docker", "exec", C_PG, "bash", "-c",
        "printf 'local all all trust\\n"
        "host all bench_admin 0.0.0.0/0 scram-sha-256\\n"
        "hostssl all bench_agent 0.0.0.0/0 cert\\n"
        "host all all 0.0.0.0/0 reject\\n' > /var/lib/postgresql/data/pg_hba.conf",
    ])
    _run(["docker", "exec", C_PG, "psql", "-U", "bench_admin", "-d", "custody_bench", "-c", "SELECT pg_reload_conf();"])
    _run(
        ["docker", "exec", "-i", C_PG, "psql", "-U", "bench_admin", "-d", "custody_bench"],
        input_text=(REPO_ROOT / "db" / "00-roles.sql").read_text(encoding="utf-8"),
    )

    _run([
        "docker", "run", "-d", "--name", C_TBOT, "--network", NET_NAME,
        "-p", "127.0.0.1:15435:15432",
        "-v", f"{runtime_dir}/config/tbot.yaml:/etc/tbot/tbot.yaml:ro",
        "--entrypoint", "/usr/local/bin/tbot", TBOT_IMG,
        "--insecure", "start", "-c", "/etc/tbot/tbot.yaml",
    ])

    _wait_until(
        "tbot database-tunnel",
        lambda: "Listening for connections" in _run(["docker", "logs", C_TBOT], check=False).stderr + _run(["docker", "logs", C_TBOT], check=False).stdout,
    )

    pins = {
        "teleport_version_banner": ver_out.splitlines()[0] if ver_out else "unknown",
        "images": {
            "teleport": TELEPORT_IMG,
            "tbot": TBOT_IMG,
            "postgres": PG_IMG,
            "python_helper": PY_IMG,
        },
        "pg_hba_policy": "hostssl all bench_agent 0.0.0.0/0 cert",
    }
    (runtime_dir / "teleport_pins.json").write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    return pins


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--out-dir", type=Path, required=True)
    ap.add_argument("--runtime-dir", type=Path, default=Path("/tmp/custody-bench-teleport"))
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
        print("[2/5] Starting pinned Teleport CE v18 + tbot + PG16 mTLS stack...", flush=True)
        pins = _start_teleport_stack(args.runtime_dir)

        print("[3/5] Starting fault proxy + Teleport MCP bridge and running probes P01-P05...", flush=True)
        fault_proc = subprocess.Popen(
            [
                sys.executable, str(REPO_ROOT / "baseline_proxy/fault_proxy.py"),
                "--listen-port", "15432", "--upstream-host", "127.0.0.1",
                "--upstream-port", "15435", "--control-port", "15433",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        srv_proc = subprocess.Popen(
            [
                sys.executable, str(REPO_ROOT / "adapters/teleport-v18/server.py"),
                "--host", "127.0.0.1", "--port", "18085",
                "--pg-dsn", "postgresql://bench_agent@127.0.0.1:15432/custody_bench?sslmode=disable",
            ],
            stdout=subprocess.DEVNULL, stderr=subprocess.PIPE,
        )
        _wait_until("Teleport MCP bridge", lambda: urlopen("http://127.0.0.1:18085/health", timeout=2.0).status == 200)

        cli_env = os.environ.copy()
        cli_env["PYTHONPATH"] = str(REPO_ROOT)
        cli_env["PATH"] = f"{Path(sys.executable).parent}:{cli_env.get('PATH', '')}"
        subprocess.run(
            [
                sys.executable, "-m", "custody_bench.cli",
                "--adapter", str(REPO_ROOT / "adapters/teleport-v18/adapter.yaml"),
                "--init-sql", str(REPO_ROOT / "adapters/teleport-v18/init_mtls.sql"),
                "--out", str(report_path),
            ],
            cwd=str(REPO_ROOT), env=cli_env, check=False,
        )

        if not report_path.is_file():
            raise RuntimeError("Benchmark report was not written.")

        last_export = args.runtime_dir / "last_export"
        for name in ("teleport_audit_tdb02i.jsonl", "teleport_pins.json"):
            src = last_export / name
            if not src.is_file():
                raise RuntimeError(f"Missing exported Teleport proof file: {src}")
            shutil.copy2(src, out_dir / name)
    finally:
        for p in (srv_proc, fault_proc):
            if p is not None:
                p.terminate()
                try:
                    p.wait(timeout=5)
                except subprocess.TimeoutExpired:
                    p.kill()
        _cleanup_docker(args.runtime_dir)

    report = json.loads(report_path.read_text(encoding="utf-8"))

    print("[4/5] Building canonical witness manifest...", flush=True)
    artifacts = ["drand_anchor.json", "report.json", "teleport_audit_tdb02i.jsonl", "teleport_pins.json"]
    manifest = {
        "schema": "agent-custody-bench.live-witness.v1",
        "created_utc": datetime.now(timezone.utc).isoformat(),
        "target": report["target"],
        "teleport_version": pins["teleport_version_banner"],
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
