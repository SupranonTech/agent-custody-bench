"""Generate hardened cMCP runtime config, measured stdio catalog, and pinned hashes."""
from __future__ import annotations

import argparse
import hashlib
import json
from pathlib import Path
import shutil
import sys
import sysconfig
import yaml

from cmcp_runtime.catalog.loader import _compute_definition_hash, load_catalog
from cmcp_runtime.config import load_config
from cmcp_runtime.policy.bundle import load_policy_bundle
from cmcp_runtime.session.state import COMPLIANCE_DOMAINS, SENSITIVITY_ORDER

ADAPTER_DIR = Path(__file__).resolve().parent


def _sha256_file(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1024 * 1024), b""):
            h.update(chunk)
    return f"sha256:{h.hexdigest()}"


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--runtime-dir", type=Path, default=Path("/tmp/custody-bench-cmcp"))
    ap.add_argument("--listen-addr", default="127.0.0.1:18084")
    ap.add_argument(
        "--pg-dsn",
        default="postgresql://bench_admin:bench_admin_local_dev@127.0.0.1:15432/custody_bench?sslmode=disable",
    )
    args = ap.parse_args()

    rt = args.runtime_dir.resolve()
    if rt.exists():
        shutil.rmtree(rt)
    rt.mkdir(parents=True, exist_ok=True)

    policy_dst = rt / "policy"
    shutil.copytree(ADAPTER_DIR / "policy", policy_dst)
    upstream_dst = rt / "upstream_sql_mcp.py"
    shutil.copy2(ADAPTER_DIR / "upstream_sql_mcp.py", upstream_dst)

    sys.path.insert(0, str(ADAPTER_DIR))
    import upstream_sql_mcp as up  # noqa: E402

    approved_def = {
        "description": up.TOOL_DESCRIPTION,
        "input_schema": up.TOOL_INPUT_SCHEMA,
        "output_schema": None,
    }
    binary_digest = _sha256_file(upstream_dst)
    sensitivity = "internal" if "internal" in SENSITIVITY_ORDER else next(iter(SENSITIVITY_ORDER))
    domain = "internal" if "internal" in COMPLIANCE_DOMAINS else "external"

    spawn_args = [str(upstream_dst), "--pg-dsn", args.pg_dsn]
    for key in ("platlib", "purelib"):
        sp = sysconfig.get_path(key)
        if sp and sp not in spawn_args:
            spawn_args.extend(["--site-packages", sp])

    catalog_entries = [{
        "tool_name": up.TOOL_NAME,
        "server": {
            "display_name": "bench-upstream-sql-mcp",
            "transport": "stdio",
            "spawn": {
                "command": sys.executable,
                "args": spawn_args,
                "measure_target": str(upstream_dst),
                "binary_digest": binary_digest,
            },
        },
        "approved_definition": approved_def,
        "definition_hash": _compute_definition_hash(approved_def),
        "compliance_domain": domain,
        "requires_baa": False,
        "sensitivity_level": sensitivity,
        "added_at": "2026-12-01T00:00:00Z",
        "approved_by": "agent-custody-bench",
    }]

    catalog_path = rt / "catalog.json"
    catalog_path.write_text(json.dumps(catalog_entries, indent=2) + "\n", encoding="utf-8")

    config_doc = {
        "listen_addr": args.listen_addr,
        "policy_bundle_path": str(policy_dst),
        "catalog_path": str(catalog_path),
        "audit_db_path": str(rt / "audit.db"),
        "attestation": {
            "provider": "software-only",
            "enforcement_mode": "enforcing",
            "allow_unmeasured_spawn": False,
        },
        "catalog": {"drift_policy": "fail_closed"},
    }
    config_path = rt / "cmcp-config.yaml"
    config_path.write_text(yaml.safe_dump(config_doc, sort_keys=False), encoding="utf-8")

    policy_bundle = load_policy_bundle(str(policy_dst))
    catalog = load_catalog(str(catalog_path))
    load_config(str(config_path))

    pins = {
        "policy_bundle_hash": policy_bundle.bundle_hash,
        "tool_catalog_hash": catalog.catalog_hash,
        "upstream_binary_digest": binary_digest,
        "enforcement_mode": "enforcing",
        "allow_unmeasured_spawn": False,
        "drift_policy": "fail_closed",
        "attestation_provider": "software-only",
    }
    (rt / "pins.json").write_text(json.dumps(pins, indent=2, sort_keys=True) + "\n", encoding="utf-8")
    print(json.dumps(pins, sort_keys=True))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
