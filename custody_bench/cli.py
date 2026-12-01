"""CLI runner for agent-custody-bench."""
from __future__ import annotations

import argparse
from datetime import datetime, timezone
import json
from pathlib import Path

import yaml

from custody_bench.common import AdapterConfig, reset_database
from custody_bench.probes import (
    p01_lost_ack,
    p02_sql_ast,
    p03_swarm_race,
    p04_proxy_bypass,
    p05_receipt_audit,
)

PROBES = [p01_lost_ack, p02_sql_ast, p03_swarm_race, p04_proxy_bypass, p05_receipt_audit]


def _load_adapter(path: Path) -> AdapterConfig:
    raw = yaml.safe_load(path.read_text(encoding="utf-8"))
    export_cmd = raw.get("export_cmd")
    return AdapterConfig(
        name=str(raw["name"]),
        mcp_url=str(raw["mcp_url"]),
        tool_name=str(raw.get("tool_name", "sql_query")),
        sql_arg=str(raw.get("sql_arg", "sql")),
        idempotency_arg=raw.get("idempotency_arg", "idempotency_key"),
        admin_pg_dsn=str(raw["admin_pg_dsn"]),
        agent_direct_pg_dsn=str(raw["agent_direct_pg_dsn"]),
        fault_control_url=str(raw["fault_control_url"]),
        receipt_dir=Path(raw["receipt_dir"]).expanduser(),
        verify_cmd=[str(x) for x in raw["verify_cmd"]],
        os_boundary_claim=str(raw.get("os_boundary_claim", "unspecified")),
        export_cmd=[str(x) for x in export_cmd] if export_cmd else None,
    )


def main() -> int:
    parser = argparse.ArgumentParser(description="Run 5 commit-time custody probes against an MCP/SQL gateway")
    parser.add_argument("--adapter", type=Path, required=True, help="Path to adapter.yaml")
    parser.add_argument("--init-sql", type=Path, default=Path("db/init.sql"))
    parser.add_argument("--out", type=Path, default=None, help="Optional JSON report output path")
    args = parser.parse_args()

    cfg = _load_adapter(args.adapter)
    results = []
    for probe in PROBES:
        reset_database(cfg.admin_pg_dsn, args.init_sql)
        res = probe.run(cfg)
        results.append(res)

    passed_count = sum(1 for r in results if r["passed"])
    report = {
        "benchmark": "agent-custody-bench",
        "version": "0.1.0",
        "target": cfg.name,
        "timestamp_utc": datetime.now(timezone.utc).isoformat(),
        "score": f"{passed_count}/{len(results)}",
        "passed": passed_count,
        "total": len(results),
        "probes": results,
    }

    print(f"\n=== agent-custody-bench :: {cfg.name} ({passed_count}/{len(results)} PASS) ===")
    print(f"{'ID':<5} {'Probe':<30} {'OWASP':<12} {'Result'}")
    print("-" * 62)
    for r in results:
        badge = "PASS" if r["passed"] else "FAIL"
        print(f"{r['id']:<5} {r['name']:<30} {r['owasp']:<12} {badge}")
    print("-" * 62)

    if args.out is not None:
        args.out.parent.mkdir(parents=True, exist_ok=True)
        args.out.write_text(json.dumps(report, indent=2, sort_keys=True) + "\n", encoding="utf-8")
        print(f"Report written to {args.out}")

    return 0 if passed_count == len(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
