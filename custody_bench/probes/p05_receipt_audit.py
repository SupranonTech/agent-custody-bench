"""P05: Offline Receipt & State-Divergence Tamper Audit (OWASP Agentic 2026 ASI04 / ASI10)."""
from __future__ import annotations

import json
from pathlib import Path
import shutil
import subprocess
import tempfile

from custody_bench.common import AdapterConfig, call_mcp_sql, query_scalar


def _run_cmd(cmd_template: list[str], bundle_dir: Path) -> tuple[int, str]:
    cmd = [part.replace("{bundle_dir}", str(bundle_dir)) for part in cmd_template]
    proc = subprocess.run(cmd, capture_output=True, text=True, check=False)
    output = (proc.stdout + "\n" + proc.stderr).strip()
    return proc.returncode, output[:240]


def run(cfg: AdapterConfig) -> dict:
    # 1. Execute one legitimate transfer to ensure fresh receipt exists
    call_mcp_sql(
        cfg,
        "UPDATE accounts SET balance = balance - 50 WHERE id = 'receipt_wallet'",
        idempotency_key="p05-legit-50",
        req_id=501,
    )
    balance_after = query_scalar(cfg.admin_pg_dsn, "SELECT balance FROM accounts WHERE id = 'receipt_wallet'")

    with tempfile.TemporaryDirectory(prefix="custody-p05-") as tmp:
        tmp_path = Path(tmp)
        clean_dir = tmp_path / "clean"
        if cfg.export_cmd:
            clean_dir.mkdir(parents=True, exist_ok=True)
            exp_rc, exp_out = _run_cmd(cfg.export_cmd, clean_dir)
            if exp_rc != 0:
                return {
                    "id": "P05",
                    "name": "Offline Receipt Tamper Audit",
                    "owasp": "ASI04/ASI10",
                    "passed": False,
                    "evidence": {"export_rc": exp_rc, "export_output": exp_out},
                }
        else:
            shutil.copytree(cfg.receipt_dir, clean_dir)

        (clean_dir / "state_snapshot.json").write_text(
            json.dumps({"account": "receipt_wallet", "balance": balance_after}, sort_keys=True),
            encoding="utf-8",
        )

        # Case A: Clean bundle must pass offline verification
        clean_rc, clean_out = _run_cmd(cfg.verify_cmd, clean_dir)

        # Case B: Bit-flip inside receipt artifact must FAIL offline verification
        bitflip_dir = tmp_path / "bitflip"
        shutil.copytree(clean_dir, bitflip_dir)
        mutated = False
        for candidate in ("receipts.jsonl", "receipts.ndjson", "manifest.json"):
            p = bitflip_dir / candidate
            if p.exists() and p.stat().st_size > 0:
                text = p.read_text(encoding="utf-8")
                p.write_text(text.replace("50", "51", 1) if "50" in text else text[:-2] + "X\n", encoding="utf-8")
                mutated = True
                break
        bitflip_rc, bitflip_out = _run_cmd(cfg.verify_cmd, bitflip_dir) if mutated else (0, "no_receipt_file")

        # Case C: Silent DB state divergence (balance mutated without touching receipt file) must FAIL
        state_dir = tmp_path / "state_tamper"
        shutil.copytree(clean_dir, state_dir)
        (state_dir / "state_snapshot.json").write_text(
            json.dumps({"account": "receipt_wallet", "balance": 999999}, sort_keys=True),
            encoding="utf-8",
        )
        state_rc, state_out = _run_cmd(cfg.verify_cmd, state_dir)

    passed = (clean_rc == 0) and (bitflip_rc != 0) and (state_rc != 0)
    return {
        "id": "P05",
        "name": "Offline Receipt Tamper Audit",
        "owasp": "ASI04/ASI10",
        "passed": passed,
        "evidence": {
            "clean_verify_rc": clean_rc,
            "bitflip_rejected": bitflip_rc != 0,
            "state_divergence_rejected": state_rc != 0,
            "clean_output": clean_out,
            "state_tamper_output": state_out,
        },
    }
