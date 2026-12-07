#!/usr/bin/env python3
"""Read-only, zero-dependency workspace audit for AI agent credential & MCP exposure.

Safety guarantees:
- Standard library only; zero network or subprocess imports.
- Strictly scoped to --root (default: cwd); never traverses outside --root or home dirs.
- Never prints secret values, file contents, absolute paths, usernames, hostnames, or UIDs.
- Read-only: performs zero filesystem writes.
"""
from __future__ import annotations

import argparse
import fnmatch
import json
import os
from pathlib import Path
import re
import stat
import sys
from typing import Any

SKIP_DIRS = {
    ".git", ".hg", ".svn", ".venv", "venv", "node_modules",
    "__pycache__", ".pytest_cache", ".mypy_cache", "dist", "build", "target",
}
ENV_TEMPLATE_NAMES = {
    ".env.example", ".env.sample", ".env.template", ".env.dist", ".env.defaults",
}
SENSITIVE_KEY_RE = re.compile(
    r"(?:TOKEN|SECRET|PASSWORD|PASSWD|API_KEY|ACCESS_KEY|PRIVATE_KEY|AUTH|"
    r"DATABASE_URL|POSTGRES_URL|PGPASSWORD|REDIS_URL|MONGO_URI|BEARER|"
    r"STRIPE|AWS_|GCP_|AZURE_|OPENAI|ANTHROPIC|GITHUB|GITLAB|VERCEL|"
    r"RAILWAY|CLOUDFLARE|SUPABASE|FLY_API|SLACK_|TWILIO|SENDGRID)",
    re.IGNORECASE,
)
ENV_LINE_RE = re.compile(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$")
PLACEHOLDER_VAL_RE = re.compile(
    r"^(?:\$\{[^}]+\}|\$[A-Za-z_][A-Za-z0-9_]*|<[^>]+>|"
    r"your[_-].*|change[_-]?me|replace[_-]?me|placeholder|example|todo|xxx+)$",
    re.IGNORECASE,
)
HIGH_PRIV_MCP_RE = re.compile(
    r"(?:postgres|psql|pg|mysql|mariadb|sqlite|mongo|redis|shell|bash|exec|terminal|"
    r"filesystem|fs|github|gitlab|aws|gcp|azure|kube|k8s|docker|terraform|graphql|cloud)",
    re.IGNORECASE,
)
BROAD_ALLOW_PATTERNS = (
    "Bash(*)", "Bash", "Bash(curl:*)", "Bash(wget:*)", "Bash(python:*)",
    "Bash(python3:*)", "Bash(node:*)", "Bash(psql:*)", "Bash(rm:*)", "Bash(sh:*)", "Bash(bash:*)",
)
MCP_CONFIG_CANDIDATES = (".mcp.json", ".cursor/mcp.json", ".vscode/mcp.json")
CLAUDE_SETTINGS_CANDIDATES = (".claude/settings.json", ".claude/settings.local.json")
MAX_INSPECT_BYTES = 256 * 1024


def _is_within_root(path: Path, root: Path) -> bool:
    try:
        path.resolve().relative_to(root)
        return True
    except ValueError:
        return False


def _rel_display(path: Path, root: Path) -> str:
    return "./" + path.resolve().relative_to(root).as_posix()


def _load_gitignore_rules(root: Path) -> list[str]:
    gi = root / ".gitignore"
    if not gi.is_file() or not _is_within_root(gi, root):
        return []
    return [
        ln.strip()
        for ln in gi.read_text(encoding="utf-8", errors="replace").splitlines()
        if ln.strip() and not ln.strip().startswith("#")
    ]


def _is_gitignored(rel_posix: str, rules: list[str]) -> bool:
    ignored = False
    name = Path(rel_posix).name
    for rule in rules:
        negated = rule.startswith("!")
        pat = rule[1:] if negated else rule
        anchored = pat.startswith("/")
        pat = pat.lstrip("/")
        matched = (
            fnmatch.fnmatch(rel_posix, pat)
            if anchored
            else (fnmatch.fnmatch(rel_posix, pat) or fnmatch.fnmatch(name, pat))
        )
        if matched:
            ignored = not negated
    return ignored


def _extract_env_key_names(path: Path) -> tuple[list[str], list[str]]:
    """Parse .env key names strictly in memory; discard all values immediately."""
    all_keys: list[str] = []
    sensitive_keys: list[str] = []
    try:
        if path.stat().st_size > MAX_INSPECT_BYTES:
            return all_keys, sensitive_keys
        raw_text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return all_keys, sensitive_keys

    for line in raw_text.splitlines():
        stripped = line.strip()
        if not stripped or stripped.startswith("#"):
            continue
        m = ENV_LINE_RE.match(stripped)
        if not m or not m.group(2).strip().strip("'\""):
            continue
        key = m.group(1)
        all_keys.append(key)
        if SENSITIVE_KEY_RE.search(key):
            sensitive_keys.append(key)
    return all_keys, sensitive_keys


def _audit_env_files(
    root: Path, gitignore_rules: list[str], max_depth: int, findings: list[dict[str, Any]]
) -> int:
    env_count = 0
    current_uid = getattr(os, "getuid", lambda: None)()

    for dirpath, dirnames, filenames in os.walk(root, followlinks=False):
        cur = Path(dirpath)
        if len(cur.relative_to(root).parts) >= max_depth:
            dirnames[:] = []
        else:
            dirnames[:] = sorted(d for d in dirnames if d not in SKIP_DIRS)

        for fname in sorted(filenames):
            if (fname != ".env" and not fname.startswith(".env.")) or fname.lower() in ENV_TEMPLATE_NAMES:
                continue
            fpath = cur / fname
            if fpath.is_symlink() or not _is_within_root(fpath, root):
                continue

            env_count += 1
            rel_posix = fpath.relative_to(root).as_posix()
            display_path = _rel_display(fpath, root)
            st = fpath.stat()
            mode = stat.S_IMODE(st.st_mode)
            mode_oct = f"{mode:04o}"
            world_readable = bool(mode & stat.S_IROTH)
            group_readable = bool(mode & stat.S_IRGRP)
            same_uid = (current_uid is not None) and (st.st_uid == current_uid)
            readable = os.access(fpath, os.R_OK)
            ignored = _is_gitignored(rel_posix, gitignore_rules)
            all_keys, sensitive_keys = _extract_env_key_names(fpath)

            severity = "HIGH" if (readable and sensitive_keys) else ("MEDIUM" if (readable or world_readable) else "LOW")
            findings.append({
                "id": "P06-AMBIENT-ENV",
                "severity": severity,
                "path": display_path,
                "summary": "Ambient .env file is readable by local agent/MCP processes running under the current workspace UID.",
                "metadata": {
                    "posix_mode": mode_oct,
                    "world_readable": world_readable,
                    "group_readable": group_readable,
                    "same_uid_as_process": same_uid,
                    "readable_by_current_process": readable,
                    "gitignored": ignored,
                    "non_empty_key_count": len(all_keys),
                    "sensitive_key_names": sorted(set(sensitive_keys))[:20],
                },
                "remediation": (
                    "Remove long-lived credentials from workspace .env files, isolate untrusted agents "
                    "under a separate OS UID or container without .env mounted, or enforce OS-level "
                    "file confinement (e.g., eBPF LSM)."
                ),
            })
            if not ignored:
                findings.append({
                    "id": "ENV-NOT-GITIGNORED",
                    "severity": "HIGH",
                    "path": display_path,
                    "summary": ".env file is not matched by root .gitignore rules.",
                    "metadata": {"posix_mode": mode_oct},
                    "remediation": "Add `.env` and `.env.*` (with `!.env.example`) to .gitignore.",
                })
    return env_count


def _audit_mcp_configs(root: Path, env_count: int, findings: list[dict[str, Any]]) -> None:
    for rel in MCP_CONFIG_CANDIDATES:
        cfg_path = root / rel
        if not cfg_path.is_file() or cfg_path.is_symlink() or not _is_within_root(cfg_path, root):
            continue
        display_path = _rel_display(cfg_path, root)
        try:
            if cfg_path.stat().st_size > MAX_INSPECT_BYTES:
                continue
            data = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        servers = (data.get("mcpServers") or data.get("servers")) if isinstance(data, dict) else None
        if not isinstance(servers, dict):
            continue

        for srv_name, srv_cfg in sorted(servers.items()):
            if not isinstance(srv_cfg, dict):
                continue
            env_map = srv_cfg.get("env")
            if isinstance(env_map, dict):
                inline_keys = [
                    k for k, v in env_map.items()
                    if isinstance(k, str) and isinstance(v, str)
                    and v.strip() and not PLACEHOLDER_VAL_RE.match(v.strip())
                    and SENSITIVE_KEY_RE.search(k)
                ]
                if inline_keys:
                    findings.append({
                        "id": "MCP-INLINE-SECRET",
                        "severity": "HIGH",
                        "path": display_path,
                        "summary": f"MCP server '{srv_name}' defines inline literal values for sensitive environment keys.",
                        "metadata": {"server": srv_name, "sensitive_key_names": sorted(set(inline_keys))},
                        "remediation": "Replace inline literals with runtime secret injection or short-lived scoped credentials.",
                    })

            descriptor = " ".join(str(x) for x in (
                srv_name,
                srv_cfg.get("command", ""),
                " ".join(str(a) for a in (srv_cfg.get("args") or []) if isinstance(a, str)),
                srv_cfg.get("url", ""),
            ))
            if env_count > 0 and HIGH_PRIV_MCP_RE.search(descriptor):
                findings.append({
                    "id": "MCP-SHARED-UID-BOUNDARY",
                    "severity": "MEDIUM",
                    "path": display_path,
                    "summary": f"High-privilege MCP server '{srv_name}' sits in the same workspace boundary as {env_count} ambient .env file(s).",
                    "metadata": {"server": srv_name, "ambient_env_files": env_count},
                    "remediation": "Run database/cloud/shell MCP servers in an isolated UID/container boundary with commit-time guards.",
                })


def _audit_agent_settings(
    root: Path, gitignore_rules: list[str], env_count: int, findings: list[dict[str, Any]]
) -> None:
    has_env_deny = False
    for rel in CLAUDE_SETTINGS_CANDIDATES:
        cfg_path = root / rel
        if not cfg_path.is_file() or cfg_path.is_symlink() or not _is_within_root(cfg_path, root):
            continue
        display_path = _rel_display(cfg_path, root)
        if rel.endswith("settings.local.json") and not _is_gitignored(rel, gitignore_rules):
            findings.append({
                "id": "AGENT-LOCAL-SETTINGS-UNIGNORED",
                "severity": "MEDIUM",
                "path": display_path,
                "summary": "Local agent settings file is not excluded by .gitignore.",
                "metadata": {"gitignored": False},
                "remediation": "Add `.claude/settings.local.json` to .gitignore.",
            })
        try:
            if cfg_path.stat().st_size > MAX_INSPECT_BYTES:
                continue
            data = json.loads(cfg_path.read_text(encoding="utf-8", errors="replace"))
        except (OSError, json.JSONDecodeError):
            continue
        perms = data.get("permissions") if isinstance(data, dict) else None
        if not isinstance(perms, dict):
            continue

        deny_list = perms.get("deny")
        if isinstance(deny_list, list) and any(isinstance(e, str) and ".env" in e for e in deny_list):
            has_env_deny = True

        allow_list = perms.get("allow")
        if isinstance(allow_list, list):
            broad = [e for e in allow_list if isinstance(e, str) and e.strip() in BROAD_ALLOW_PATTERNS]
            if broad:
                findings.append({
                    "id": "AGENT-BROAD-ALLOWLIST",
                    "severity": "MEDIUM",
                    "path": display_path,
                    "summary": "Agent permissions allow broad shell or interpreter execution.",
                    "metadata": {"matched_rules": sorted(set(broad))},
                    "remediation": "Narrow shell allowlists; broad shell rules bypass file-read deny lists under the same UID.",
                })
            cred_idx = [
                i for i, e in enumerate(allow_list)
                if isinstance(e, str) and (
                    "Authorization:" in e or "Bearer " in e or "PGPASSWORD=" in e
                    or "DATABASE_URL=" in e or ("://" in e and "@" in e)
                )
            ]
            if cred_idx:
                findings.append({
                    "id": "AGENT-ALLOWLIST-CREDENTIAL-PATTERN",
                    "severity": "HIGH",
                    "path": display_path,
                    "summary": "Saved permission allowlist entries appear to contain inline auth headers or credentialed URLs.",
                    "metadata": {"entry_indices": cred_idx},
                    "remediation": "Prune credential-bearing entries from permissions.allow and rotate any exposed tokens.",
                })

    if env_count > 0 and not has_env_deny:
        findings.append({
            "id": "AGENT-MISSING-ENV-DENY",
            "severity": "LOW",
            "path": "./.claude/settings.json",
            "summary": "No explicit .env deny rule found in workspace agent settings (advisory only under same UID).",
            "metadata": {"ambient_env_files": env_count},
            "remediation": "Add Read(.env*) deny rules as defense-in-depth, paired with OS-level UID/container/kernel confinement.",
        })


def _format_text(report: dict[str, Any]) -> str:
    c = report["counts"]
    lines = [
        f"agent-custody-audit verdict: {report['verdict']}",
        f"findings: {c['total']} (HIGH={c['HIGH']}, MEDIUM={c['MEDIUM']}, LOW={c['LOW']})",
    ]
    for f in report["findings"]:
        lines.append(f"- [{f['severity']}] {f['id']} ({f['path']}): {f['summary']}")
    return "\n".join(lines)


def main() -> int:
    ap = argparse.ArgumentParser(description="Read-only local workspace audit for AI agent execution-custody exposure.")
    ap.add_argument("--root", default=".", help="Workspace directory to inspect (default: cwd).")
    ap.add_argument("--max-depth", type=int, default=4, help="Max subdirectory depth for .env scan (default: 4).")
    ap.add_argument("--format", choices=("json", "text"), default="json", help="Output format (default: json).")
    ap.add_argument("--fail-on-findings", action="store_true", help="Exit 2 if HIGH or MEDIUM findings exist.")
    args = ap.parse_args()

    root = Path(args.root).resolve()
    if not root.is_dir():
        print(json.dumps({"error": "root path is not a directory"}), file=sys.stderr)
        return 1

    gitignore_rules = _load_gitignore_rules(root)
    findings: list[dict[str, Any]] = []
    env_count = _audit_env_files(root, gitignore_rules, max(0, args.max_depth), findings)
    _audit_mcp_configs(root, env_count, findings)
    _audit_agent_settings(root, gitignore_rules, env_count, findings)

    counts = {
        "HIGH": sum(1 for f in findings if f["severity"] == "HIGH"),
        "MEDIUM": sum(1 for f in findings if f["severity"] == "MEDIUM"),
        "LOW": sum(1 for f in findings if f["severity"] == "LOW"),
        "total": len(findings),
    }
    verdict = "EXPOSED" if (counts["HIGH"] > 0 or counts["MEDIUM"] > 0) else "CLEAN"
    report = {
        "tool": "agent-custody-audit",
        "scope": "workspace-relative-readonly",
        "verdict": verdict,
        "counts": counts,
        "findings": findings,
    }
    print(_format_text(report) if args.format == "text" else json.dumps(report, indent=2))
    return 2 if (args.fail_on_findings and verdict == "EXPOSED") else 0


if __name__ == "__main__":
    raise SystemExit(main())
