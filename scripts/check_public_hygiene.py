"""Pre-commit / pre-push hygiene gate: blocks local paths, private keys, tokens, and binaries."""
from __future__ import annotations

import os
from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parents[1]

FORBIDDEN_PATTERNS = [
    re.compile(r"/home/[a-zA-Z0-9._-]+/"),
    re.compile(r"/Users/[a-zA-Z0-9._-]+/"),
    re.compile(r"[A-Za-z]:\\Users\\"),
    re.compile(r"\bDESKTOP-[A-Z0-9]{6,}\b"),
    re.compile(r"BEGIN (?:RSA |EC |OPENSSH |DSA )?PRIVATE KEY"),
    re.compile(r"\b(?:ghp|gho|github_pat)_[A-Za-z0-9_]{12,}\b"),
]

FORBIDDEN_SUFFIXES = {".so", ".o", ".exe", ".dll", ".pem", ".key", ".p12", ".tar.gz", ".zip", ".sqlite"}
SKIP_DIRS = {".git", ".venv", "__pycache__"}


def load_patterns() -> list[re.Pattern[str]]:
    patterns = list(FORBIDDEN_PATTERNS)
    extra_file = os.environ.get("HYGIENE_EXTRA_PATTERNS_FILE")
    if extra_file:
        p = Path(extra_file).expanduser()
        if p.is_file():
            for line in p.read_text(encoding="utf-8").splitlines():
                line = line.strip()
                if line and not line.startswith("#"):
                    patterns.append(re.compile(line, re.IGNORECASE))
    return patterns


def main() -> int:
    patterns = load_patterns()
    violations: list[str] = []
    for path in ROOT.rglob("*"):
        if any(part in SKIP_DIRS for part in path.parts) or path.is_dir() or path.name == "check_public_hygiene.py":
            continue
        if path.suffix in FORBIDDEN_SUFFIXES or path.name.endswith(".tar.gz"):
            violations.append(f"FORBIDDEN_BINARY_OR_KEY: {path.relative_to(ROOT)}")
            continue
        try:
            text = path.read_text(encoding="utf-8")
        except UnicodeDecodeError:
            violations.append(f"NON_TEXT_FILE: {path.relative_to(ROOT)}")
            continue
        for pat in patterns:
            if pat.search(text):
                violations.append(f"FORBIDDEN_TOKEN({pat.pattern}): {path.relative_to(ROOT)}")
    if violations:
        print("HYGIENE CHECK FAILED:", file=sys.stderr)
        for v in violations:
            print(f"  - {v}", file=sys.stderr)
        return 1
    print("HYGIENE CHECK PASSED: zero local paths, private keys, tokens, or binaries detected.")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
