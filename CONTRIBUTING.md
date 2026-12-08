# Contributing to `agent-custody-bench`

External gateway submissions, config corrections, and new fault probes are welcome.

- **Submitting a gateway or updating a baseline config:** Follow the adapter contract, fairness rules, and P01–P06 proof requirements in [`adapters/CONTRIBUTING.md`](adapters/CONTRIBUTING.md).
- **Automated PR checks:** All pull requests run `.github/workflows/submission-audit.yml` (`scripts/check_public_hygiene.py` and `scripts/audit_submission.py`) to verify adapter schemas, fairness invariants, harness integrity, and offline proof bundles.
- **Core harness changes:** Keep edits to `custody_bench/`, `db/`, `baseline_proxy/fault_proxy.py`, `scripts/`, or `p06_token_pivot/` in a separate PR from gateway score submissions.