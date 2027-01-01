# Contributing

Thank you for helping with pqc-receipt-signer.

1. Open a pull request against `main`. Do not push to `main` directly.
2. Keep signing and verification local. Do not add network calls or stored server state to the CLIs.
3. Keep receipt wording stable: SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.
4. Do not commit secret keys. Public test keys in `vectors/` are the only keys that belong in this repository.
5. If you change the sidecar schema or spec, keep the published v1.1 files consistent with the vectors and both CLIs.
6. Run the same checks CI runs:

```bash
npm ci
python3 -m pip install ruff jsonschema
python3 -m ruff check cli tests scripts
node scripts/lint-node.mjs
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/validate_schema.py
python3 scripts/check_wording.py
python3 scripts/check_readme_standard.py --no-hosted-table
python3 scripts/prove_repo_checks.py
```

7. Fill in the pull request template. The Proof section is required: screenshots or real command output, plus the commit SHA.

Public copy must keep the "Not legal advice" line and follow the Hi Vibes wording rules.

By contributing, you agree that your contribution is licensed under the MIT License.
