# Changelog

## Unreleased

- README, community files, CI lint, and read-only security workflows now follow the Hi Vibes repo page standard.

## 0.7.0 - 2026-12-31

- New receipts require an ML-DSA-65 signature. Signing fails if ML-DSA-65 is unavailable and does not fall back to Ed25519-only.
- Ed25519 is legacy and off by default. `--legacy-ed25519` adds it only for compatibility.
- Verification still accepts older hybrid receipts. The Ed25519 leg is labeled legacy/classical, and the pass/fail verdict is based on ML-DSA-65 plus the SHA-256 chain or digest.
- An Ed25519-only receipt fails with a clear warning. `--strict` also fails a hybrid receipt whose legacy Ed25519 leg does not verify.
- Python CLIs `cli/two_tier_receipts.py` and `cli/hybrid_gap_closers.py` match the Node helpers. SLH-DSA archive behavior is unchanged.
- README and docs no longer present Ed25519 as protection. They cite the 30 December 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography. This release is not a compliance approval and not an agency statement about this library.
- `npm pack` excludes `__pycache__` and `.pyc` files.

## 0.6.1 - 2026-12-28

- Updated test wording while preserving the offline verifier's check for internal names.
- Receipt formats and verification behavior are unchanged from 0.6.0.

## 0.6.0 - 2026-12-28

- Added two-tier PQC receipts, SLH-DSA cold archive, SCITT export, and the offline browser verifier.
