# Security

Report a vulnerability privately to hivibes@agenttavern.si. Include the file or command, the steps to reproduce it locally, and the result you expected. Please do not open a public issue for a vulnerability.

## Scope

This repository is a local CLI and library. It signs and verifies detached ML-DSA-65 signature sidecars. It makes no network calls during sign or verify, stores nothing on a server, and needs no API keys.

Do not commit secret keys. A signature shows that the holder of a private key signed a digest of a file. Anyone with the secret key can sign.

## Receipts and signatures

Receipts are SHA-256 hash-chained tamper-evident receipts, not a SEC Rule 17a-4 compliant recordkeeping archive.

Detached signatures use the v1.1 ML-DSA-65 sidecar specified in this repository. Pass a public key the relying party already trusts. A public key carried inside the sidecar is a hint only.

## Automated checks

These workflows read the repository. They do not commit or merge.

- CodeQL scans JavaScript, Python, and GitHub Actions for code issues.
- gitleaks scans git history for secrets. Pull request comments are turned off.
- OpenSSF Scorecard scores supply-chain practices.
- Dependabot opens weekly update pull requests for npm and GitHub Actions. A person reviews those pull requests.

## Supported versions

Security fixes land on the current package version, 0.7.0, and on `main`.

Not legal advice. Hi Vibes LLC is not a law firm.
