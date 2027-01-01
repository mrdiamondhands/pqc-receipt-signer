# pqc-receipt-signer

<p align="center">
  <a href="llms.txt"><img alt="Docs" src="https://img.shields.io/badge/docs-llms.txt-blue"></a>
  <a href="https://github.com/mrdiamondhands/pqc-receipt-signer/actions/workflows/ci.yml"><img alt="Tests passing" src="https://github.com/mrdiamondhands/pqc-receipt-signer/actions/workflows/ci.yml/badge.svg"></a>
  <a href="https://github.com/mrdiamondhands/pqc-receipt-signer/releases"><img alt="Downloads" src="https://img.shields.io/github/downloads/mrdiamondhands/pqc-receipt-signer/total"></a>
  <a href="https://x.com/HiVibesLLC"><img alt="X" src="https://img.shields.io/badge/X-HiVibesLLC-black"></a>
</p>

<p align="center">
  <a href="#quickstart"><b>Get started</b></a> ·
  <a href="llms.txt">Docs</a> ·
  <a href="https://hivibesllc.com/tools">All Hi Vibes tools</a> ·
  <a href="https://hivibesllc.com/verify">Verify a receipt</a> ·
  <a href="https://x.com/HiVibesLLC">X</a>
</p>

pqc-receipt-signer is a free command-line tool from Hi Vibes LLC. It writes a separate post-quantum signature file next to a SHA-256 receipt, receipt chain, or human override log, so a reviewer can later check that the file did not change and that a named key signed it. The original receipt files stay unchanged. Node.js and Python both sign and verify for real. Package version 0.7.0. Not legal advice.

## Quickstart

Node.js 18 or later, or Python 3.9 or later. Clone this repository, then install the Node dependency.

```bash
npm ci
node cli/pqc-signer.mjs verify --target vectors/targets/receipt.json --sidecar vectors/valid-receipt-node.sig.json --trusted-public-key vectors/test-public-key-a.pem
```

Expected output from a real run of this repository's 0.7.0 source:

```text
{
  "result": "PASS",
  "signature_algorithm": "ML-DSA-65",
  "cryptographic_verification": true,
  "key_trust": "trusted-key-matched",
  "errors": [],
  "warnings": []
}
```

The same check with the Python CLI:

```bash
python3 cli/pqc_signer.py verify --target vectors/targets/receipt.json --sidecar vectors/valid-receipt-python.sig.json --trusted-public-key vectors/test-public-key-b.pem
```

```text
{
  "result": "PASS",
  "signature_algorithm": "ML-DSA-65",
  "cryptographic_verification": true,
  "key_trust": "trusted-key-matched",
  "errors": [],
  "warnings": []
}
```

The Python CLI needs no install step because `dilithium-py` is vendored. Check every bundled vector with `node cli/pqc-signer.mjs verify-vectors` or `python3 cli/pqc_signer.py verify-vectors`. Both commands print `"result": "PASS"` when all 15 cases match their expected results.

## What it does

| Command | Purpose |
|---|---|
| `keygen` | Generate an ML-DSA-65 key pair. The secret key file is written with mode `0600`; existing key files are never overwritten. |
| `sign` | Compute the canonical JSON digests of a receipt, receipt chain, or override log, build the v1.1 signed statement, sign it with ML-DSA-65, and write the sidecar. |
| `verify` | Check the sidecar structure, recompute the target digests, check optional head hash, record count, and tenant, rebuild the signed statement, and verify the ML-DSA-65 signature. |
| `verify-vectors` | Check the bundled test vectors in `vectors/`. |

It implements the v1.1 detached signature sidecar described in [docs/pqc-sidecar-v1.1-spec.md](docs/pqc-sidecar-v1.1-spec.md) and [schemas/receipt-signature-sidecar-v1.1.schema.json](schemas/receipt-signature-sidecar-v1.1.schema.json), the same files published in [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) and [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec). The v1 receipt, chain, and override log files are never modified. The sidecar is a separate `<target>.sig.json` file.

SHA-256 hash-chained tamper-evident receipts with optional detached post-quantum signature sidecar; not a SEC Rule 17a-4 compliant recordkeeping archive.

A documented human-review record, not legal advice.

## Which runtimes verify ML-DSA-65

Both CLIs perform real ML-DSA-65 signing and verification. Neither stubs or simulates a signature.

| Runtime | ML-DSA-65 implementation | License | Keygen | Sign | Verify |
|---|---|---|---|---|---|
| Node.js 18+ | [`@noble/post-quantum`](https://github.com/paulmillr/noble-post-quantum) 0.8.1 (pure JavaScript) | MIT | Yes | Yes | Yes |
| Python 3.9+ | [`dilithium-py`](https://github.com/GiacomoPope/dilithium-py) 1.5.1 (pure Python), vendored unmodified in `vendor/` | MIT | Yes | Yes | Yes |

Signatures made by either CLI verify with the other, and the test suite checks this in both directions for receipts, receipt chains, and override logs. The Python tests also verify a bundled signature with OpenSSL 3.5 or later when that OpenSSL is installed, as a third independent check.

The v1.1 schema also allows `ML-DSA-87`, `SLH-DSA-SHA2-128s`, `SLH-DSA-SHA2-256s`, and `Ed25519+ML-DSA-65`. This release signs and verifies `ML-DSA-65` only. A sidecar with another allowed algorithm passes the structural checks and then fails verification with a clear "verifies ML-DSA-65 only" message.

ML-DSA-65 is used in pure mode with an empty context string, as the spec requires.

## Usage

```bash
# 1. Generate keys (keep the secret key offline; never commit it)
node cli/pqc-signer.mjs keygen --out-dir keys
python3 cli/pqc_signer.py keygen --out-dir keys

# 2. Sign a receipt chain (writes chain.json.sig.json by default)
node cli/pqc-signer.mjs sign --target chain.json --secret-key keys/ml-dsa-65.secret.pem
python3 cli/pqc_signer.py sign --target chain.json --secret-key keys/ml-dsa-65.secret.pem --sha384

# 3. Verify with the public key you already trust
node cli/pqc-signer.mjs verify --target chain.json --sidecar chain.json.sig.json --trusted-public-key keys/ml-dsa-65.public.pem
python3 cli/pqc_signer.py verify --target chain.json --sidecar chain.json.sig.json --trusted-public-key keys/ml-dsa-65.public.pem

# 4. Check the bundled vectors
python3 cli/pqc_signer.py verify-vectors
node cli/pqc-signer.mjs verify-vectors
```

Options for `sign`: `--kind receipt|receipt-chain|override-log` (detected automatically when omitted), `--out FILE`, `--signed-at YYYY-MM-DDTHH:MM:SSZ` (fixed time, useful for reproducible output), `--sha384` (also record `target_receipt_sha384`), and `--key-id ID`.

Exit codes: `0` pass, `1` verification failed, `2` input or usage error.

## Key files

- Public key: SPKI PEM (`-----BEGIN PUBLIC KEY-----`) using the `id-ml-dsa-65` algorithm identifier, readable by OpenSSL 3.5+. Verification also accepts the raw 1952-byte public key in standard base64.
- Secret key: the raw 4032-byte FIPS 204 secret key in base64 inside a `-----BEGIN ML-DSA-65 SECRET KEY-----` PEM block. Both CLIs read and write this format.
- `public_key_id`: by default, the first 32 hex characters of SHA-256 over the raw public key bytes.

## What is hashed and signed

Canonical JSON is the v1 rule set: UTF-8, object keys sorted by Unicode code point, compact separators, non-ASCII kept as UTF-8, integers only. Both CLIs reject duplicate object keys when reading JSON.

`target_receipt_sha256` is SHA-256 over the canonical JSON of the whole target file. The signature covers the canonical JSON of the signed statement from spec section 4: `schema_version`, `target_kind`, `target_receipt_sha256`, `target_receipt_sha384` (only if present), `signature_algorithm`, `public_key_id`, and `signed_at_utc`.

## Verification order

1. Verify the v1 target with the v1 verifier from `sha256-compliance-receipts` or `human-override-log-spec`. This tool does not replace that step; a sidecar cannot repair a broken chain.
2. Recompute the target digests and compare `target_receipt_sha256` (and `target_receipt_sha384` if present).
3. Compare `target_head_hash` and `target_record_count` if present.
4. Compare `tenant_id` if present and the target has a tenant.
5. Rebuild the signed statement and verify the ML-DSA-65 signature.
6. Check `scope_notice`.

**Key trust.** A public key carried inside the sidecar is a hint only, because anyone can attach their own key. Pass `--trusted-public-key` with a key the relying party already trusts. Without it, verification still checks the signature against the embedded key, reports `"key_trust": "embedded-key-only"`, and prints a warning.

## Test vectors

`vectors/index.json` lists 15 cases: 5 expected `PASS` and 10 expected `FAIL`. The targets in `vectors/targets/` are the published v1 example receipt chain, its first receipt, and the published v1 example override log. Sidecars were signed by the Python CLI or the Node CLI, as named in each file. Only public test keys are stored (`vectors/test-public-key-a.pem`, `vectors/test-public-key-b.pem`). No secret key is stored in this repository.

| Case | Expected |
|---|---|
| valid-chain-python-signed, valid-receipt-node-signed, valid-receipt-python-signed, valid-override-log-node-signed, valid-chain-embedded-key-only | PASS |
| tampered-target, tampered-signed-at, tampered-signature, wrong-trusted-key, unknown-field, wrong-kind, wrong-tenant, wrong-head-hash, missing-scope-notice, unsupported-algorithm | FAIL |

## Close the PQC discovery gap (cdxgen / CBOMkit to a signed receipt)

Discovery tools such as [`cdxgen`](https://github.com/cdxgen/cdxgen) (`--policy cnsa-2.0`) and [IBM CBOMkit](https://github.com/cbomkit/cbomkit) produce a CycloneDX Cryptography Bill of Materials (CBOM). A CBOM lists the cryptography in use, but on its own it carries no signature that a reviewer can check later. `cli/hybrid-gap-closers.mjs` closes that step:

1. `cbom-attest` wraps the CBOM as an [in-toto Statement v1](https://github.com/in-toto/attestation/blob/main/spec/predicates/cyclonedx.md) with `predicateType` `https://cyclonedx.org/bom`. The subject digest is SHA-256 over the canonical JSON of the CBOM.
2. `sign` writes a detached sidecar whose required signature is NIST FIPS 204 ML-DSA-65. Signing fails if ML-DSA-65 is unavailable. There is no silent fallback to Ed25519-only.
3. `verify` recomputes the CBOM digest, checks the subject digest, and checks the ML-DSA-65 signature against a public key the reviewer already trusts. Pass/fail is based on ML-DSA-65 and the SHA-256 digest.

The same helper signs a resolved human-approval decision, for example an Open Agent Control Plane (OACP) `SUSPEND_FOR_APPROVAL` decision after a named person approved or rejected it. The OACP v0.1 reference implementation signs with a shared HMAC-SHA256 key, which anyone holding that key can also forge. An ML-DSA-65 sidecar can be checked by a third party using only public keys.

Ed25519 is a legacy classical algorithm. The 30 December 2026 USG Follow-Up Joint Statement on Post-Quantum Cryptography from ODNI, ONCD, NSA, CISA, and NIST names prime-field elliptic curves other than P-384 or P-521, including ECDSA P-256 and Ed25519, for accelerated migration ([NIST copy of the statement](https://www.nist.gov/news-events/news/2026/12/usg-follow-joint-statement-post-quantum-cryptography); [CyberScoop coverage](https://cyberscoop.com/federal-agencies-warn-mitigate-encryption-algorithms-post-quantum-immediately/)). This library does not treat Ed25519 as protection. New receipts omit Ed25519 unless `--legacy-ed25519` is set for compatibility. Older hybrid receipts still verify when ML-DSA-65 and the digest check pass; the Ed25519 leg is labeled `legacy/classical`. A receipt with only an Ed25519 signature fails, with a warning. `--strict` also fails a hybrid receipt whose legacy Ed25519 leg is missing or does not verify. This is not a compliance approval and not an agency statement about this library.

```bash
# Keys (keep secret keys offline; never commit them)
node cli/pqc-signer.mjs keygen --out-dir keys
python3 cli/pqc_signer.py keygen --out-dir keys

# CBOM -> in-toto attestation -> ML-DSA-65 sidecar -> verify
node cli/hybrid-gap-closers.mjs cbom-attest --cbom examples/cbom/cyclonedx-1.6-cbom.sample.json --out cbom.intoto.json
node cli/hybrid-gap-closers.mjs sign --target cbom.intoto.json --kind cbom-attestation \
  --ml-dsa-secret-key keys/ml-dsa-65.secret.pem
node cli/hybrid-gap-closers.mjs verify --target cbom.intoto.json --sidecar cbom.intoto.json.hybrid.sig.json \
  --trusted-ml-dsa-public-key keys/ml-dsa-65.public.pem
python3 cli/hybrid_gap_closers.py sign --target cbom.intoto.json --kind cbom-attestation \
  --ml-dsa-secret-key keys/ml-dsa-65.secret.pem
python3 cli/hybrid_gap_closers.py verify --target cbom.intoto.json --sidecar cbom.intoto.json.hybrid.sig.json \
  --trusted-ml-dsa-public-key keys/ml-dsa-65.public.pem

# Optional legacy Ed25519 add-on, for compatibility only. It is not protection.
node cli/hybrid-gap-closers.mjs keygen-ed25519 --out-dir keys
node cli/hybrid-gap-closers.mjs sign --target cbom.intoto.json --kind cbom-attestation \
  --ml-dsa-secret-key keys/ml-dsa-65.secret.pem --legacy-ed25519 --ed25519-secret-key keys/ed25519.secret.pem

# Human approval decision (OACP SUSPEND_FOR_APPROVAL resolved by a named reviewer)
node cli/hybrid-gap-closers.mjs sign --target examples/oacp/suspend-for-approval.sample.json --kind human-approval \
  --ml-dsa-secret-key keys/ml-dsa-65.secret.pem
node cli/hybrid-gap-closers.mjs verify --target examples/oacp/suspend-for-approval.sample.json \
  --sidecar examples/oacp/suspend-for-approval.sample.json.hybrid.sig.json \
  --trusted-ml-dsa-public-key keys/ml-dsa-65.public.pem
```

The helper refuses a CycloneDX file with no `cryptographic-asset` component, and refuses an approval decision that no named person has resolved yet. The existing v1.1 ML-DSA-65 CLI and its vectors are unchanged.

## Two-tier PQC receipts, SCITT export, and offline browser verifier

**Hot path.** `cli/two-tier-receipts.mjs` and `cli/two_tier_receipts.py` build a multi-hop sub-agent chain in which each hop stores only a 32-byte SHA-256 digest of the hop before it. Chain size grows by a constant per hop, so signature size does not multiply across a delegation chain. The head is sealed once with a required ML-DSA-65 (FIPS 204) signature, and an optional anti-rubber-stamp human review proof (`payload_hash`, `reviewer_dwell_ms`, `override_authority`) is bound into that seal. Ed25519 is off unless `--legacy-ed25519` is set. The design is aligned to the two-tier model in IETF `draft-durga-pquip-pqc-agentic-delegation-01`. That draft chains SHAKE256 digests; this profile uses SHA-256, the same hash as the v1 receipt chains, so it is an alignment and not a claim of byte-level conformance.

**Cold path.** A long-horizon archival envelope over the sealed receipt, signed with a stateless hash-based SLH-DSA parameter set (NIST FIPS 205, default `SLH-DSA-SHAKE-128f`).

**SCITT export.** A deterministic JSON statement, ready to serve as the payload of a COSE_Sign1 Signed Statement, that binds the sealed receipt and optional mandate or x402 payment references. Aligned to IETF `draft-romo-scitt-agentic-commerce-receipts-01`. No proprietary blockchain or ledger is used or required.

**Offline browser verifier.** [verifier.html](verifier.html) is one self-contained file. Open it locally, drop in a receipt, chain, override log, sidecar, sealed two-tier chain, archive envelope, or SCITT export, and it checks the SHA-256 chain and the ML-DSA-65 and SLH-DSA signatures in the browser. A legacy Ed25519 signature is labeled classical and is not the pass/fail verdict. It makes no network requests and uploads nothing.

```bash
node cli/two-tier-receipts.mjs hot-chain --hops hops.json --out chain.json
python3 cli/two_tier_receipts.py hot-chain --hops hops.json --out chain.json
node cli/two-tier-receipts.mjs seal --chain chain.json --ml-dsa-secret-key keys/ml-dsa-65.secret.pem --out sealed.json
python3 cli/two_tier_receipts.py seal --chain chain.json --ml-dsa-secret-key keys/ml-dsa-65.secret.pem --out sealed.json
node cli/two-tier-receipts.mjs verify-sealed --sealed sealed.json --trusted-ml-dsa-public-key keys/ml-dsa-65.public.pem
python3 cli/two_tier_receipts.py verify-sealed --sealed sealed.json --trusted-ml-dsa-public-key keys/ml-dsa-65.public.pem
node cli/two-tier-receipts.mjs keygen-slh-dsa --out-dir keys
node cli/two-tier-receipts.mjs archive --sealed sealed.json --slh-dsa-secret-key keys/slh-dsa-shake-128f.secret.b64 --out archive.json
node cli/two-tier-receipts.mjs verify-archive --envelope archive.json --trusted-slh-dsa-public-key keys/slh-dsa-shake-128f.public.b64 --sealed sealed.json
node cli/two-tier-receipts.mjs scitt-export --sealed sealed.json --mandate-ref MANDATE --x402-payment-ref PAYMENT --out scitt.json
```

SHA-256 hash-chained tamper-evident receipts (not a SEC Rule 17a-4 compliant recordkeeping archive).

## Tests

```bash
python3 -m pip install ruff jsonschema
python3 -m ruff check cli tests scripts
node scripts/lint-node.mjs
python3 -m unittest discover -s tests -v
node --test tests/*.mjs
python3 tests/validate_schema.py
python3 scripts/check_readme_standard.py --no-hosted-table
```

## Limits

- A signature shows that the holder of a private key signed a digest of a file. It does not make the file a regulatory archive, and it is not legal advice.
- These libraries are reference implementations. `dilithium-py` describes itself as a learning and prototyping implementation and is not constant-time; review the library choice before production signing.
- Protect secret keys. Anyone with the secret key can sign.
- Receipts are SHA-256 hash-chained tamper-evident receipts. They are not a SEC Rule 17a-4 compliant recordkeeping archive.
- Not legal advice. Hi Vibes LLC is not a law firm.

## Security

See [SECURITY.md](SECURITY.md) to report a vulnerability privately.

## Related Hi Vibes tools

| Tool | What it does |
|---|---|
| [hi-vibes-compliance-mcp](https://github.com/mrdiamondhands/hi-vibes-compliance-mcp) | Read-only MCP server for AI hiring scope checks and citation format checks |
| [sha256-compliance-receipts](https://github.com/mrdiamondhands/sha256-compliance-receipts) | SHA-256 hash-chained receipts and an offline verifier |
| [human-override-log-spec](https://github.com/mrdiamondhands/human-override-log-spec) | Records who owns each decision and every human override |
| [agent-delegation-manifest](https://github.com/mrdiamondhands/agent-delegation-manifest) | Records who delegated what to an agent and who can stop it |
| [mcp-tool-manifest-auditor](https://github.com/mrdiamondhands/mcp-tool-manifest-auditor) | Read-only audit of MCP tool manifests |
| [eval-guardrail-hitl-adapter](https://github.com/mrdiamondhands/eval-guardrail-hitl-adapter) | Turns eval and guardrail failures into human-review tickets |

## Contributing

See [CONTRIBUTING.md](CONTRIBUTING.md).

## License

MIT. See [LICENSE](LICENSE).

Published by Hi Vibes LLC · [hivibesllc.com](https://hivibesllc.com)

## Want a person to review your setup?

The $495 Hi Vibes AI agent audit checks how your AI agents are set up, what they can do, who approves their actions, and how they are stopped, and gives you a written report. [Pay by card for the $495 audit](https://buy.stripe.com/bJeeVcdgh4YLcVW5LJ3kt3s). Details: [hivibesllc.com](https://hivibesllc.com).
