#!/usr/bin/env python3
"""pqc-receipt-signer (Python): detached NIST FIPS 204 ML-DSA-65 signature sidecars.

Implements the v1.1 detached post-quantum signature sidecar from
docs/pqc-sidecar-v1.1-spec.md for sha256-compliance-receipts (receipts and
receipt chains) and human-override-log-spec (override logs).

ML-DSA-65 signing and verification use dilithium-py (pure Python, MIT), a real
FIPS 204 implementation. Nothing here stubs or simulates a signature.

Commands: keygen, sign, verify, verify-vectors

SHA-256 hash-chained tamper-evident receipts with optional detached
post-quantum signature sidecar; not a SEC Rule 17a-4 compliant recordkeeping
archive, not a certification.
"""
from __future__ import annotations

import argparse
import base64
import binascii
import datetime as _dt
import hashlib
import json
import os
import re
import sys
from pathlib import Path
from typing import Any

# dilithium-py 1.5.1 (MIT) is vendored under vendor/ so no install step is needed.
# An installed copy of dilithium-py is used if the vendored copy is missing.
sys.path.insert(0, str(Path(__file__).resolve().parent.parent / "vendor"))
try:
    from dilithium_py.ml_dsa import ML_DSA_65
except ImportError:  # pragma: no cover - reported at runtime
    ML_DSA_65 = None

VERSION = "0.7.0"
ALGORITHM = "ML-DSA-65"
SCHEMA_VERSION = "1.1-sidecar"
SCOPE_NOTICE = (
    "SHA-256 hash-chained tamper-evident receipts with optional detached "
    "post-quantum signature sidecar; not a SEC Rule 17a-4 compliant "
    "recordkeeping archive, not a certification."
)
MAX_SAFE_INT = 9007199254740991
PK_LEN = 1952
SK_LEN = 4032
SIG_LEN = 3309
TARGET_KINDS = ("receipt", "receipt-chain", "override-log", "tool-manifest")
ALLOWED_ALGORITHMS = (
    "ML-DSA-65",
    "ML-DSA-87",
    "SLH-DSA-SHA2-128s",
    "SLH-DSA-SHA2-256s",
    "Ed25519+ML-DSA-65",
)
SIDECAR_FIELDS = {
    "schema_version",
    "target_kind",
    "target_schema_version",
    "tenant_id",
    "target_receipt_sha256",
    "target_receipt_sha384",
    "target_head_hash",
    "target_record_count",
    "signature_algorithm",
    "public_key_id",
    "public_key_pem_or_b64",
    "signature_b64",
    "signed_at_utc",
    "scope_notice",
}
SIDECAR_REQUIRED = (
    "schema_version",
    "target_kind",
    "target_receipt_sha256",
    "signature_algorithm",
    "public_key_id",
    "public_key_pem_or_b64",
    "signature_b64",
    "signed_at_utc",
    "scope_notice",
)
RE_SHA256 = re.compile(r"^[0-9a-f]{64}$")
RE_SHA384 = re.compile(r"^[0-9a-f]{96}$")
RE_TENANT = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$")
RE_KEY_ID = re.compile(r"^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$")
RE_TIME = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
RE_B64 = re.compile(r"^[A-Za-z0-9+/]+={0,2}$")

# SubjectPublicKeyInfo prefix for id-ml-dsa-65 (2.16.840.1.101.3.4.3.18), RFC 9881.
SPKI_PREFIX = bytes.fromhex("308207b2300b0609608648016503040312038207a100")
SECRET_LABEL = "ML-DSA-65 SECRET KEY"
PUBLIC_LABEL = "PUBLIC KEY"

ROOT = Path(__file__).resolve().parent.parent


class SignerError(ValueError):
    """Input, format, or usage error (exit code 2)."""


# ---------------------------------------------------------------- canonical JSON

def _assert_json_value(value: Any, path: str) -> None:
    if value is None or isinstance(value, str) or isinstance(value, bool):
        return
    if isinstance(value, int):
        if abs(value) > MAX_SAFE_INT:
            raise SignerError(f"{path}: integer is outside the safe range for cross-language hashing")
        return
    if isinstance(value, float):
        if value != value or value in (float("inf"), float("-inf")):
            raise SignerError(f"{path}: non-finite numbers are not allowed")
        if value == 0.0:
            return
        if value.is_integer() and abs(value) <= MAX_SAFE_INT:
            return
        raise SignerError(f"{path}: non-integer numbers are not allowed in canonical JSON")
    if isinstance(value, list):
        for i, item in enumerate(value):
            _assert_json_value(item, f"{path}[{i}]")
        return
    if isinstance(value, dict):
        for key, item in value.items():
            if not isinstance(key, str):
                raise SignerError(f"{path}: object keys must be strings")
            _assert_json_value(item, f"{path}.{key}")
        return
    raise SignerError(f"{path}: unsupported JSON value type {type(value).__name__}")


def _normalize_numbers(value: Any) -> Any:
    if isinstance(value, bool) or value is None or isinstance(value, str):
        return value
    if isinstance(value, float):
        if value == 0.0:
            return 0
        if value.is_integer():
            return int(value)
        return value
    if isinstance(value, list):
        return [_normalize_numbers(item) for item in value]
    if isinstance(value, dict):
        return {key: _normalize_numbers(item) for key, item in value.items()}
    return value


def canonical_json(obj: Any) -> str:
    """v1 canonical JSON: UTF-8, keys sorted by code point, compact separators."""
    _assert_json_value(obj, "$")
    return json.dumps(_normalize_numbers(obj), sort_keys=True, separators=(",", ":"), ensure_ascii=False)


def canonical_bytes(obj: Any) -> bytes:
    return canonical_json(obj).encode("utf-8")


def _no_duplicate_keys(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for key, value in pairs:
        if key in out:
            raise SignerError(f"duplicate object key {json.dumps(key)}")
        out[key] = value
    return out


def load_json(path: str | Path) -> Any:
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError as exc:
        raise SignerError(f"cannot read {path}: {exc.strerror}") from exc
    except UnicodeDecodeError as exc:
        raise SignerError(f"{path}: not valid UTF-8") from exc
    try:
        return json.loads(text, object_pairs_hook=_no_duplicate_keys)
    except json.JSONDecodeError as exc:
        raise SignerError(f"{path}: invalid JSON: {exc.msg} at line {exc.lineno}") from exc


def write_json(path: str | Path, obj: Any, mode: int | None = None) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    p = Path(path)
    if mode is None:
        p.write_text(text, encoding="utf-8")
    else:
        fd = os.open(str(p), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, mode)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write(text)
        os.chmod(str(p), mode)


# ---------------------------------------------------------------- targets

def detect_target_kind(target: Any) -> str:
    if not isinstance(target, dict):
        raise SignerError("target must be a JSON object (a receipt, a receipt chain, an override log, or a tool manifest)")
    if isinstance(target.get("receipts"), list):
        return "receipt-chain"
    if isinstance(target.get("records"), list):
        return "override-log"
    if "receipt_hash" in target:
        return "receipt"
    if isinstance(target.get("tools"), list):
        return "tool-manifest"
    raise SignerError("cannot detect target kind; pass --kind receipt, receipt-chain, override-log, or tool-manifest")


def target_tenant(target: dict[str, Any], kind: str) -> str | None:
    if isinstance(target.get("tenant_id"), str):
        return target["tenant_id"]
    if kind == "override-log":
        tenants = {r.get("tenant_id") for r in target.get("records", []) if isinstance(r, dict) and "tenant_id" in r}
        if len(tenants) == 1:
            only = tenants.pop()
            return only if isinstance(only, str) else None
    return None


def target_count(target: dict[str, Any], kind: str) -> int | None:
    if kind == "receipt-chain" and isinstance(target.get("receipt_count"), int):
        return target["receipt_count"]
    if kind == "override-log" and isinstance(target.get("record_count"), int):
        return target["record_count"]
    return None


def target_digests(target: Any) -> tuple[str, str]:
    data = canonical_bytes(target)
    return hashlib.sha256(data).hexdigest(), hashlib.sha384(data).hexdigest()


# ---------------------------------------------------------------- keys

def _require_backend() -> None:
    if ML_DSA_65 is None:
        raise SignerError("dilithium-py is not available; restore the vendored copy in vendor/ or install dilithium-py==1.5.1")


def public_key_id_for(pk: bytes) -> str:
    return hashlib.sha256(pk).hexdigest()[:32]


def _pem(label: str, der: bytes) -> str:
    b64 = base64.b64encode(der).decode("ascii")
    lines = [b64[i : i + 64] for i in range(0, len(b64), 64)]
    return f"-----BEGIN {label}-----\n" + "\n".join(lines) + f"\n-----END {label}-----\n"


def _read_pem_or_b64(text: str) -> tuple[str | None, bytes]:
    text = text.strip()
    label = None
    if text.startswith("-----BEGIN"):
        m = re.match(r"^-----BEGIN ([A-Z0-9 \-]+)-----([A-Za-z0-9+/=\s]+)-----END \1-----$", text)
        if not m:
            raise SignerError("malformed PEM block")
        label = m.group(1)
        text = re.sub(r"\s+", "", m.group(2))
    else:
        text = re.sub(r"\s+", "", text)
    try:
        return label, base64.b64decode(text, validate=True)
    except (binascii.Error, ValueError) as exc:
        raise SignerError("key is not valid base64 or PEM") from exc


def decode_public_key(value: str) -> bytes:
    """Accept a raw ML-DSA-65 public key (base64) or an SPKI PEM / base64."""
    _, data = _read_pem_or_b64(value)
    if len(data) == PK_LEN:
        return data
    if len(data) == len(SPKI_PREFIX) + PK_LEN and data.startswith(SPKI_PREFIX):
        return data[len(SPKI_PREFIX) :]
    raise SignerError(f"public key must be a {PK_LEN}-byte ML-DSA-65 key or its SPKI encoding")


def encode_public_key_spki_pem(pk: bytes) -> str:
    return _pem(PUBLIC_LABEL, SPKI_PREFIX + pk)


def decode_secret_key(text: str) -> bytes:
    _, data = _read_pem_or_b64(text)
    if len(data) != SK_LEN:
        raise SignerError(f"secret key must be the {SK_LEN}-byte ML-DSA-65 secret key in PEM or base64")
    return data


def keygen(out_dir: str | Path, name: str = "ml-dsa-65") -> dict[str, str]:
    _require_backend()
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    secret_path = out / f"{name}.secret.pem"
    public_path = out / f"{name}.public.pem"
    for p in (secret_path, public_path):
        if p.exists():
            raise SignerError(f"refusing to overwrite existing key file {p}")
    pk, sk = ML_DSA_65.keygen()
    fd = os.open(str(secret_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "w", encoding="ascii") as fh:
        fh.write(_pem(SECRET_LABEL, sk))
    os.chmod(str(secret_path), 0o600)
    public_path.write_text(encode_public_key_spki_pem(pk), encoding="ascii")
    return {
        "algorithm": ALGORITHM,
        "public_key_id": public_key_id_for(pk),
        "secret_key_file": str(secret_path),
        "public_key_file": str(public_path),
    }


# ---------------------------------------------------------------- sidecar

def _valid_time(value: str) -> bool:
    if not RE_TIME.match(value):
        return False
    try:
        _dt.datetime.strptime(value, "%Y-%m-%dT%H:%M:%SZ")
    except ValueError:
        return False
    return True


def utc_now() -> str:
    return _dt.datetime.now(_dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def validate_sidecar_shape(sidecar: Any) -> list[str]:
    """Structural checks matching schemas/receipt-signature-sidecar-v1.1.schema.json."""
    errors: list[str] = []
    if not isinstance(sidecar, dict):
        return ["sidecar: must be a JSON object"]
    for key in sorted(set(sidecar) - SIDECAR_FIELDS):
        errors.append(f"sidecar: unknown field {json.dumps(key)}")
    for key in SIDECAR_REQUIRED:
        if key not in sidecar:
            errors.append(f"sidecar: missing required field {key}")
    if errors:
        return errors
    if sidecar["schema_version"] != SCHEMA_VERSION:
        errors.append('sidecar: schema_version must be "1.1-sidecar"')
    if sidecar["target_kind"] not in TARGET_KINDS:
        errors.append("sidecar: target_kind must be receipt, receipt-chain, override-log, or tool-manifest")
    if "target_schema_version" in sidecar and sidecar["target_schema_version"] != "1.0":
        errors.append('sidecar: target_schema_version must be "1.0"')
    if "tenant_id" in sidecar and not (isinstance(sidecar["tenant_id"], str) and RE_TENANT.match(sidecar["tenant_id"])):
        errors.append("sidecar: tenant_id has an invalid format")
    if not (isinstance(sidecar["target_receipt_sha256"], str) and RE_SHA256.match(sidecar["target_receipt_sha256"])):
        errors.append("sidecar: target_receipt_sha256 must be 64 lowercase hex characters")
    if "target_receipt_sha384" in sidecar and not (
        isinstance(sidecar["target_receipt_sha384"], str) and RE_SHA384.match(sidecar["target_receipt_sha384"])
    ):
        errors.append("sidecar: target_receipt_sha384 must be 96 lowercase hex characters")
    if "target_head_hash" in sidecar and not (
        isinstance(sidecar["target_head_hash"], str) and RE_SHA256.match(sidecar["target_head_hash"])
    ):
        errors.append("sidecar: target_head_hash must be 64 lowercase hex characters")
    if "target_record_count" in sidecar and not (
        isinstance(sidecar["target_record_count"], int)
        and not isinstance(sidecar["target_record_count"], bool)
        and sidecar["target_record_count"] >= 0
    ):
        errors.append("sidecar: target_record_count must be a non-negative integer")
    if sidecar["signature_algorithm"] not in ALLOWED_ALGORITHMS:
        errors.append("sidecar: signature_algorithm is not one of the v1.1 algorithms")
    if not (isinstance(sidecar["public_key_id"], str) and RE_KEY_ID.match(sidecar["public_key_id"])):
        errors.append("sidecar: public_key_id has an invalid format")
    if not (isinstance(sidecar["public_key_pem_or_b64"], str) and sidecar["public_key_pem_or_b64"]):
        errors.append("sidecar: public_key_pem_or_b64 must be a non-empty string")
    if not (isinstance(sidecar["signature_b64"], str) and RE_B64.match(sidecar["signature_b64"])):
        errors.append("sidecar: signature_b64 must be standard base64")
    if not (isinstance(sidecar["signed_at_utc"], str) and _valid_time(sidecar["signed_at_utc"])):
        errors.append("sidecar: signed_at_utc must be YYYY-MM-DDTHH:MM:SSZ")
    if sidecar["scope_notice"] != SCOPE_NOTICE:
        errors.append("sidecar: scope_notice does not match the v1.1 text")
    return errors


def signed_statement(sidecar: dict[str, Any]) -> dict[str, Any]:
    """Spec section 4: the object whose canonical JSON bytes are signed."""
    stmt = {
        "schema_version": sidecar["schema_version"],
        "target_kind": sidecar["target_kind"],
        "target_receipt_sha256": sidecar["target_receipt_sha256"],
        "signature_algorithm": sidecar["signature_algorithm"],
        "public_key_id": sidecar["public_key_id"],
        "signed_at_utc": sidecar["signed_at_utc"],
    }
    if "target_receipt_sha384" in sidecar:
        stmt["target_receipt_sha384"] = sidecar["target_receipt_sha384"]
    return stmt


def sign_target(
    target: Any,
    secret_key: bytes,
    *,
    kind: str | None = None,
    signed_at: str | None = None,
    with_sha384: bool = False,
    key_id: str | None = None,
) -> dict[str, Any]:
    _require_backend()
    detected = detect_target_kind(target)
    if kind is None:
        kind = detected
    elif kind != detected:
        raise SignerError(f"--kind {kind} does not match the target, which looks like {detected}")
    pk = ML_DSA_65.pk_from_sk(secret_key)
    sha256_hex, sha384_hex = target_digests(target)
    sidecar: dict[str, Any] = {
        "schema_version": SCHEMA_VERSION,
        "target_kind": kind,
        "target_schema_version": "1.0",
    }
    tenant = target_tenant(target, kind)
    if tenant is not None and RE_TENANT.match(tenant):
        sidecar["tenant_id"] = tenant
    sidecar["target_receipt_sha256"] = sha256_hex
    if with_sha384:
        sidecar["target_receipt_sha384"] = sha384_hex
    if kind in ("receipt-chain", "override-log") and isinstance(target.get("head_hash"), str) and RE_SHA256.match(target["head_hash"]):
        sidecar["target_head_hash"] = target["head_hash"]
    count = target_count(target, kind)
    if count is not None:
        sidecar["target_record_count"] = count
    sidecar["signature_algorithm"] = ALGORITHM
    sidecar["public_key_id"] = key_id or public_key_id_for(pk)
    if not RE_KEY_ID.match(sidecar["public_key_id"]):
        raise SignerError("public key id has an invalid format")
    sidecar["public_key_pem_or_b64"] = encode_public_key_spki_pem(pk)
    when = signed_at or utc_now()
    if not _valid_time(when):
        raise SignerError("signed_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ")
    sidecar["signed_at_utc"] = when
    sidecar["scope_notice"] = SCOPE_NOTICE
    signature = ML_DSA_65.sign(secret_key, canonical_bytes(signed_statement(sidecar)), ctx=b"")
    sidecar["signature_b64"] = base64.b64encode(signature).decode("ascii")
    problems = validate_sidecar_shape(sidecar)
    if problems:
        raise SignerError("; ".join(problems))
    return sidecar


def verify_sidecar(target: Any, sidecar: Any, trusted_public_key: bytes | None = None) -> dict[str, Any]:
    """Verification steps 2 to 6 of spec section 6 (step 1 is the v1 verifier)."""
    errors = validate_sidecar_shape(sidecar)
    warnings: list[str] = []
    report: dict[str, Any] = {
        "result": "FAIL",
        "signature_algorithm": sidecar.get("signature_algorithm") if isinstance(sidecar, dict) else None,
        "cryptographic_verification": False,
        "key_trust": "not-checked",
        "errors": errors,
        "warnings": warnings,
    }
    if errors:
        return report
    try:
        detected = detect_target_kind(target)
    except SignerError as exc:
        errors.append(str(exc))
        return report
    kind = sidecar["target_kind"]
    if detected != kind:
        errors.append(f"target_kind is {kind}, but the target looks like {detected}")
    sha256_hex, sha384_hex = target_digests(target)
    if sha256_hex != sidecar["target_receipt_sha256"]:
        errors.append("target_receipt_sha256 does not match the canonical JSON of the target")
    if "target_receipt_sha384" in sidecar and sha384_hex != sidecar["target_receipt_sha384"]:
        errors.append("target_receipt_sha384 does not match the canonical JSON of the target")
    if "target_head_hash" in sidecar and target.get("head_hash") != sidecar["target_head_hash"]:
        errors.append("target_head_hash does not match the target head_hash")
    if "target_record_count" in sidecar:
        count = target_count(target, detected)
        if count is None and detected == "receipt":
            count = 1
        if count != sidecar["target_record_count"]:
            errors.append("target_record_count does not match the target")
    if "tenant_id" in sidecar:
        tenant = target_tenant(target, detected)
        if tenant is not None and tenant != sidecar["tenant_id"]:
            errors.append("tenant_id does not match the target tenant")

    algorithm = sidecar["signature_algorithm"]
    if algorithm != ALGORITHM:
        errors.append(
            f"signature_algorithm {algorithm} is allowed by the v1.1 schema, but this tool verifies ML-DSA-65 only"
        )
        return report
    try:
        embedded = decode_public_key(sidecar["public_key_pem_or_b64"])
    except SignerError as exc:
        errors.append(f"public_key_pem_or_b64: {exc}")
        return report
    try:
        signature = base64.b64decode(sidecar["signature_b64"], validate=True)
    except (binascii.Error, ValueError):
        errors.append("signature_b64 is not valid base64")
        return report
    if len(signature) != SIG_LEN:
        errors.append(f"signature must be {SIG_LEN} bytes for ML-DSA-65, got {len(signature)}")
        return report

    key = embedded
    if trusted_public_key is not None:
        if trusted_public_key != embedded:
            errors.append("the public key in the sidecar differs from the trusted public key")
        key = trusted_public_key
        if sidecar["public_key_id"] != public_key_id_for(trusted_public_key):
            errors.append("public_key_id does not match the trusted public key")
        report["key_trust"] = "trusted-key-matched" if not any("trusted" in e for e in errors) else "trusted-key-mismatch"
    else:
        if sidecar["public_key_id"] != public_key_id_for(embedded):
            warnings.append("public_key_id is not the default id derived from the embedded public key")
        report["key_trust"] = "embedded-key-only"
        warnings.append(
            "no trusted public key supplied: the key inside the sidecar is a hint only; "
            "compare it with a key published or delivered separately"
        )

    _require_backend()
    ok = bool(ML_DSA_65.verify(key, canonical_bytes(signed_statement(sidecar)), signature, ctx=b""))
    report["cryptographic_verification"] = ok
    if not ok:
        errors.append("ML-DSA-65 signature verification failed")
    report["result"] = "PASS" if not errors else "FAIL"
    return report


# ---------------------------------------------------------------- vectors

def verify_vectors(vectors_dir: str | Path | None = None) -> tuple[bool, list[dict[str, Any]]]:
    vdir = Path(vectors_dir) if vectors_dir else ROOT / "vectors"
    index = load_json(vdir / "index.json")
    results = []
    all_ok = True
    for case in index["cases"]:
        target = load_json(vdir / case["target"])
        sidecar = load_json(vdir / case["sidecar"])
        trusted = None
        if case.get("trusted_public_key"):
            trusted = decode_public_key((vdir / case["trusted_public_key"]).read_text(encoding="ascii"))
        report = verify_sidecar(target, sidecar, trusted)
        ok = report["result"] == case["expect"]
        all_ok = all_ok and ok
        results.append({"case": case["name"], "expect": case["expect"], "got": report["result"], "ok": ok})
    return all_ok, results


# ---------------------------------------------------------------- CLI

def _print(obj: Any) -> None:
    print(json.dumps(obj, indent=2, ensure_ascii=False))


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="pqc_signer.py", description="Detached ML-DSA-65 signature sidecars (v1.1).")
    parser.add_argument("--version", action="version", version=VERSION)
    sub = parser.add_subparsers(dest="command", required=True)

    p_key = sub.add_parser("keygen", help="generate an ML-DSA-65 key pair")
    p_key.add_argument("--out-dir", default="keys")
    p_key.add_argument("--name", default="ml-dsa-65")

    p_sign = sub.add_parser("sign", help="sign a target file and write <target>.sig.json")
    p_sign.add_argument("--target", required=True)
    p_sign.add_argument("--secret-key", required=True)
    p_sign.add_argument("--kind", choices=TARGET_KINDS)
    p_sign.add_argument("--out")
    p_sign.add_argument("--signed-at", help="fixed UTC time YYYY-MM-DDTHH:MM:SSZ (default: now)")
    p_sign.add_argument("--sha384", action="store_true", help="also record target_receipt_sha384")
    p_sign.add_argument("--key-id", help="custom public_key_id (default: first 32 hex of SHA-256 of the raw public key)")

    p_ver = sub.add_parser("verify", help="verify a target file against its sidecar")
    p_ver.add_argument("--target", required=True)
    p_ver.add_argument("--sidecar", required=True)
    p_ver.add_argument("--trusted-public-key", help="public key file the relying party trusts")

    p_vec = sub.add_parser("verify-vectors", help="check the bundled test vectors")
    p_vec.add_argument("--vectors-dir")

    args = parser.parse_args(argv)
    try:
        if args.command == "keygen":
            _print(keygen(args.out_dir, args.name))
            return 0
        if args.command == "sign":
            target = load_json(args.target)
            try:
                secret = decode_secret_key(Path(args.secret_key).read_text(encoding="ascii"))
            except OSError as exc:
                raise SignerError(f"cannot read {args.secret_key}: {exc.strerror}") from exc
            sidecar = sign_target(
                target,
                secret,
                kind=args.kind,
                signed_at=args.signed_at,
                with_sha384=args.sha384,
                key_id=args.key_id,
            )
            out = args.out or f"{args.target}.sig.json"
            write_json(out, sidecar)
            _print({"sidecar": out, "public_key_id": sidecar["public_key_id"], "target_receipt_sha256": sidecar["target_receipt_sha256"]})
            return 0
        if args.command == "verify":
            target = load_json(args.target)
            sidecar = load_json(args.sidecar)
            trusted = None
            if args.trusted_public_key:
                try:
                    trusted = decode_public_key(Path(args.trusted_public_key).read_text(encoding="ascii"))
                except OSError as exc:
                    raise SignerError(f"cannot read {args.trusted_public_key}: {exc.strerror}") from exc
            report = verify_sidecar(target, sidecar, trusted)
            _print(report)
            return 0 if report["result"] == "PASS" else 1
        if args.command == "verify-vectors":
            ok, results = verify_vectors(args.vectors_dir)
            _print({"result": "PASS" if ok else "FAIL", "cases": results})
            return 0 if ok else 1
    except SignerError as exc:
        print(json.dumps({"result": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 2
    return 2


if __name__ == "__main__":
    sys.exit(main())
