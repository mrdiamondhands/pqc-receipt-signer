#!/usr/bin/env python3
"""hybrid-gap-closers (Python): ML-DSA-65 sidecars for CBOM attestations and human approvals.

Python parity for cli/hybrid-gap-closers.mjs. New signatures require ML-DSA-65.
Ed25519 is a legacy classical add-on, off by default, and is not protection.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ed25519_support as ed25519  # noqa: E402
import pqc_signer as pqc  # noqa: E402

HYBRID_SCHEMA_VERSION = "1.2-hybrid-sidecar"
HYBRID_KINDS = ["cbom-attestation", "human-approval"]
INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1"
CYCLONEDX_PREDICATE_TYPE = "https://cyclonedx.org/bom"
SCOPE_NOTICE = (
    "SHA-256 hash-chained tamper-evident receipts with optional detached "
    "post-quantum signature sidecar; not a SEC Rule 17a-4 compliant "
    "recordkeeping archive, not a certification."
)
VERIFICATION_POLICY = "ml_dsa_required"
LEGACY_VERIFICATION_POLICY = "both_required"
ED25519_LEGACY_LABEL = "legacy/classical"
ED25519_LEGACY_WARNING = (
    "Ed25519 is a legacy classical signature and is not protection. "
    "The pass/fail verdict is based on ML-DSA-65 and the SHA-256 digest."
)
ED25519_ONLY_WARNING = (
    "This receipt has only an Ed25519 signature. Ed25519 is legacy classical cryptography "
    "and is not protection. ML-DSA-65 is required."
)


class SignerError(pqc.SignerError):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_object(value: Any) -> bool:
    return isinstance(value, dict)


def ed25519_keygen(out_dir: str, name: str = "ed25519") -> dict[str, str]:
    try:
        return ed25519.keygen(out_dir, name)
    except ed25519.Ed25519Error as exc:
        raise SignerError(str(exc)) from exc


def check_cbom(cbom: Any) -> list[str]:
    errors: list[str] = []
    if not _is_object(cbom):
        return ["CBOM must be a JSON object"]
    if cbom.get("bomFormat") != "CycloneDX":
        errors.append('CBOM bomFormat must be "CycloneDX"')
    spec = cbom.get("specVersion")
    if not isinstance(spec, str) or spec not in {f"1.{n}" for n in range(4, 10)}:
        errors.append("CBOM specVersion must be a CycloneDX 1.x version (1.4 or later, which support cryptographic assets)")
    comps = cbom.get("components") if isinstance(cbom.get("components"), list) else []
    if not any(_is_object(c) and c.get("type") == "cryptographic-asset" for c in comps):
        errors.append("CBOM has no component of type cryptographic-asset; it does not look like a CBOM")
    return errors


def cbom_subject_name(cbom: dict[str, Any]) -> str:
    meta = cbom.get("metadata") if _is_object(cbom.get("metadata")) else {}
    comp = meta.get("component") if _is_object(meta.get("component")) else None
    if comp and isinstance(comp.get("name"), str) and comp["name"]:
        return comp["name"] + "@" + comp["version"] if comp.get("version") else comp["name"]
    if isinstance(cbom.get("serialNumber"), str) and cbom["serialNumber"]:
        return cbom["serialNumber"]
    return "cyclonedx-cbom"


def cbom_to_attestation(cbom: Any) -> dict[str, Any]:
    errors = check_cbom(cbom)
    if errors:
        raise SignerError("; ".join(errors))
    return {
        "_type": INTOTO_STATEMENT_TYPE,
        "subject": [{"name": cbom_subject_name(cbom), "digest": {"sha256": sha256_hex(pqc.canonical_bytes(cbom))}}],
        "predicateType": CYCLONEDX_PREDICATE_TYPE,
        "predicate": cbom,
    }


def check_attestation(att: Any) -> list[str]:
    errors: list[str] = []
    if not _is_object(att):
        return ["attestation must be a JSON object"]
    if att.get("_type") != INTOTO_STATEMENT_TYPE:
        errors.append("_type must be " + INTOTO_STATEMENT_TYPE)
    if att.get("predicateType") != CYCLONEDX_PREDICATE_TYPE:
        errors.append("predicateType must be " + CYCLONEDX_PREDICATE_TYPE)
    if not isinstance(att.get("subject"), list) or len(att["subject"]) != 1 or not _is_object(att["subject"][0]):
        errors.append("subject must contain exactly one entry")
        return errors
    errors.extend("predicate: " + e for e in check_cbom(att.get("predicate")))
    digest = att["subject"][0].get("digest")
    if not _is_object(digest) or not isinstance(digest.get("sha256"), str) or not pqc.RE_SHA256.match(digest["sha256"]):
        errors.append("subject[0].digest.sha256 must be 64 lowercase hex characters")
    elif _is_object(att.get("predicate")) and digest["sha256"] != sha256_hex(pqc.canonical_bytes(att["predicate"])):
        errors.append("subject[0].digest.sha256 does not match the canonical JSON of the CBOM predicate")
    return errors


def check_approval(decision: Any) -> list[str]:
    errors: list[str] = []
    if not _is_object(decision):
        return ["approval decision must be a JSON object"]
    if not isinstance(decision.get("decision_id"), str) or not decision["decision_id"]:
        errors.append("decision_id is required")
    if not isinstance(decision.get("escalation_state"), str) or not decision["escalation_state"]:
        errors.append("escalation_state is required (for example SUSPEND_FOR_APPROVAL)")
    res = decision.get("human_resolution")
    if not _is_object(res):
        errors.append("human_resolution is required: sign the decision after a named human resolved it")
    else:
        if res.get("outcome") not in ("approved", "rejected"):
            errors.append("human_resolution.outcome must be approved or rejected")
        if not isinstance(res.get("approver_id"), str) or not res["approver_id"]:
            errors.append("human_resolution.approver_id is required")
    return errors


def detect_hybrid_kind(target: Any) -> str:
    if _is_object(target) and (target.get("_type") == INTOTO_STATEMENT_TYPE or "predicateType" in target):
        return "cbom-attestation"
    if _is_object(target) and ("escalation_state" in target or "human_resolution" in target):
        return "human-approval"
    raise SignerError("cannot detect target kind; pass --kind cbom-attestation or human-approval")


def check_target(target: Any, kind: str) -> list[str]:
    if kind == "cbom-attestation":
        return check_attestation(target)
    if kind == "human-approval":
        return check_approval(target)
    return ["kind must be cbom-attestation or human-approval"]


def target_schema_version(target: dict[str, Any], kind: str) -> str:
    if kind == "cbom-attestation":
        return "intoto-statement-v1+cyclonedx-" + target["predicate"]["specVersion"]
    schema = target.get("schema_version")
    return schema[:60] if isinstance(schema, str) and schema else "human-approval-1"


def statement(sidecar: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": sidecar["schema_version"],
        "target_kind": sidecar["target_kind"],
        "target_schema_version": sidecar["target_schema_version"],
        "target_receipt_sha256": sidecar["target_receipt_sha256"],
        "signature_algorithm": entry["signature_algorithm"],
        "public_key_id": entry["public_key_id"],
        "signed_at_utc": sidecar["signed_at_utc"],
    }


def _require_ml_dsa() -> None:
    if pqc.ML_DSA_65 is None:
        raise SignerError("ML-DSA-65 is unavailable; signing refuses to fall back to Ed25519-only")


def sign_hybrid(target: Any, ml_dsa_secret_key: bytes, opts: dict[str, Any] | None = None) -> dict[str, Any]:
    opts = opts or {}
    _require_ml_dsa()
    if not ml_dsa_secret_key:
        raise SignerError("ML-DSA-65 secret key is required; signing refuses to fall back to Ed25519-only")
    kind = opts.get("kind") or detect_hybrid_kind(target)
    if kind not in HYBRID_KINDS:
        raise SignerError("--kind must be cbom-attestation or human-approval")
    detected = detect_hybrid_kind(target)
    if detected != kind:
        raise SignerError(f"--kind {kind} does not match the target, which looks like {detected}")
    problems = check_target(target, kind)
    if problems:
        raise SignerError("; ".join(problems))
    when = opts.get("signed_at") or pqc.utc_now()
    if not pqc._valid_time(when):
        raise SignerError("signed_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ")
    ed_secret = opts.get("ed25519_secret_pem")
    if opts.get("legacy_ed25519") and not ed_secret:
        raise SignerError("--legacy-ed25519 needs an Ed25519 secret key")
    ml_pk = pqc.ML_DSA_65.pk_from_sk(ml_dsa_secret_key)
    signatures: list[dict[str, Any]] = []
    if opts.get("legacy_ed25519") or ed_secret:
        signatures.append({"signature_algorithm": "Ed25519", "public_key_id": sha256_hex(ed25519.public_raw_from_pem(ed_secret))[:32]})
    signatures.append({"signature_algorithm": "ML-DSA-65", "public_key_id": pqc.public_key_id_for(ml_pk)})
    sidecar = {
        "schema_version": HYBRID_SCHEMA_VERSION,
        "target_kind": kind,
        "target_schema_version": target_schema_version(target, kind),
        "target_receipt_sha256": sha256_hex(pqc.canonical_bytes(target)),
        "signed_at_utc": when,
        "verification_policy": VERIFICATION_POLICY,
        "signatures": signatures,
        "scope_notice": SCOPE_NOTICE,
    }
    for entry in sidecar["signatures"]:
        msg = pqc.canonical_bytes(statement(sidecar, entry))
        if entry["signature_algorithm"] == "Ed25519":
            entry["signature_b64"] = base64.b64encode(ed25519.sign(ed_secret, msg)).decode("ascii")
        else:
            entry["signature_b64"] = base64.b64encode(pqc.ML_DSA_65.sign(ml_dsa_secret_key, msg, ctx=b"")).decode("ascii")
    return sidecar


def verify_hybrid(
    target: Any,
    sidecar: Any,
    trusted_ed25519_public_pem: str | None,
    trusted_ml_dsa_public: bytes | None,
    strict: bool = False,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    report: dict[str, Any] = {
        "result": "FAIL",
        "schema_version": sidecar.get("schema_version") if _is_object(sidecar) else None,
        "verification_policy": sidecar.get("verification_policy", VERIFICATION_POLICY) if _is_object(sidecar) else VERIFICATION_POLICY,
        "algorithms": {"Ed25519": False, "ML-DSA-65": False},
        "algorithm_labels": {"Ed25519": ED25519_LEGACY_LABEL, "ML-DSA-65": "required-pqc"},
        "errors": errors,
        "warnings": warnings,
    }
    if not _is_object(sidecar):
        errors.append("sidecar must be a JSON object")
        return report
    allowed = ["schema_version", "target_kind", "target_schema_version", "target_receipt_sha256", "signed_at_utc", "verification_policy", "signatures", "scope_notice"]
    for key in sidecar:
        if key not in allowed:
            errors.append("hybrid sidecar has unknown field " + key)
    for key in ["schema_version", "target_kind", "target_schema_version", "target_receipt_sha256", "signed_at_utc", "signatures"]:
        if key not in sidecar:
            errors.append("hybrid sidecar missing " + key)
    if errors:
        return report
    if sidecar["schema_version"] != HYBRID_SCHEMA_VERSION:
        errors.append("schema_version must be 1.2-hybrid-sidecar")
    if sidecar["target_kind"] not in HYBRID_KINDS:
        errors.append("target_kind must be cbom-attestation or human-approval")
    if not isinstance(sidecar["target_receipt_sha256"], str) or not pqc.RE_SHA256.match(sidecar["target_receipt_sha256"]):
        errors.append("target_receipt_sha256 is invalid")
    if not pqc._valid_time(sidecar["signed_at_utc"]):
        errors.append("signed_at_utc is invalid")
    if "verification_policy" in sidecar and sidecar["verification_policy"] not in (VERIFICATION_POLICY, LEGACY_VERIFICATION_POLICY):
        errors.append("verification_policy must be ml_dsa_required or both_required")
    if "scope_notice" in sidecar and sidecar["scope_notice"] != SCOPE_NOTICE:
        errors.append("scope_notice does not match the required text")
    if not isinstance(sidecar["signatures"], list):
        errors.append("signatures must be an array")
    if errors:
        return report

    try:
        kind = detect_hybrid_kind(target)
    except SignerError as exc:
        errors.append(str(exc))
        return report
    if kind != sidecar["target_kind"]:
        errors.append("target_kind is " + sidecar["target_kind"] + ", but the target looks like " + kind)
    errors.extend(check_target(target, kind))
    if sha256_hex(pqc.canonical_bytes(target)) != sidecar["target_receipt_sha256"]:
        errors.append("target_receipt_sha256 does not match the canonical JSON of the target")

    by_alg: dict[str, Any] = {}
    for entry in sidecar["signatures"]:
        if not _is_object(entry):
            errors.append("signature entry must be an object")
            continue
        for key in entry:
            if key not in ("signature_algorithm", "public_key_id", "signature_b64"):
                errors.append("signature entry has unknown field " + key)
        if entry.get("signature_algorithm") not in ("Ed25519", "ML-DSA-65"):
            errors.append("signature algorithm is not allowed")
            continue
        if entry["signature_algorithm"] in by_alg:
            errors.append("duplicate " + entry["signature_algorithm"] + " signature")
            continue
        if not isinstance(entry.get("signature_b64"), str) or not isinstance(entry.get("public_key_id"), str):
            errors.append("signature entry is missing fields")
            continue
        by_alg[entry["signature_algorithm"]] = entry
    if "ML-DSA-65" not in by_alg:
        errors.append("hybrid sidecar is missing the required ML-DSA-65 signature")
        if "Ed25519" in by_alg:
            warnings.append(ED25519_ONLY_WARNING)
        if strict:
            errors.append("strict mode rejects a receipt that has no ML-DSA-65 signature")
    if not trusted_ml_dsa_public:
        errors.append("a trusted ML-DSA-65 public key is required")

    if "Ed25519" in by_alg:
        warnings.append(ED25519_LEGACY_WARNING)
        if not trusted_ed25519_public_pem:
            warnings.append("Ed25519 is present as a legacy/classical signature and was not checked because no trusted Ed25519 public key was supplied")
            if strict:
                errors.append("strict mode requires a trusted Ed25519 public key when a legacy Ed25519 signature is present")
        else:
            entry = by_alg["Ed25519"]
            if entry["public_key_id"] != sha256_hex(ed25519.public_raw_from_pem(trusted_ed25519_public_pem))[:32]:
                msg = "Ed25519 public_key_id does not match the trusted Ed25519 public key"
                warnings.append(msg)
                if strict:
                    errors.append(msg)
            try:
                sig = base64.b64decode(entry["signature_b64"])
                report["algorithms"]["Ed25519"] = len(sig) == 64 and ed25519.verify(
                    trusted_ed25519_public_pem, pqc.canonical_bytes(statement(sidecar, entry)), sig
                )
            except Exception:
                report["algorithms"]["Ed25519"] = False
            if not report["algorithms"]["Ed25519"]:
                warnings.append("legacy/classical Ed25519 signature did not verify")
                if strict:
                    errors.append("strict mode: legacy/classical Ed25519 signature did not verify")
    if "ML-DSA-65" in by_alg and trusted_ml_dsa_public:
        entry = by_alg["ML-DSA-65"]
        if entry["public_key_id"] != pqc.public_key_id_for(trusted_ml_dsa_public):
            errors.append("ML-DSA-65 public_key_id does not match the trusted ML-DSA-65 public key")
        try:
            sig = base64.b64decode(entry["signature_b64"])
            report["algorithms"]["ML-DSA-65"] = bool(
                pqc.ML_DSA_65 is not None
                and pqc.ML_DSA_65.verify(trusted_ml_dsa_public, pqc.canonical_bytes(statement(sidecar, entry)), sig, ctx=b"")
            )
        except Exception:
            report["algorithms"]["ML-DSA-65"] = False
        if not report["algorithms"]["ML-DSA-65"]:
            errors.append("ML-DSA-65 signature did not verify")
    report["result"] = "PASS" if not errors and report["algorithms"]["ML-DSA-65"] else "FAIL"
    return report


def _write_json(path: str, obj: Any) -> None:
    p = Path(path)
    p.parent.mkdir(parents=True, exist_ok=True)
    p.write_text(json.dumps(obj, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(prog="hybrid_gap_closers.py")
    sub = parser.add_subparsers(dest="command", required=True)
    p = sub.add_parser("keygen-ed25519")
    p.add_argument("--out-dir", default="keys")
    p.add_argument("--name", default="ed25519")
    p = sub.add_parser("cbom-attest")
    p.add_argument("--cbom", required=True)
    p.add_argument("--out", required=True)
    p = sub.add_parser("sign")
    p.add_argument("--target", required=True)
    p.add_argument("--kind")
    p.add_argument("--ml-dsa-secret-key", required=True)
    p.add_argument("--legacy-ed25519", action="store_true")
    p.add_argument("--ed25519-secret-key")
    p.add_argument("--out")
    p.add_argument("--signed-at")
    p = sub.add_parser("verify")
    p.add_argument("--target", required=True)
    p.add_argument("--sidecar", required=True)
    p.add_argument("--trusted-ml-dsa-public-key", required=True)
    p.add_argument("--trusted-ed25519-public-key")
    p.add_argument("--strict", action="store_true")
    args = parser.parse_args(argv)
    try:
        if args.command == "keygen-ed25519":
            print(json.dumps(ed25519_keygen(args.out_dir, args.name), indent=2))
            return 0
        if args.command == "cbom-attest":
            att = cbom_to_attestation(pqc.load_json(args.cbom))
            _write_json(args.out, att)
            print(json.dumps({"result": "OK", "attestation": args.out, "subject": att["subject"][0]}, indent=2))
            return 0
        if args.command == "sign":
            if args.legacy_ed25519 and not args.ed25519_secret_key:
                raise SignerError("--legacy-ed25519 needs --ed25519-secret-key")
            sidecar = sign_hybrid(
                pqc.load_json(args.target),
                pqc.decode_secret_key(Path(args.ml_dsa_secret_key).read_text(encoding="ascii")),
                {
                    "kind": args.kind,
                    "signed_at": args.signed_at,
                    "legacy_ed25519": args.legacy_ed25519,
                    "ed25519_secret_pem": ed25519.load_secret_pem(args.ed25519_secret_key) if args.legacy_ed25519 else None,
                },
            )
            out = args.out or args.target + ".hybrid.sig.json"
            _write_json(out, sidecar)
            print(json.dumps({"result": "OK", "sidecar": out, "target_kind": sidecar["target_kind"], "target_receipt_sha256": sidecar["target_receipt_sha256"]}, indent=2))
            return 0
        if args.command == "verify":
            report = verify_hybrid(
                pqc.load_json(args.target),
                pqc.load_json(args.sidecar),
                ed25519.load_public_pem(args.trusted_ed25519_public_key) if args.trusted_ed25519_public_key else None,
                pqc.decode_public_key(Path(args.trusted_ml_dsa_public_key).read_text(encoding="ascii")),
                strict=args.strict,
            )
            print(json.dumps(report, indent=2))
            return 0 if report["result"] == "PASS" else 1
        raise SignerError("usage: hybrid_gap_closers.py keygen-ed25519|cbom-attest|sign|verify [options]")
    except (SignerError, pqc.SignerError, ed25519.Ed25519Error) as exc:
        print(json.dumps({"result": "ERROR", "error": str(exc)}), file=sys.stderr)
        return 2


if __name__ == "__main__":
    sys.exit(main())
