#!/usr/bin/env python3
"""two-tier-receipts (Python): ML-DSA-65 sealed receipts with optional legacy Ed25519.

Python parity for cli/two-tier-receipts.mjs. New seals require ML-DSA-65.
Ed25519 is off by default and is not protection. SLH-DSA archive commands keep
the same envelope format as the Node CLI.
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import os
import shutil
import subprocess
import sys
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import ed25519_support as ed25519  # noqa: E402
import pqc_signer as pqc  # noqa: E402

TWO_TIER_VERSION = "0.7.0"
HOT_CHAIN_SCHEMA = "two-tier-hot-chain-1"
SEALED_SCHEMA = "two-tier-sealed-1"
ARCHIVE_SCHEMA = "two-tier-cold-archive-1"
SCITT_SCHEMA = "scitt-agentic-commerce-receipt-1"
GENESIS_DIGEST = "0" * 64
HOT_PROFILE = "draft-durga-pquip-pqc-agentic-delegation-01"
SCITT_PROFILE = "draft-romo-scitt-agentic-commerce-receipts-01"
SCOPE_NOTICE = "SHA-256 hash-chained tamper-evident receipts (not a SEC Rule 17a-4 compliant recordkeeping archive)"
ALIGNMENT_NOTE = (
    "Aligned to the two-tier design of " + HOT_PROFILE + ": 32-byte SHA-256 digest chaining on the hot path. "
    "The draft chains SHAKE256 digests, so this is an alignment, not byte-level conformance."
)
VERIFICATION_POLICY = "ml_dsa_required"
LEGACY_VERIFICATION_POLICY = "both_required"
ED25519_LEGACY_LABEL = "legacy/classical"
ED25519_LEGACY_WARNING = (
    "Ed25519 is a legacy classical signature and is not protection. "
    "The pass/fail verdict is based on ML-DSA-65 and the SHA-256 chain."
)
ED25519_ONLY_WARNING = (
    "This receipt has only an Ed25519 signature. Ed25519 is legacy classical cryptography "
    "and is not protection. ML-DSA-65 is required."
)
NODE_CLI = HERE / "two-tier-receipts.mjs"


class SignerError(pqc.SignerError):
    pass


def sha256_hex(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _is_object(value: Any) -> bool:
    return isinstance(value, dict)


def _unknown_fields(obj: dict[str, Any], allowed: list[str], label: str, errors: list[str]) -> None:
    for key in obj:
        if key not in allowed:
            errors.append(f"{label} has unknown field {key}")


def hop_body(hop: dict[str, Any]) -> dict[str, Any]:
    body = {
        "hop_index": hop["hop_index"],
        "agent_id": hop["agent_id"],
        "parent_digest": hop["parent_digest"],
        "payload_sha256": hop["payload_sha256"],
    }
    if "parent_agent_id" in hop:
        body["parent_agent_id"] = hop["parent_agent_id"]
    return body


def build_hot_path_chain(hops: list[Any], chain_id: str | None = None) -> dict[str, Any]:
    if not isinstance(hops, list) or not hops:
        raise SignerError("hops must be a non-empty array")
    out = []
    parent = GENESIS_DIGEST
    for i, hop in enumerate(hops):
        if not _is_object(hop):
            raise SignerError(f"hop {i} must be an object")
        if not isinstance(hop.get("agent_id"), str) or not hop["agent_id"] or len(hop["agent_id"]) > 200:
            raise SignerError(f"hop {i} needs an agent_id of 1 to 200 characters")
        payload = hop["payload"] if "payload" in hop else (None if "payload_sha256" in hop else {})
        if "payload_sha256" in hop:
            if not isinstance(hop["payload_sha256"], str) or not pqc.RE_SHA256.match(hop["payload_sha256"]):
                raise SignerError(f"hop {i} payload_sha256 must be 64 lowercase hex characters")
            payload_hash = hop["payload_sha256"]
        else:
            payload_hash = sha256_hex(pqc.canonical_bytes(payload))
        rec = {"hop_index": i, "agent_id": hop["agent_id"], "parent_digest": parent, "payload_sha256": payload_hash}
        if i > 0:
            pid = hop.get("parent_agent_id", hops[i - 1]["agent_id"])
            if not isinstance(pid, str) or not pid:
                raise SignerError(f"hop {i} parent_agent_id must be a string")
            rec["parent_agent_id"] = pid
        elif "parent_agent_id" in hop and hop["parent_agent_id"] is not None:
            if not isinstance(hop["parent_agent_id"], str) or not hop["parent_agent_id"]:
                raise SignerError("hop 0 parent_agent_id must be a string")
            rec["parent_agent_id"] = hop["parent_agent_id"]
        rec["hop_digest"] = sha256_hex(pqc.canonical_bytes(hop_body(rec)))
        out.append(rec)
        parent = rec["hop_digest"]
    chain = {
        "schema_version": HOT_CHAIN_SCHEMA,
        "profile": HOT_PROFILE,
        "alignment_note": ALIGNMENT_NOTE,
        "digest_algorithm": "SHA-256",
        "digest_bytes": 32,
        "hop_count": len(out),
        "hops": out,
        "head_digest": parent,
        "scope_notice": SCOPE_NOTICE,
    }
    if chain_id:
        chain["chain_id"] = str(chain_id)
    return chain


def verify_hot_path_chain(chain: Any) -> dict[str, Any]:
    errors: list[str] = []
    report = {"result": "FAIL", "hop_count": 0, "head_digest": None, "errors": errors}
    if not _is_object(chain):
        errors.append("chain must be a JSON object")
        return report
    _unknown_fields(
        chain,
        ["schema_version", "profile", "alignment_note", "digest_algorithm", "digest_bytes", "hop_count", "hops", "head_digest", "scope_notice", "chain_id"],
        "chain",
        errors,
    )
    if chain.get("schema_version") != HOT_CHAIN_SCHEMA:
        errors.append("schema_version must be " + HOT_CHAIN_SCHEMA)
    if chain.get("digest_algorithm") != "SHA-256":
        errors.append("digest_algorithm must be SHA-256")
    if chain.get("digest_bytes") != 32:
        errors.append("digest_bytes must be 32")
    if "scope_notice" in chain and chain["scope_notice"] != SCOPE_NOTICE:
        errors.append("scope_notice does not match the required text")
    if not isinstance(chain.get("hops"), list) or not chain["hops"]:
        errors.append("hops must be a non-empty array")
        return report
    report["hop_count"] = len(chain["hops"])
    if chain.get("hop_count") != len(chain["hops"]):
        errors.append("hop_count does not match the number of hops")
    parent = GENESIS_DIGEST
    for i, hop in enumerate(chain["hops"]):
        if not _is_object(hop):
            errors.append(f"hop {i} is not an object")
            parent = None
            continue
        _unknown_fields(hop, ["hop_index", "agent_id", "parent_agent_id", "parent_digest", "payload_sha256", "hop_digest"], f"hop {i}", errors)
        for key in ("signature", "signature_b64", "signatures", "public_key"):
            if key in hop:
                errors.append(f"hop {i} carries {key}; hot-path hops carry digests only")
        if hop.get("hop_index") != i:
            errors.append(f"hop {i} hop_index is out of order")
        if not isinstance(hop.get("agent_id"), str) or not hop.get("agent_id"):
            errors.append(f"hop {i} agent_id is missing")
        if not isinstance(hop.get("payload_sha256"), str) or not pqc.RE_SHA256.match(hop["payload_sha256"]):
            errors.append(f"hop {i} payload_sha256 is invalid")
        if parent is not None and hop.get("parent_digest") != parent:
            errors.append(f"hop {i} parent_digest does not link to the previous hop")
        if i > 0 and not isinstance(hop.get("parent_agent_id"), str):
            errors.append(f"hop {i} parent_agent_id is required after hop 0")
        expect = sha256_hex(pqc.canonical_bytes(hop_body(hop)))
        if hop.get("hop_digest") != expect:
            errors.append(f"hop {i} hop_digest does not match the recomputed SHA-256")
        parent = hop["hop_digest"] if isinstance(hop.get("hop_digest"), str) else None
    last = chain["hops"][-1]
    report["head_digest"] = last.get("hop_digest") if _is_object(last) else None
    if chain.get("head_digest") != report["head_digest"]:
        errors.append("head_digest does not match the last hop_digest")
    report["result"] = "PASS" if not errors else "FAIL"
    return report


HITL_FIELDS = ["payload_hash", "reviewer_dwell_ms", "override_authority"]


def check_hitl_proof(hitl: Any, chain: Any) -> list[str]:
    errors: list[str] = []
    if not _is_object(hitl):
        return ["hitl_proof must be an object"]
    _unknown_fields(hitl, [*HITL_FIELDS, "reviewer_id", "decision", "reviewed_hop_index"], "hitl_proof", errors)
    for key in HITL_FIELDS:
        if key not in hitl:
            errors.append(f"hitl_proof.{key} is required")
    if not isinstance(hitl.get("payload_hash"), str) or not pqc.RE_SHA256.match(hitl["payload_hash"]):
        errors.append("hitl_proof.payload_hash must be a 64-character lowercase SHA-256 hex digest")
    elif chain and isinstance(chain.get("hops"), list):
        idx = hitl["reviewed_hop_index"] if "reviewed_hop_index" in hitl else len(chain["hops"]) - 1
        if not isinstance(idx, int) or idx < 0 or idx >= len(chain["hops"]):
            errors.append("hitl_proof.reviewed_hop_index is out of range")
        elif _is_object(chain["hops"][idx]) and chain["hops"][idx].get("payload_sha256") != hitl["payload_hash"]:
            errors.append("hitl_proof.payload_hash does not match the reviewed hop payload_sha256 (the reviewer did not see this payload)")
    if not isinstance(hitl.get("reviewer_dwell_ms"), int) or isinstance(hitl.get("reviewer_dwell_ms"), bool) or hitl["reviewer_dwell_ms"] < 0:
        errors.append("hitl_proof.reviewer_dwell_ms must be a non-negative integer")
    if not isinstance(hitl.get("override_authority"), str) or not hitl["override_authority"].strip():
        errors.append("hitl_proof.override_authority must name who held override authority")
    if "decision" in hitl and hitl["decision"] not in ("approved", "rejected", "overridden", "escalated"):
        errors.append("hitl_proof.decision must be approved, rejected, overridden, or escalated")
    return errors


def _require_ml_dsa() -> None:
    if pqc.ML_DSA_65 is None:
        raise SignerError("ML-DSA-65 is unavailable; signing refuses to fall back to Ed25519-only")


def _ed25519_public_key_id(public_pem: str) -> str:
    return sha256_hex(ed25519.public_raw_from_pem(public_pem))[:32]


def seal_statement(sealed: dict[str, Any], entry: dict[str, Any]) -> dict[str, Any]:
    return {
        "schema_version": sealed["schema_version"],
        "hot_chain_sha256": sealed["hot_chain_sha256"],
        "head_digest": sealed["head_digest"],
        "hop_count": sealed["hop_count"],
        "hitl_proof_sha256": sealed["hitl_proof_sha256"],
        "signature_algorithm": entry["signature_algorithm"],
        "public_key_id": entry["public_key_id"],
        "signed_at_utc": sealed["signed_at_utc"],
    }


def seal_hot_path_chain(chain: Any, ml_dsa_secret_key: bytes, opts: dict[str, Any] | None = None) -> dict[str, Any]:
    opts = opts or {}
    _require_ml_dsa()
    if not ml_dsa_secret_key:
        raise SignerError("ML-DSA-65 secret key is required; signing refuses to fall back to Ed25519-only")
    check = verify_hot_path_chain(chain)
    if check["result"] != "PASS":
        raise SignerError("hot-path chain does not verify: " + "; ".join(check["errors"]))
    when = opts.get("signed_at") or pqc.utc_now()
    if not pqc._valid_time(when):
        raise SignerError("signed_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ")
    hitl = opts.get("hitl")
    if hitl is not None:
        problems = check_hitl_proof(hitl, chain)
        if problems:
            raise SignerError("; ".join(problems))
    ed_secret = opts.get("ed25519_secret_pem")
    if opts.get("legacy_ed25519") and not ed_secret:
        raise SignerError("--legacy-ed25519 needs an Ed25519 secret key")
    ml_pk = pqc.ML_DSA_65.pk_from_sk(ml_dsa_secret_key)
    signatures: list[dict[str, Any]] = []
    if opts.get("legacy_ed25519") or ed_secret:
        signatures.append({"signature_algorithm": "Ed25519", "public_key_id": _ed25519_public_key_id(ed_secret)})
    signatures.append({"signature_algorithm": "ML-DSA-65", "public_key_id": pqc.public_key_id_for(ml_pk)})
    sealed = {
        "schema_version": SEALED_SCHEMA,
        "profile": HOT_PROFILE,
        "hot_chain": chain,
        "hot_chain_sha256": sha256_hex(pqc.canonical_bytes(chain)),
        "head_digest": chain["head_digest"],
        "hop_count": chain["hop_count"],
        "hitl_proof": hitl,
        "hitl_proof_sha256": None if hitl is None else sha256_hex(pqc.canonical_bytes(hitl)),
        "signed_at_utc": when,
        "verification_policy": VERIFICATION_POLICY,
        "signatures": signatures,
        "scope_notice": SCOPE_NOTICE,
    }
    for entry in sealed["signatures"]:
        msg = pqc.canonical_bytes(seal_statement(sealed, entry))
        if entry["signature_algorithm"] == "Ed25519":
            entry["signature_b64"] = base64.b64encode(ed25519.sign(ed_secret, msg)).decode("ascii")
        else:
            entry["signature_b64"] = base64.b64encode(pqc.ML_DSA_65.sign(ml_dsa_secret_key, msg, ctx=b"")).decode("ascii")
    return sealed


def _strict_b64(text: Any) -> bytes | None:
    if not isinstance(text, str) or not pqc.RE_B64.match(text) or len(text) % 4 != 0:
        return None
    try:
        return base64.b64decode(text, validate=True)
    except Exception:
        return None


def verify_sealed_chain(
    sealed: Any,
    trusted_ed25519_public_pem: str | None,
    trusted_ml_dsa_public: bytes | None,
    strict: bool = False,
) -> dict[str, Any]:
    errors: list[str] = []
    warnings: list[str] = []
    report: dict[str, Any] = {
        "result": "FAIL",
        "schema_version": sealed.get("schema_version") if _is_object(sealed) else None,
        "verification_policy": sealed.get("verification_policy", VERIFICATION_POLICY) if _is_object(sealed) else VERIFICATION_POLICY,
        "hot_chain": "not-checked",
        "hitl_proof": "absent",
        "algorithms": {"Ed25519": False, "ML-DSA-65": False},
        "algorithm_labels": {"Ed25519": ED25519_LEGACY_LABEL, "ML-DSA-65": "required-pqc"},
        "errors": errors,
        "warnings": warnings,
    }
    if not _is_object(sealed):
        errors.append("sealed receipt must be a JSON object")
        return report
    allowed = [
        "schema_version", "profile", "hot_chain", "hot_chain_sha256", "head_digest", "hop_count",
        "hitl_proof", "hitl_proof_sha256", "signed_at_utc", "verification_policy", "signatures", "scope_notice",
    ]
    _unknown_fields(sealed, allowed, "sealed receipt", errors)
    for key in allowed:
        if key not in ("profile", "scope_notice") and key not in sealed:
            errors.append("sealed receipt missing " + key)
    if errors:
        return report
    if sealed["schema_version"] != SEALED_SCHEMA:
        errors.append("schema_version must be " + SEALED_SCHEMA)
    if sealed["verification_policy"] not in (VERIFICATION_POLICY, LEGACY_VERIFICATION_POLICY):
        errors.append("verification_policy must be ml_dsa_required or both_required")
    if not pqc._valid_time(sealed["signed_at_utc"]):
        errors.append("signed_at_utc is invalid")
    if "scope_notice" in sealed and sealed["scope_notice"] != SCOPE_NOTICE:
        errors.append("scope_notice does not match the required text")

    chain_report = verify_hot_path_chain(sealed["hot_chain"])
    report["hot_chain"] = chain_report["result"]
    for err in chain_report["errors"]:
        errors.append("hot_chain: " + err)
    if _is_object(sealed["hot_chain"]):
        if sha256_hex(pqc.canonical_bytes(sealed["hot_chain"])) != sealed["hot_chain_sha256"]:
            errors.append("hot_chain_sha256 does not match the canonical JSON of hot_chain")
        if sealed["hot_chain"].get("head_digest") != sealed["head_digest"]:
            errors.append("head_digest does not match hot_chain.head_digest")
        if sealed["hot_chain"].get("hop_count") != sealed["hop_count"]:
            errors.append("hop_count does not match hot_chain.hop_count")
    if sealed["hitl_proof"] is None:
        if sealed["hitl_proof_sha256"] is not None:
            errors.append("hitl_proof_sha256 must be null when hitl_proof is null")
    else:
        problems = check_hitl_proof(sealed["hitl_proof"], sealed["hot_chain"])
        report["hitl_proof"] = "FAIL" if problems else "PASS"
        errors.extend(problems)
        if sha256_hex(pqc.canonical_bytes(sealed["hitl_proof"])) != sealed["hitl_proof_sha256"]:
            errors.append("hitl_proof_sha256 does not match hitl_proof")

    by_alg: dict[str, Any] = {}
    if not isinstance(sealed["signatures"], list):
        errors.append("signatures must be an array")
    else:
        for entry in sealed["signatures"]:
            if not _is_object(entry):
                errors.append("signature entry must be an object")
                continue
            _unknown_fields(entry, ["signature_algorithm", "public_key_id", "signature_b64"], "signature entry", errors)
            if entry.get("signature_algorithm") not in ("Ed25519", "ML-DSA-65"):
                errors.append("signature algorithm is not allowed")
                continue
            if entry["signature_algorithm"] in by_alg:
                errors.append("duplicate " + entry["signature_algorithm"] + " signature")
                continue
            by_alg[entry["signature_algorithm"]] = entry
    if "ML-DSA-65" not in by_alg:
        errors.append("sealed receipt is missing the required ML-DSA-65 signature")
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
            if entry.get("public_key_id") != _ed25519_public_key_id(trusted_ed25519_public_pem):
                msg = "Ed25519 public_key_id does not match the trusted Ed25519 public key"
                warnings.append(msg)
                if strict:
                    errors.append(msg)
            sig = _strict_b64(entry.get("signature_b64"))
            try:
                report["algorithms"]["Ed25519"] = bool(sig) and len(sig) == 64 and ed25519.verify(
                    trusted_ed25519_public_pem, pqc.canonical_bytes(seal_statement(sealed, entry)), sig
                )
            except Exception:
                report["algorithms"]["Ed25519"] = False
            if not report["algorithms"]["Ed25519"]:
                warnings.append("legacy/classical Ed25519 signature did not verify")
                if strict:
                    errors.append("strict mode: legacy/classical Ed25519 signature did not verify")

    if "ML-DSA-65" in by_alg and trusted_ml_dsa_public:
        entry = by_alg["ML-DSA-65"]
        if entry.get("public_key_id") != pqc.public_key_id_for(trusted_ml_dsa_public):
            errors.append("ML-DSA-65 public_key_id does not match the trusted ML-DSA-65 public key")
        sig = _strict_b64(entry.get("signature_b64"))
        try:
            report["algorithms"]["ML-DSA-65"] = bool(
                sig
                and len(sig) == 3309
                and pqc.ML_DSA_65 is not None
                and pqc.ML_DSA_65.verify(trusted_ml_dsa_public, pqc.canonical_bytes(seal_statement(sealed, entry)), sig, ctx=b"")
            )
        except Exception:
            report["algorithms"]["ML-DSA-65"] = False
        if not report["algorithms"]["ML-DSA-65"]:
            errors.append("ML-DSA-65 signature did not verify")
    report["result"] = "PASS" if not errors and report["algorithms"]["ML-DSA-65"] and report["hot_chain"] == "PASS" else "FAIL"
    return report


def export_scitt_agentic_commerce_receipt(sealed: Any, opts: dict[str, Any] | None = None) -> dict[str, Any]:
    opts = opts or {}
    if not _is_object(sealed) or sealed.get("schema_version") != SEALED_SCHEMA:
        raise SignerError("SCITT export input must be a " + SEALED_SCHEMA + " sealed receipt")
    chain_report = verify_hot_path_chain(sealed.get("hot_chain"))
    if chain_report["result"] != "PASS":
        raise SignerError("sealed hot-path chain does not verify: " + "; ".join(chain_report["errors"]))
    for key in ("mandate_ref", "x402_payment_ref", "issuer"):
        value = opts.get(key)
        if value is not None and (not isinstance(value, str) or not value or len(value) > 500):
            raise SignerError(key + " must be a string of 1 to 500 characters")
    statement = {
        "schema_version": SCITT_SCHEMA,
        "profile": SCITT_PROFILE,
        "statement_format": "deterministic-json",
        "cose_mapping": {
            "payload": "UTF-8 canonical JSON (sorted keys, no whitespace) of this statement without payload_sha256",
            "envelope": "COSE_Sign1 Signed Statement (RFC 9052 / RFC 9943 SCITT); registration with a Transparency Service is optional",
            "content_type": "application/agentic-commerce-receipt+json",
        },
        "issuer": opts.get("issuer") or "Hi Vibes LLC",
        "subject": "agentic-commerce-receipt:" + sealed["head_digest"],
        "sealed_receipt_sha256": sha256_hex(pqc.canonical_bytes(sealed)),
        "hot_path_head_digest": sealed["head_digest"],
        "hop_count": sealed["hop_count"],
        "hitl_proof_sha256": sealed["hitl_proof_sha256"],
        "mandate_ref": opts.get("mandate_ref"),
        "x402_payment_ref": opts.get("x402_payment_ref"),
        "ledger": "none",
        "proprietary_blockchain": False,
        "scope_notice": SCOPE_NOTICE,
    }
    statement["payload_sha256"] = sha256_hex(pqc.canonical_bytes(statement))
    return statement


def verify_scitt_agentic_commerce_receipt(statement: Any, sealed: Any = None) -> dict[str, Any]:
    errors: list[str] = []
    report = {"result": "FAIL", "sealed_binding": "not-supplied" if sealed is None else "not-checked", "errors": errors}
    if not _is_object(statement):
        errors.append("statement must be a JSON object")
        return report
    allowed = [
        "schema_version", "profile", "statement_format", "cose_mapping", "issuer", "subject", "sealed_receipt_sha256",
        "hot_path_head_digest", "hop_count", "hitl_proof_sha256", "mandate_ref", "x402_payment_ref", "ledger",
        "proprietary_blockchain", "scope_notice", "payload_sha256",
    ]
    _unknown_fields(statement, allowed, "statement", errors)
    for key in allowed:
        if key not in statement:
            errors.append("statement missing " + key)
    if errors:
        return report
    if statement["schema_version"] != SCITT_SCHEMA:
        errors.append("schema_version must be " + SCITT_SCHEMA)
    if statement["ledger"] != "none" or statement["proprietary_blockchain"] is not False:
        errors.append("statement must not depend on a ledger or proprietary blockchain")
    body = {k: v for k, v in statement.items() if k != "payload_sha256"}
    if sha256_hex(pqc.canonical_bytes(body)) != statement["payload_sha256"]:
        errors.append("payload_sha256 does not match the canonical JSON of the statement")
    if statement["subject"] != "agentic-commerce-receipt:" + statement["hot_path_head_digest"]:
        errors.append("subject does not match hot_path_head_digest")
    if sealed is not None:
        bound = _is_object(sealed) and sha256_hex(pqc.canonical_bytes(sealed)) == statement["sealed_receipt_sha256"] and sealed.get("head_digest") == statement["hot_path_head_digest"]
        report["sealed_binding"] = "matched" if bound else "mismatch"
        if not bound:
            errors.append("the statement does not bind the supplied sealed receipt")
    report["canonical_json"] = pqc.canonical_json(statement)
    report["result"] = "PASS" if not errors else "FAIL"
    return report


def _delegate_slh(argv: list[str]) -> int:
    node = shutil.which("node")
    if not node:
        raise SignerError("SLH-DSA archive commands need Node.js so the FIPS 205 implementation stays the same as the Node CLI")
    res = subprocess.run([node, str(NODE_CLI), *argv])
    return res.returncode


def _write_json(path: str | None, obj: Any) -> None:
    text = json.dumps(obj, indent=2, ensure_ascii=False) + "\n"
    if path:
        Path(path).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    if argv and argv[0] in ("--version", "version"):
        sys.stdout.write(TWO_TIER_VERSION + "\n")
        return 0
    parser = argparse.ArgumentParser(prog="two_tier_receipts.py")
    sub = parser.add_subparsers(dest="command", required=True)

    p = sub.add_parser("hot-chain")
    p.add_argument("--hops", required=True)
    p.add_argument("--out")
    p.add_argument("--chain-id")

    p = sub.add_parser("verify-hot-chain")
    p.add_argument("--chain", required=True)

    p = sub.add_parser("seal")
    p.add_argument("--chain", required=True)
    p.add_argument("--ml-dsa-secret-key", required=True)
    p.add_argument("--legacy-ed25519", action="store_true")
    p.add_argument("--ed25519-secret-key")
    p.add_argument("--hitl")
    p.add_argument("--out")
    p.add_argument("--signed-at")

    p = sub.add_parser("verify-sealed")
    p.add_argument("--sealed", required=True)
    p.add_argument("--trusted-ml-dsa-public-key", required=True)
    p.add_argument("--trusted-ed25519-public-key")
    p.add_argument("--strict", action="store_true")

    for name in ("keygen-slh-dsa", "archive", "verify-archive"):
        sub.add_parser(name, add_help=False)

    p = sub.add_parser("scitt-export")
    p.add_argument("--sealed", required=True)
    p.add_argument("--mandate-ref")
    p.add_argument("--x402-payment-ref")
    p.add_argument("--issuer")
    p.add_argument("--out")

    p = sub.add_parser("scitt-verify")
    p.add_argument("--statement", required=True)
    p.add_argument("--sealed")

    if argv and argv[0] in ("keygen-slh-dsa", "archive", "verify-archive"):
        try:
            return _delegate_slh(argv)
        except SignerError as exc:
            sys.stderr.write("error: " + str(exc) + "\n")
            return 2

    args = parser.parse_args(argv)
    try:
        if args.command == "hot-chain":
            hops = pqc.load_json(args.hops)
            _write_json(args.out, build_hot_path_chain(hops if isinstance(hops, list) else hops.get("hops"), args.chain_id))
            return 0
        if args.command == "verify-hot-chain":
            report = verify_hot_path_chain(pqc.load_json(args.chain))
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
            return 0 if report["result"] == "PASS" else 1
        if args.command == "seal":
            if args.legacy_ed25519 and not args.ed25519_secret_key:
                raise SignerError("--legacy-ed25519 needs --ed25519-secret-key")
            sealed = seal_hot_path_chain(
                pqc.load_json(args.chain),
                pqc.decode_secret_key(Path(args.ml_dsa_secret_key).read_text(encoding="ascii")),
                {
                    "signed_at": args.signed_at,
                    "hitl": pqc.load_json(args.hitl) if args.hitl else None,
                    "legacy_ed25519": args.legacy_ed25519,
                    "ed25519_secret_pem": ed25519.load_secret_pem(args.ed25519_secret_key) if args.legacy_ed25519 else None,
                },
            )
            _write_json(args.out, sealed)
            return 0
        if args.command == "verify-sealed":
            report = verify_sealed_chain(
                pqc.load_json(args.sealed),
                ed25519.load_public_pem(args.trusted_ed25519_public_key) if args.trusted_ed25519_public_key else None,
                pqc.decode_public_key(Path(args.trusted_ml_dsa_public_key).read_text(encoding="ascii")),
                strict=args.strict,
            )
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
            return 0 if report["result"] == "PASS" else 1
        if args.command == "scitt-export":
            _write_json(
                args.out,
                export_scitt_agentic_commerce_receipt(
                    pqc.load_json(args.sealed),
                    {"mandate_ref": args.mandate_ref, "x402_payment_ref": args.x402_payment_ref, "issuer": args.issuer},
                ),
            )
            return 0
        if args.command == "scitt-verify":
            report = verify_scitt_agentic_commerce_receipt(pqc.load_json(args.statement), pqc.load_json(args.sealed) if args.sealed else None)
            sys.stdout.write(json.dumps(report, indent=2) + "\n")
            return 0 if report["result"] == "PASS" else 1
        raise SignerError("unknown command")
    except (SignerError, pqc.SignerError, ed25519.Ed25519Error) as exc:
        sys.stderr.write("error: " + str(exc) + "\n")
        return 2


if __name__ == "__main__":
    sys.exit(main())
