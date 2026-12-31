#!/usr/bin/env node
/**
 * two-tier-receipts: v0.6.0 two-tier post-quantum receipt helpers.
 *
 * 1. Hot path (aligned to IETF draft-durga-pquip-pqc-agentic-delegation-01):
 *    a multi-hop sub-agent chain where every hop carries only a 32-byte digest
 *    of the hop before it. The chain stays a constant 32 bytes per hop, so
 *    signature size does not multiply across hops. The head of the chain is
 *    sealed once with a required NIST FIPS 204 ML-DSA-65 signature. Ed25519 is
 *    a legacy classical add-on, off by default, and is not protection.
 *    This profile uses SHA-256 digests, the same hash as the v1 receipt chains.
 *    The draft's own wire profile chains SHAKE256 digests, so this is an
 *    alignment, not a claim of byte-level conformance to the draft.
 *
 * 2. Cold path: a long-horizon archival envelope over the sealed hot-path head,
 *    signed with a stateless hash-based SLH-DSA (FIPS 205) parameter set.
 *
 * 3. SCITT Agentic Commerce Receipt export (aligned to IETF
 *    draft-romo-scitt-agentic-commerce-receipts-01): a deterministic JSON
 *    statement, ready to be the payload of a COSE_Sign1 Signed Statement, that
 *    binds the sealed chain head and optional mandate or x402 payment
 *    references. No proprietary blockchain or ledger is used or required.
 *
 * SHA-256 hash-chained tamper-evident receipts (not a SEC Rule 17a-4 compliant
 * recordkeeping archive). Not legal advice, not a certification.
 *
 * Commands:
 *   hot-chain      --hops FILE [--out FILE]
 *   seal           --chain FILE --ml-dsa-secret-key FILE [--legacy-ed25519 --ed25519-secret-key FILE] [--hitl FILE] [--out FILE] [--signed-at T]
 *   verify-sealed  --sealed FILE --trusted-ml-dsa-public-key FILE [--trusted-ed25519-public-key FILE] [--strict]
 *   archive        --sealed FILE --slh-dsa-secret-key FILE [--param SLH-DSA-SHAKE-128f] [--out FILE] [--archived-at T]
 *   keygen-slh-dsa --out-dir DIR [--param NAME] [--name NAME]
 *   verify-archive --envelope FILE --trusted-slh-dsa-public-key FILE [--sealed FILE]
 *   scitt-export   --sealed FILE [--mandate-ref REF] [--x402-payment-ref REF] [--issuer ID] [--out FILE]
 *   scitt-verify   --statement FILE [--sealed FILE]
 *
 * Exit codes: 0 pass, 1 verification failed, 2 input or usage error.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import * as slh from "@noble/post-quantum/slh-dsa.js";

let ml_dsa65 = null;
try {
  ({ ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js"));
} catch {
  ml_dsa65 = null;
}

import {
  SignerError,
  canonicalBytes,
  canonicalJson,
  decodePublicKey,
  decodeSecretKey,
  loadJson,
  publicKeyIdFor,
  utcNow,
} from "./pqc-signer.mjs";

export const TWO_TIER_VERSION = "0.7.0";
export const VERIFICATION_POLICY = "ml_dsa_required";
export const LEGACY_VERIFICATION_POLICY = "both_required";
export const ED25519_LEGACY_LABEL = "legacy/classical";
export const ED25519_LEGACY_WARNING =
  "Ed25519 is a legacy classical signature and is not protection. The pass/fail verdict is based on ML-DSA-65 and the SHA-256 chain.";
export const ED25519_ONLY_WARNING =
  "This receipt has only an Ed25519 signature. Ed25519 is legacy classical cryptography and is not protection. ML-DSA-65 is required.";
export const HOT_CHAIN_SCHEMA = "two-tier-hot-chain-1";
export const SEALED_SCHEMA = "two-tier-sealed-1";
export const ARCHIVE_SCHEMA = "two-tier-cold-archive-1";
export const SCITT_SCHEMA = "scitt-agentic-commerce-receipt-1";
export const GENESIS_DIGEST = "0".repeat(64);
export const HOT_PROFILE = "draft-durga-pquip-pqc-agentic-delegation-01";
export const SCITT_PROFILE = "draft-romo-scitt-agentic-commerce-receipts-01";
export const SCOPE_NOTICE =
  "SHA-256 hash-chained tamper-evident receipts (not a SEC Rule 17a-4 compliant recordkeeping archive)";
export const ALIGNMENT_NOTE =
  "Aligned to the two-tier design of " + HOT_PROFILE + ": 32-byte SHA-256 digest chaining on the hot path. " +
  "The draft chains SHAKE256 digests, so this is an alignment, not byte-level conformance.";

// FIPS 205 parameter sets. Signature sizes in bytes.
export const SLH_DSA_PARAMS = {
  "SLH-DSA-SHAKE-128f": { impl: "slh_dsa_shake_128f", pk: 32, sk: 64, sig: 17088 },
  "SLH-DSA-SHAKE-128s": { impl: "slh_dsa_shake_128s", pk: 32, sk: 64, sig: 7856 },
  "SLH-DSA-SHAKE-192f": { impl: "slh_dsa_shake_192f", pk: 48, sk: 96, sig: 35664 },
  "SLH-DSA-SHAKE-192s": { impl: "slh_dsa_shake_192s", pk: 48, sk: 96, sig: 16224 },
  "SLH-DSA-SHAKE-256f": { impl: "slh_dsa_shake_256f", pk: 64, sk: 128, sig: 49856 },
  "SLH-DSA-SHAKE-256s": { impl: "slh_dsa_shake_256s", pk: 64, sk: 128, sig: 29792 },
  "SLH-DSA-SHA2-128f": { impl: "slh_dsa_sha2_128f", pk: 32, sk: 64, sig: 17088 },
  "SLH-DSA-SHA2-128s": { impl: "slh_dsa_sha2_128s", pk: 32, sk: 64, sig: 7856 },
  "SLH-DSA-SHA2-192f": { impl: "slh_dsa_sha2_192f", pk: 48, sk: 96, sig: 35664 },
  "SLH-DSA-SHA2-192s": { impl: "slh_dsa_sha2_192s", pk: 48, sk: 96, sig: 16224 },
  "SLH-DSA-SHA2-256f": { impl: "slh_dsa_sha2_256f", pk: 64, sk: 128, sig: 49856 },
  "SLH-DSA-SHA2-256s": { impl: "slh_dsa_sha2_256s", pk: 64, sk: 128, sig: 29792 },
};
export const DEFAULT_SLH_DSA_PARAM = "SLH-DSA-SHAKE-128f";

const RE_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RE_SHA256 = /^[0-9a-f]{64}$/;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);
const isInt = (v) => typeof v === "number" && Number.isInteger(v);

export function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function validTime(value) {
  if (typeof value !== "string" || !RE_TIME.test(value)) return false;
  const d = new Date(value);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 19) + "Z" === value;
}

function unknownFields(obj, allowed, label, errors) {
  for (const k of Object.keys(obj)) if (!allowed.includes(k)) errors.push(label + " has unknown field " + k);
}

// ------------------------------------------------------------ hot path

function hopBody(hop) {
  const body = {
    hop_index: hop.hop_index,
    agent_id: hop.agent_id,
    parent_digest: hop.parent_digest,
    payload_sha256: hop.payload_sha256,
  };
  if ("parent_agent_id" in hop) body.parent_agent_id = hop.parent_agent_id;
  return body;
}

/**
 * Build a hot-path chain. hops: [{ agent_id, payload, parent_agent_id? }, ...]
 * payload may be any canonical-JSON value; only its SHA-256 is stored.
 */
export function buildHotPathChain(hops, opts = {}) {
  if (!Array.isArray(hops) || hops.length === 0) throw new SignerError("hops must be a non-empty array");
  const out = [];
  let parent = GENESIS_DIGEST;
  hops.forEach((hop, i) => {
    if (!isObject(hop)) throw new SignerError("hop " + i + " must be an object");
    if (typeof hop.agent_id !== "string" || !hop.agent_id || hop.agent_id.length > 200) {
      throw new SignerError("hop " + i + " needs an agent_id of 1 to 200 characters");
    }
    const payload = "payload" in hop ? hop.payload : "payload_sha256" in hop ? null : {};
    let payloadHash;
    if ("payload_sha256" in hop) {
      if (typeof hop.payload_sha256 !== "string" || !RE_SHA256.test(hop.payload_sha256)) {
        throw new SignerError("hop " + i + " payload_sha256 must be 64 lowercase hex characters");
      }
      payloadHash = hop.payload_sha256;
    } else {
      payloadHash = sha256Hex(canonicalBytes(payload));
    }
    const rec = { hop_index: i, agent_id: hop.agent_id, parent_digest: parent, payload_sha256: payloadHash };
    if (i > 0) {
      const pid = hop.parent_agent_id ?? hops[i - 1].agent_id;
      if (typeof pid !== "string" || !pid) throw new SignerError("hop " + i + " parent_agent_id must be a string");
      rec.parent_agent_id = pid;
    } else if ("parent_agent_id" in hop && hop.parent_agent_id !== null) {
      if (typeof hop.parent_agent_id !== "string" || !hop.parent_agent_id) throw new SignerError("hop 0 parent_agent_id must be a string");
      rec.parent_agent_id = hop.parent_agent_id;
    }
    rec.hop_digest = sha256Hex(canonicalBytes(hopBody(rec)));
    out.push(rec);
    parent = rec.hop_digest;
  });
  const chain = {
    schema_version: HOT_CHAIN_SCHEMA,
    profile: HOT_PROFILE,
    alignment_note: ALIGNMENT_NOTE,
    digest_algorithm: "SHA-256",
    digest_bytes: 32,
    hop_count: out.length,
    hops: out,
    head_digest: parent,
    scope_notice: SCOPE_NOTICE,
  };
  if (opts.chainId) chain.chain_id = String(opts.chainId);
  return chain;
}

export function verifyHotPathChain(chain) {
  const errors = [];
  const report = { result: "FAIL", hop_count: 0, head_digest: null, errors };
  if (!isObject(chain)) {
    errors.push("chain must be a JSON object");
    return report;
  }
  unknownFields(chain, ["schema_version", "profile", "alignment_note", "digest_algorithm", "digest_bytes", "hop_count", "hops", "head_digest", "scope_notice", "chain_id"], "chain", errors);
  if (chain.schema_version !== HOT_CHAIN_SCHEMA) errors.push("schema_version must be " + HOT_CHAIN_SCHEMA);
  if (chain.digest_algorithm !== "SHA-256") errors.push("digest_algorithm must be SHA-256");
  if (chain.digest_bytes !== 32) errors.push("digest_bytes must be 32");
  if ("scope_notice" in chain && chain.scope_notice !== SCOPE_NOTICE) errors.push("scope_notice does not match the required text");
  if (!Array.isArray(chain.hops) || chain.hops.length === 0) {
    errors.push("hops must be a non-empty array");
    return report;
  }
  report.hop_count = chain.hops.length;
  if (chain.hop_count !== chain.hops.length) errors.push("hop_count does not match the number of hops");
  let parent = GENESIS_DIGEST;
  chain.hops.forEach((hop, i) => {
    if (!isObject(hop)) {
      errors.push("hop " + i + " is not an object");
      parent = null;
      return;
    }
    unknownFields(hop, ["hop_index", "agent_id", "parent_agent_id", "parent_digest", "payload_sha256", "hop_digest"], "hop " + i, errors);
    for (const k of ["signature", "signature_b64", "signatures", "public_key"]) {
      if (k in hop) errors.push("hop " + i + " carries " + k + "; hot-path hops carry digests only");
    }
    if (hop.hop_index !== i) errors.push("hop " + i + " hop_index is out of order");
    if (typeof hop.agent_id !== "string" || !hop.agent_id) errors.push("hop " + i + " agent_id is missing");
    if (typeof hop.payload_sha256 !== "string" || !RE_SHA256.test(hop.payload_sha256)) errors.push("hop " + i + " payload_sha256 is invalid");
    if (parent !== null && hop.parent_digest !== parent) errors.push("hop " + i + " parent_digest does not link to the previous hop");
    if (i > 0 && typeof hop.parent_agent_id !== "string") errors.push("hop " + i + " parent_agent_id is required after hop 0");
    const expect = sha256Hex(canonicalBytes(hopBody(hop)));
    if (hop.hop_digest !== expect) errors.push("hop " + i + " hop_digest does not match the recomputed SHA-256");
    parent = typeof hop.hop_digest === "string" ? hop.hop_digest : null;
  });
  const last = chain.hops[chain.hops.length - 1];
  report.head_digest = isObject(last) ? last.hop_digest ?? null : null;
  if (chain.head_digest !== report.head_digest) errors.push("head_digest does not match the last hop_digest");
  report.result = errors.length === 0 ? "PASS" : "FAIL";
  return report;
}

// ------------------------------------------------------------ anti-rubber-stamp HITL proof

export const HITL_FIELDS = ["payload_hash", "reviewer_dwell_ms", "override_authority"];

export function checkHitlProof(hitl, chain) {
  const errors = [];
  if (!isObject(hitl)) return ["hitl_proof must be an object"];
  unknownFields(hitl, [...HITL_FIELDS, "reviewer_id", "decision", "reviewed_hop_index"], "hitl_proof", errors);
  for (const k of HITL_FIELDS) if (!(k in hitl)) errors.push("hitl_proof." + k + " is required");
  if (typeof hitl.payload_hash !== "string" || !RE_SHA256.test(hitl.payload_hash)) {
    errors.push("hitl_proof.payload_hash must be a 64-character lowercase SHA-256 hex digest");
  } else if (chain && Array.isArray(chain.hops)) {
    const idx = "reviewed_hop_index" in hitl ? hitl.reviewed_hop_index : chain.hops.length - 1;
    if (!isInt(idx) || idx < 0 || idx >= chain.hops.length) errors.push("hitl_proof.reviewed_hop_index is out of range");
    else if (isObject(chain.hops[idx]) && chain.hops[idx].payload_sha256 !== hitl.payload_hash) {
      errors.push("hitl_proof.payload_hash does not match the reviewed hop payload_sha256 (the reviewer did not see this payload)");
    }
  }
  if (!isInt(hitl.reviewer_dwell_ms) || hitl.reviewer_dwell_ms < 0) {
    errors.push("hitl_proof.reviewer_dwell_ms must be a non-negative integer");
  }
  if (typeof hitl.override_authority !== "string" || !hitl.override_authority.trim()) {
    errors.push("hitl_proof.override_authority must name who held override authority");
  }
  if ("decision" in hitl && !["approved", "rejected", "overridden", "escalated"].includes(hitl.decision)) {
    errors.push("hitl_proof.decision must be approved, rejected, overridden, or escalated");
  }
  return errors;
}

// ------------------------------------------------------------ hybrid seal of the head

function requireMlDsa65() {
  if (!ml_dsa65 || typeof ml_dsa65.sign !== "function" || typeof ml_dsa65.getPublicKey !== "function") {
    throw new SignerError("ML-DSA-65 is unavailable; signing refuses to fall back to Ed25519-only");
  }
  return ml_dsa65;
}

function ed25519RawPublic(key) {
  return key.export({ type: "spki", format: "der" }).subarray(-32);
}
function ed25519PublicKeyId(key) {
  return sha256Hex(ed25519RawPublic(key)).slice(0, 32);
}

function sealStatement(sealed, entry) {
  return {
    schema_version: sealed.schema_version,
    hot_chain_sha256: sealed.hot_chain_sha256,
    head_digest: sealed.head_digest,
    hop_count: sealed.hop_count,
    hitl_proof_sha256: sealed.hitl_proof_sha256,
    signature_algorithm: entry.signature_algorithm,
    public_key_id: entry.public_key_id,
    signed_at_utc: sealed.signed_at_utc,
  };
}

export function sealHotPathChain(chain, mlDsaSecretKey, opts = {}) {
  const mldsa = requireMlDsa65();
  if (!mlDsaSecretKey) throw new SignerError("ML-DSA-65 secret key is required; signing refuses to fall back to Ed25519-only");
  const check = verifyHotPathChain(chain);
  if (check.result !== "PASS") throw new SignerError("hot-path chain does not verify: " + check.errors.join("; "));
  const when = opts.signedAt || utcNow();
  if (!validTime(when)) throw new SignerError("signed_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ");
  const hitl = opts.hitl ?? null;
  if (hitl !== null) {
    const problems = checkHitlProof(hitl, chain);
    if (problems.length) throw new SignerError(problems.join("; "));
  }
  const includeLegacyEd25519 = Boolean(opts.legacyEd25519 || opts.ed25519SecretKey);
  if (opts.legacyEd25519 && !opts.ed25519SecretKey) {
    throw new SignerError("--legacy-ed25519 needs an Ed25519 secret key");
  }
  const mlPk = mldsa.getPublicKey(mlDsaSecretKey);
  const signatures = [];
  if (includeLegacyEd25519) {
    const edPublic = crypto.createPublicKey(opts.ed25519SecretKey);
    signatures.push({ signature_algorithm: "Ed25519", public_key_id: ed25519PublicKeyId(edPublic) });
  }
  signatures.push({ signature_algorithm: "ML-DSA-65", public_key_id: publicKeyIdFor(mlPk) });
  const sealed = {
    schema_version: SEALED_SCHEMA,
    profile: HOT_PROFILE,
    hot_chain: chain,
    hot_chain_sha256: sha256Hex(canonicalBytes(chain)),
    head_digest: chain.head_digest,
    hop_count: chain.hop_count,
    hitl_proof: hitl,
    hitl_proof_sha256: hitl === null ? null : sha256Hex(canonicalBytes(hitl)),
    signed_at_utc: when,
    verification_policy: VERIFICATION_POLICY,
    signatures,
    scope_notice: SCOPE_NOTICE,
  };
  for (const entry of sealed.signatures) {
    const msg = canonicalBytes(sealStatement(sealed, entry));
    if (entry.signature_algorithm === "Ed25519") {
      entry.signature_b64 = crypto.sign(null, Buffer.from(msg), opts.ed25519SecretKey).toString("base64");
    } else {
      entry.signature_b64 = Buffer.from(mldsa.sign(msg, mlDsaSecretKey)).toString("base64");
    }
  }
  return sealed;
}

function strictB64(text) {
  if (typeof text !== "string" || !/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) return null;
  return Buffer.from(text, "base64");
}

export function verifySealedChain(sealed, trustedEd25519Public, trustedMlDsaPublic, opts = {}) {
  const errors = [];
  const warnings = [];
  const strict = Boolean(opts.strict);
  const report = {
    result: "FAIL",
    schema_version: isObject(sealed) ? sealed.schema_version ?? null : null,
    verification_policy: isObject(sealed) ? sealed.verification_policy ?? VERIFICATION_POLICY : VERIFICATION_POLICY,
    hot_chain: "not-checked",
    hitl_proof: "absent",
    algorithms: { Ed25519: false, "ML-DSA-65": false },
    algorithm_labels: { Ed25519: ED25519_LEGACY_LABEL, "ML-DSA-65": "required-pqc" },
    errors,
    warnings,
  };
  if (!isObject(sealed)) {
    errors.push("sealed receipt must be a JSON object");
    return report;
  }
  const allowed = ["schema_version", "profile", "hot_chain", "hot_chain_sha256", "head_digest", "hop_count", "hitl_proof", "hitl_proof_sha256", "signed_at_utc", "verification_policy", "signatures", "scope_notice"];
  unknownFields(sealed, allowed, "sealed receipt", errors);
  for (const k of allowed) if (k !== "profile" && k !== "scope_notice" && !(k in sealed)) errors.push("sealed receipt missing " + k);
  if (errors.length) return report;
  if (sealed.schema_version !== SEALED_SCHEMA) errors.push("schema_version must be " + SEALED_SCHEMA);
  if (![VERIFICATION_POLICY, LEGACY_VERIFICATION_POLICY].includes(sealed.verification_policy)) {
    errors.push("verification_policy must be ml_dsa_required or both_required");
  }
  if (!validTime(sealed.signed_at_utc)) errors.push("signed_at_utc is invalid");
  if ("scope_notice" in sealed && sealed.scope_notice !== SCOPE_NOTICE) errors.push("scope_notice does not match the required text");

  const chainReport = verifyHotPathChain(sealed.hot_chain);
  report.hot_chain = chainReport.result;
  for (const e of chainReport.errors) errors.push("hot_chain: " + e);
  if (isObject(sealed.hot_chain)) {
    if (sha256Hex(canonicalBytes(sealed.hot_chain)) !== sealed.hot_chain_sha256) errors.push("hot_chain_sha256 does not match the canonical JSON of hot_chain");
    if (sealed.hot_chain.head_digest !== sealed.head_digest) errors.push("head_digest does not match hot_chain.head_digest");
    if (sealed.hot_chain.hop_count !== sealed.hop_count) errors.push("hop_count does not match hot_chain.hop_count");
  }
  if (sealed.hitl_proof === null) {
    if (sealed.hitl_proof_sha256 !== null) errors.push("hitl_proof_sha256 must be null when hitl_proof is null");
  } else {
    const problems = checkHitlProof(sealed.hitl_proof, sealed.hot_chain);
    report.hitl_proof = problems.length ? "FAIL" : "PASS";
    errors.push(...problems);
    if (sha256Hex(canonicalBytes(sealed.hitl_proof)) !== sealed.hitl_proof_sha256) errors.push("hitl_proof_sha256 does not match hitl_proof");
  }

  const byAlg = {};
  if (!Array.isArray(sealed.signatures)) errors.push("signatures must be an array");
  else {
    for (const entry of sealed.signatures) {
      if (!isObject(entry)) { errors.push("signature entry must be an object"); continue; }
      unknownFields(entry, ["signature_algorithm", "public_key_id", "signature_b64"], "signature entry", errors);
      if (!["Ed25519", "ML-DSA-65"].includes(entry.signature_algorithm)) { errors.push("signature algorithm is not allowed"); continue; }
      if (byAlg[entry.signature_algorithm]) { errors.push("duplicate " + entry.signature_algorithm + " signature"); continue; }
      byAlg[entry.signature_algorithm] = entry;
    }
  }
  if (!byAlg["ML-DSA-65"]) {
    errors.push("sealed receipt is missing the required ML-DSA-65 signature");
    if (byAlg.Ed25519) warnings.push(ED25519_ONLY_WARNING);
    if (strict) errors.push("strict mode rejects a receipt that has no ML-DSA-65 signature");
  }
  if (!trustedMlDsaPublic) errors.push("a trusted ML-DSA-65 public key is required");

  if (byAlg.Ed25519) {
    warnings.push(ED25519_LEGACY_WARNING);
    if (!trustedEd25519Public) {
      warnings.push("Ed25519 is present as a legacy/classical signature and was not checked because no trusted Ed25519 public key was supplied");
      if (strict) errors.push("strict mode requires a trusted Ed25519 public key when a legacy Ed25519 signature is present");
    } else {
      const e = byAlg.Ed25519;
      if (e.public_key_id !== ed25519PublicKeyId(trustedEd25519Public)) {
        const msg = "Ed25519 public_key_id does not match the trusted Ed25519 public key";
        warnings.push(msg);
        if (strict) errors.push(msg);
      }
      const sig = strictB64(e.signature_b64);
      try {
        report.algorithms.Ed25519 = !!sig && sig.length === 64 && crypto.verify(null, Buffer.from(canonicalBytes(sealStatement(sealed, e))), trustedEd25519Public, sig);
      } catch {
        report.algorithms.Ed25519 = false;
      }
      if (!report.algorithms.Ed25519) {
        warnings.push("legacy/classical Ed25519 signature did not verify");
        if (strict) errors.push("strict mode: legacy/classical Ed25519 signature did not verify");
      }
    }
  }
  if (byAlg["ML-DSA-65"] && trustedMlDsaPublic) {
    const e = byAlg["ML-DSA-65"];
    if (e.public_key_id !== publicKeyIdFor(trustedMlDsaPublic)) errors.push("ML-DSA-65 public_key_id does not match the trusted ML-DSA-65 public key");
    const sig = strictB64(e.signature_b64);
    try {
      report.algorithms["ML-DSA-65"] = !!sig && sig.length === 3309 && ml_dsa65 && ml_dsa65.verify(new Uint8Array(sig), canonicalBytes(sealStatement(sealed, e)), trustedMlDsaPublic) === true;
    } catch {
      report.algorithms["ML-DSA-65"] = false;
    }
    if (!report.algorithms["ML-DSA-65"]) errors.push("ML-DSA-65 signature did not verify");
  }
  report.result = errors.length === 0 && report.algorithms["ML-DSA-65"] && report.hot_chain === "PASS" ? "PASS" : "FAIL";
  return report;
}

// ------------------------------------------------------------ cold path archive

function slhImpl(param) {
  const p = SLH_DSA_PARAMS[param];
  if (!p) throw new SignerError("unknown SLH-DSA parameter set " + param + "; use one of " + Object.keys(SLH_DSA_PARAMS).join(", "));
  return { ...p, signer: slh[p.impl] };
}

export function slhDsaKeygen(outDir, param = DEFAULT_SLH_DSA_PARAM, name = null) {
  const { signer, pk, sk } = slhImpl(param);
  const base = name || param.toLowerCase();
  fs.mkdirSync(outDir, { recursive: true });
  const secretPath = path.join(outDir, base + ".secret.b64");
  const publicPath = path.join(outDir, base + ".public.b64");
  for (const p of [secretPath, publicPath]) if (fs.existsSync(p)) throw new SignerError("refusing to overwrite existing key file " + p);
  const keys = signer.keygen();
  if (keys.secretKey.length !== sk || keys.publicKey.length !== pk) throw new SignerError("unexpected SLH-DSA key length");
  fs.writeFileSync(secretPath, Buffer.from(keys.secretKey).toString("base64") + "\n", { mode: 0o600, flag: "wx" });
  fs.chmodSync(secretPath, 0o600);
  fs.writeFileSync(publicPath, Buffer.from(keys.publicKey).toString("base64") + "\n", { flag: "wx" });
  return { algorithm: param, public_key_id: sha256Hex(keys.publicKey).slice(0, 32), secret_key_file: secretPath, public_key_file: publicPath };
}

export function loadSlhDsaKey(file, param, kind) {
  const { pk, sk } = slhImpl(param);
  const want = kind === "secret" ? sk : pk;
  const buf = strictB64(fs.readFileSync(file, "utf8").trim());
  if (!buf || buf.length !== want) throw new SignerError(file + " must hold a " + want + "-byte " + param + " " + kind + " key in base64");
  return new Uint8Array(buf);
}

function archiveStatement(env) {
  const { signature_b64, ...rest } = env;
  return rest;
}

export function buildColdArchiveEnvelope(sealed, slhSecretKey, opts = {}) {
  const param = opts.param || DEFAULT_SLH_DSA_PARAM;
  const { signer, sig } = slhImpl(param);
  if (!isObject(sealed) || sealed.schema_version !== SEALED_SCHEMA) throw new SignerError("archive input must be a " + SEALED_SCHEMA + " sealed receipt");
  const chainReport = verifyHotPathChain(sealed.hot_chain);
  if (chainReport.result !== "PASS") throw new SignerError("sealed hot-path chain does not verify: " + chainReport.errors.join("; "));
  const when = opts.archivedAt || utcNow();
  if (!validTime(when)) throw new SignerError("archived_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ");
  const pk = signer.getPublicKey ? signer.getPublicKey(slhSecretKey) : slhSecretKey.subarray(32, 32 + SLH_DSA_PARAMS[param].pk);
  const env = {
    schema_version: ARCHIVE_SCHEMA,
    tier: "cold-path-archival",
    profile: HOT_PROFILE,
    standard: "NIST FIPS 205",
    archival_signature_algorithm: param,
    parameter_set: { name: param, public_key_bytes: SLH_DSA_PARAMS[param].pk, secret_key_bytes: SLH_DSA_PARAMS[param].sk, signature_bytes: sig },
    sealed_receipt_sha256: sha256Hex(canonicalBytes(sealed)),
    hot_path_head_digest: sealed.head_digest,
    hop_count: sealed.hop_count,
    hot_path_signed_at_utc: sealed.signed_at_utc,
    archived_at_utc: when,
    retention_horizon: opts.retentionHorizon || "long-horizon",
    public_key_id: sha256Hex(pk).slice(0, 32),
    public_key_b64: Buffer.from(pk).toString("base64"),
    ledger: "none",
    scope_notice: SCOPE_NOTICE,
  };
  env.signature_b64 = Buffer.from(signer.sign(canonicalBytes(archiveStatement(env)), slhSecretKey)).toString("base64");
  return env;
}

export function verifyColdArchiveEnvelope(env, trustedSlhPublic, sealed = null) {
  const errors = [];
  const report = { result: "FAIL", archival_signature_algorithm: isObject(env) ? env.archival_signature_algorithm ?? null : null, signature_verified: false, sealed_binding: sealed ? "not-checked" : "not-supplied", errors };
  if (!isObject(env)) {
    errors.push("archive envelope must be a JSON object");
    return report;
  }
  const allowed = ["schema_version", "tier", "profile", "standard", "archival_signature_algorithm", "parameter_set", "sealed_receipt_sha256", "hot_path_head_digest", "hop_count", "hot_path_signed_at_utc", "archived_at_utc", "retention_horizon", "public_key_id", "public_key_b64", "ledger", "scope_notice", "signature_b64"];
  unknownFields(env, allowed, "archive envelope", errors);
  for (const k of allowed) if (!(k in env)) errors.push("archive envelope missing " + k);
  if (errors.length) return report;
  if (env.schema_version !== ARCHIVE_SCHEMA) errors.push("schema_version must be " + ARCHIVE_SCHEMA);
  if (env.tier !== "cold-path-archival") errors.push("tier must be cold-path-archival");
  if (env.standard !== "NIST FIPS 205") errors.push("standard must be NIST FIPS 205");
  if (env.ledger !== "none") errors.push("ledger must be none");
  if (env.scope_notice !== SCOPE_NOTICE) errors.push("scope_notice does not match the required text");
  const p = SLH_DSA_PARAMS[env.archival_signature_algorithm];
  if (!p) {
    errors.push("archival_signature_algorithm is not a FIPS 205 SLH-DSA parameter set");
    return report;
  }
  if (!isObject(env.parameter_set) || env.parameter_set.name !== env.archival_signature_algorithm || env.parameter_set.signature_bytes !== p.sig) {
    errors.push("parameter_set does not match " + env.archival_signature_algorithm);
  }
  if (!validTime(env.archived_at_utc)) errors.push("archived_at_utc is invalid");
  for (const k of ["sealed_receipt_sha256", "hot_path_head_digest"]) if (typeof env[k] !== "string" || !RE_SHA256.test(env[k])) errors.push(k + " is invalid");
  const embedded = strictB64(env.public_key_b64);
  if (!embedded || embedded.length !== p.pk) errors.push("public_key_b64 is not a " + p.pk + "-byte public key");
  let key = embedded;
  if (trustedSlhPublic) {
    if (!embedded || !Buffer.from(trustedSlhPublic).equals(embedded)) errors.push("the public key in the envelope differs from the trusted SLH-DSA public key");
    key = Buffer.from(trustedSlhPublic);
  } else {
    errors.push("a trusted SLH-DSA public key is required");
  }
  if (key && env.public_key_id !== sha256Hex(key).slice(0, 32)) errors.push("public_key_id does not match the SLH-DSA public key");
  const sig = strictB64(env.signature_b64);
  if (!sig || sig.length !== p.sig) errors.push("signature_b64 must be " + p.sig + " bytes for " + env.archival_signature_algorithm);
  else if (key) {
    try {
      report.signature_verified = slh[p.impl].verify(new Uint8Array(sig), canonicalBytes(archiveStatement(env)), new Uint8Array(key)) === true;
    } catch {
      report.signature_verified = false;
    }
    if (!report.signature_verified) errors.push(env.archival_signature_algorithm + " signature did not verify");
  }
  if (sealed !== null) {
    const bound = isObject(sealed) && sha256Hex(canonicalBytes(sealed)) === env.sealed_receipt_sha256 && sealed.head_digest === env.hot_path_head_digest;
    report.sealed_binding = bound ? "matched" : "mismatch";
    if (!bound) errors.push("the envelope does not bind the supplied sealed receipt");
  }
  report.result = errors.length === 0 ? "PASS" : "FAIL";
  return report;
}

// ------------------------------------------------------------ SCITT export

export function exportScittAgenticCommerceReceipt(sealed, opts = {}) {
  if (!isObject(sealed) || sealed.schema_version !== SEALED_SCHEMA) throw new SignerError("SCITT export input must be a " + SEALED_SCHEMA + " sealed receipt");
  const chainReport = verifyHotPathChain(sealed.hot_chain);
  if (chainReport.result !== "PASS") throw new SignerError("sealed hot-path chain does not verify: " + chainReport.errors.join("; "));
  for (const [k, v] of [["mandateRef", opts.mandateRef], ["x402PaymentRef", opts.x402PaymentRef], ["issuer", opts.issuer]]) {
    if (v !== undefined && v !== null && (typeof v !== "string" || !v || v.length > 500)) throw new SignerError(k + " must be a string of 1 to 500 characters");
  }
  const statement = {
    schema_version: SCITT_SCHEMA,
    profile: SCITT_PROFILE,
    statement_format: "deterministic-json",
    cose_mapping: {
      payload: "UTF-8 canonical JSON (sorted keys, no whitespace) of this statement without payload_sha256",
      envelope: "COSE_Sign1 Signed Statement (RFC 9052 / RFC 9943 SCITT); registration with a Transparency Service is optional",
      content_type: "application/agentic-commerce-receipt+json",
    },
    issuer: opts.issuer ?? "Hi Vibes LLC",
    subject: "agentic-commerce-receipt:" + sealed.head_digest,
    sealed_receipt_sha256: sha256Hex(canonicalBytes(sealed)),
    hot_path_head_digest: sealed.head_digest,
    hop_count: sealed.hop_count,
    hitl_proof_sha256: sealed.hitl_proof_sha256,
    mandate_ref: opts.mandateRef ?? null,
    x402_payment_ref: opts.x402PaymentRef ?? null,
    ledger: "none",
    proprietary_blockchain: false,
    scope_notice: SCOPE_NOTICE,
  };
  statement.payload_sha256 = sha256Hex(canonicalBytes(statement));
  return statement;
}

export function verifyScittAgenticCommerceReceipt(statement, sealed = null) {
  const errors = [];
  const report = { result: "FAIL", sealed_binding: sealed ? "not-checked" : "not-supplied", errors };
  if (!isObject(statement)) {
    errors.push("statement must be a JSON object");
    return report;
  }
  const allowed = ["schema_version", "profile", "statement_format", "cose_mapping", "issuer", "subject", "sealed_receipt_sha256", "hot_path_head_digest", "hop_count", "hitl_proof_sha256", "mandate_ref", "x402_payment_ref", "ledger", "proprietary_blockchain", "scope_notice", "payload_sha256"];
  unknownFields(statement, allowed, "statement", errors);
  for (const k of allowed) if (!(k in statement)) errors.push("statement missing " + k);
  if (errors.length) return report;
  if (statement.schema_version !== SCITT_SCHEMA) errors.push("schema_version must be " + SCITT_SCHEMA);
  if (statement.ledger !== "none" || statement.proprietary_blockchain !== false) errors.push("statement must not depend on a ledger or proprietary blockchain");
  const { payload_sha256, ...body } = statement;
  if (sha256Hex(canonicalBytes(body)) !== payload_sha256) errors.push("payload_sha256 does not match the canonical JSON of the statement");
  if (statement.subject !== "agentic-commerce-receipt:" + statement.hot_path_head_digest) errors.push("subject does not match hot_path_head_digest");
  if (sealed !== null) {
    const bound = isObject(sealed) && sha256Hex(canonicalBytes(sealed)) === statement.sealed_receipt_sha256 && sealed.head_digest === statement.hot_path_head_digest;
    report.sealed_binding = bound ? "matched" : "mismatch";
    if (!bound) errors.push("the statement does not bind the supplied sealed receipt");
  }
  report.canonical_json = canonicalJson(statement);
  report.result = errors.length === 0 ? "PASS" : "FAIL";
  return report;
}

// ------------------------------------------------------------ CLI

function parseArgs(argv) {
  const args = { _: [] };
  const flags = new Set(["legacy-ed25519", "strict"]);
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const v = argv[i + 1];
      if (flags.has(key) && (v === undefined || v.startsWith("--"))) {
        args[key] = true;
        continue;
      }
      if (v === undefined || v.startsWith("--")) throw new SignerError("--" + key + " needs a value");
      args[key] = v;
      i++;
    } else args._.push(a);
  }
  return args;
}
function need(args, key) {
  if (!args[key]) throw new SignerError("--" + key + " is required");
  return args[key];
}
function writeJson(file, obj) {
  const text = JSON.stringify(obj, null, 2) + "\n";
  if (file) fs.writeFileSync(file, text);
  else process.stdout.write(text);
}
function readEd(file, kind) {
  const key = kind === "secret" ? crypto.createPrivateKey(fs.readFileSync(file)) : crypto.createPublicKey(fs.readFileSync(file));
  if (key.asymmetricKeyType !== "ed25519") throw new SignerError(file + " is not an Ed25519 " + kind + " key");
  return key;
}

export function main(argv) {
  const [cmd, ...rest] = argv;
  if (cmd === "--version" || cmd === "version") {
    process.stdout.write(TWO_TIER_VERSION + "\n");
    return 0;
  }
  const args = parseArgs(rest);
  if (cmd === "hot-chain") {
    const hops = loadJson(need(args, "hops"));
    writeJson(args.out, buildHotPathChain(Array.isArray(hops) ? hops : hops.hops, { chainId: args["chain-id"] }));
    return 0;
  }
  if (cmd === "verify-hot-chain") {
    const r = verifyHotPathChain(loadJson(need(args, "chain")));
    process.stdout.write(JSON.stringify(r, null, 2) + "\n");
    return r.result === "PASS" ? 0 : 1;
  }
  if (cmd === "seal") {
    const legacy = Boolean(args["legacy-ed25519"]);
    const sealed = sealHotPathChain(
      loadJson(need(args, "chain")),
      decodeSecretKey(fs.readFileSync(need(args, "ml-dsa-secret-key"), "utf8")),
      {
        signedAt: args["signed-at"],
        hitl: args.hitl ? loadJson(args.hitl) : null,
        legacyEd25519: legacy,
        ed25519SecretKey: legacy ? readEd(need(args, "ed25519-secret-key"), "secret") : null,
      },
    );
    writeJson(args.out, sealed);
    return 0;
  }
  if (cmd === "verify-sealed") {
    const r = verifySealedChain(
      loadJson(need(args, "sealed")),
      args["trusted-ed25519-public-key"] ? readEd(args["trusted-ed25519-public-key"], "public") : null,
      decodePublicKey(fs.readFileSync(need(args, "trusted-ml-dsa-public-key"), "utf8")),
      { strict: Boolean(args.strict) },
    );
    process.stdout.write(JSON.stringify(r, null, 2) + "\n");
    return r.result === "PASS" ? 0 : 1;
  }
  if (cmd === "keygen-slh-dsa") {
    const r = slhDsaKeygen(need(args, "out-dir"), args.param || DEFAULT_SLH_DSA_PARAM, args.name);
    process.stdout.write(JSON.stringify(r, null, 2) + "\n");
    return 0;
  }
  if (cmd === "archive") {
    const param = args.param || DEFAULT_SLH_DSA_PARAM;
    const env = buildColdArchiveEnvelope(loadJson(need(args, "sealed")), loadSlhDsaKey(need(args, "slh-dsa-secret-key"), param, "secret"), {
      param,
      archivedAt: args["archived-at"],
      retentionHorizon: args["retention-horizon"],
    });
    writeJson(args.out, env);
    return 0;
  }
  if (cmd === "verify-archive") {
    const env = loadJson(need(args, "envelope"));
    const param = env && SLH_DSA_PARAMS[env.archival_signature_algorithm] ? env.archival_signature_algorithm : DEFAULT_SLH_DSA_PARAM;
    const r = verifyColdArchiveEnvelope(env, loadSlhDsaKey(need(args, "trusted-slh-dsa-public-key"), param, "public"), args.sealed ? loadJson(args.sealed) : null);
    process.stdout.write(JSON.stringify(r, null, 2) + "\n");
    return r.result === "PASS" ? 0 : 1;
  }
  if (cmd === "scitt-export") {
    writeJson(args.out, exportScittAgenticCommerceReceipt(loadJson(need(args, "sealed")), { mandateRef: args["mandate-ref"], x402PaymentRef: args["x402-payment-ref"], issuer: args.issuer }));
    return 0;
  }
  if (cmd === "scitt-verify") {
    const r = verifyScittAgenticCommerceReceipt(loadJson(need(args, "statement")), args.sealed ? loadJson(args.sealed) : null);
    process.stdout.write(JSON.stringify(r, null, 2) + "\n");
    return r.result === "PASS" ? 0 : 1;
  }
  throw new SignerError("unknown command. Use hot-chain, verify-hot-chain, seal, verify-sealed, keygen-slh-dsa, archive, verify-archive, scitt-export, or scitt-verify");
}

const isMain = process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);
if (isMain) {
  try {
    process.exitCode = main(process.argv.slice(2));
  } catch (exc) {
    process.stderr.write("error: " + exc.message + "\n");
    process.exitCode = 2;
  }
}
