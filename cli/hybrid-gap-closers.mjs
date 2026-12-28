#!/usr/bin/env node
/**
 * hybrid-gap-closers: detached hybrid Ed25519 + NIST FIPS 204 ML-DSA-65 sidecars
 * for (1) CycloneDX CBOM in-toto attestations and (2) human-approval decisions
 * such as an Open Agent Control Plane (OACP) SUSPEND_FOR_APPROVAL resolution.
 *
 * The sidecar follows the 1.2-hybrid-sidecar layout used by the hosted
 * hi-vibes-compliance-mcp v0.5.0 verifier: each signature entry signs the
 * canonical JSON of {schema_version, target_kind, target_schema_version,
 * target_receipt_sha256, signature_algorithm, public_key_id, signed_at_utc}.
 * Both signatures are always required here (verification_policy "both_required").
 *
 * Ed25519 uses node:crypto. ML-DSA-65 uses @noble/post-quantum, the same
 * library as cli/pqc-signer.mjs. The existing v1.1 ML-DSA-65 CLI is unchanged.
 *
 * Commands:
 *   keygen-ed25519 --out-dir DIR [--name ed25519]
 *   cbom-attest    --cbom FILE --out FILE
 *   sign           --target FILE --kind cbom-attestation|human-approval
 *                  --ed25519-secret-key FILE --ml-dsa-secret-key FILE
 *                  [--out FILE] [--signed-at YYYY-MM-DDTHH:MM:SSZ]
 *   verify         --target FILE --sidecar FILE
 *                  --trusted-ed25519-public-key FILE --trusted-ml-dsa-public-key FILE
 *
 * Exit codes: 0 pass, 1 verification failed, 2 input or usage error.
 *
 * SHA-256 hash-chained tamper-evident receipts with optional detached
 * post-quantum signature sidecar; not a SEC Rule 17a-4 compliant
 * recordkeeping archive, not a certification.
 */
import crypto from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

import {
  SignerError,
  canonicalBytes,
  decodePublicKey,
  decodeSecretKey,
  loadJson,
  publicKeyIdFor,
  utcNow,
} from "./pqc-signer.mjs";

export const HYBRID_SCHEMA_VERSION = "1.2-hybrid-sidecar";
export const HYBRID_KINDS = ["cbom-attestation", "human-approval"];
export const INTOTO_STATEMENT_TYPE = "https://in-toto.io/Statement/v1";
export const CYCLONEDX_PREDICATE_TYPE = "https://cyclonedx.org/bom";
export const SCOPE_NOTICE =
  "SHA-256 hash-chained tamper-evident receipts with optional detached " +
  "post-quantum signature sidecar; not a SEC Rule 17a-4 compliant " +
  "recordkeeping archive, not a certification.";

const RE_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RE_SHA256 = /^[0-9a-f]{64}$/;
const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

function sha256Hex(bytes) {
  return crypto.createHash("sha256").update(bytes).digest("hex");
}

function writeJson(file, obj) {
  fs.mkdirSync(path.dirname(path.resolve(file)), { recursive: true });
  fs.writeFileSync(file, JSON.stringify(obj, null, 2) + "\n", "utf8");
}

function validTime(value) {
  if (typeof value !== "string" || !RE_TIME.test(value)) return false;
  const d = new Date(value);
  return !Number.isNaN(d.getTime()) && d.toISOString().slice(0, 19) + "Z" === value;
}

// ------------------------------------------------------------ Ed25519 keys

export function ed25519Keygen(outDir, name = "ed25519") {
  fs.mkdirSync(outDir, { recursive: true });
  const secretPath = path.join(outDir, name + ".secret.pem");
  const publicPath = path.join(outDir, name + ".public.pem");
  for (const p of [secretPath, publicPath]) {
    if (fs.existsSync(p)) throw new SignerError("refusing to overwrite existing key file " + p);
  }
  const { publicKey, privateKey } = crypto.generateKeyPairSync("ed25519");
  fs.writeFileSync(secretPath, privateKey.export({ type: "pkcs8", format: "pem" }), { mode: 0o600, flag: "wx" });
  fs.chmodSync(secretPath, 0o600);
  fs.writeFileSync(publicPath, publicKey.export({ type: "spki", format: "pem" }), { encoding: "ascii", flag: "wx" });
  const raw = publicKey.export({ type: "spki", format: "der" }).subarray(-32);
  return {
    algorithm: "Ed25519",
    public_key_id: sha256Hex(raw).slice(0, 32),
    secret_key_file: secretPath,
    public_key_file: publicPath,
  };
}

function loadEd25519Secret(file) {
  let key;
  try {
    key = crypto.createPrivateKey(fs.readFileSync(file));
  } catch (exc) {
    throw new SignerError("cannot read Ed25519 secret key " + file + ": " + exc.message);
  }
  if (key.asymmetricKeyType !== "ed25519") throw new SignerError(file + " is not an Ed25519 private key");
  return key;
}

export function loadEd25519Public(file) {
  let key;
  try {
    key = crypto.createPublicKey(fs.readFileSync(file));
  } catch (exc) {
    throw new SignerError("cannot read Ed25519 public key " + file + ": " + exc.message);
  }
  if (key.asymmetricKeyType !== "ed25519") throw new SignerError(file + " is not an Ed25519 public key");
  return key;
}

function ed25519PublicKeyId(key) {
  const raw = key.export({ type: "spki", format: "der" }).subarray(-32);
  return sha256Hex(raw).slice(0, 32);
}

// ------------------------------------------------------------ CBOM attestation

function cbomSubjectName(cbom) {
  const comp = cbom.metadata && isObject(cbom.metadata.component) ? cbom.metadata.component : null;
  if (comp && typeof comp.name === "string" && comp.name) {
    return comp.version ? comp.name + "@" + comp.version : comp.name;
  }
  if (typeof cbom.serialNumber === "string" && cbom.serialNumber) return cbom.serialNumber;
  return "cyclonedx-cbom";
}

export function checkCbom(cbom) {
  const errors = [];
  if (!isObject(cbom)) return ["CBOM must be a JSON object"];
  if (cbom.bomFormat !== "CycloneDX") errors.push('CBOM bomFormat must be "CycloneDX"');
  if (typeof cbom.specVersion !== "string" || !/^1\.[4-9]$/.test(cbom.specVersion)) {
    errors.push("CBOM specVersion must be a CycloneDX 1.x version (1.4 or later, which support cryptographic assets)");
  }
  const comps = Array.isArray(cbom.components) ? cbom.components : [];
  if (!comps.some((c) => isObject(c) && c.type === "cryptographic-asset")) {
    errors.push("CBOM has no component of type cryptographic-asset; it does not look like a CBOM");
  }
  return errors;
}

/** Wrap a CycloneDX CBOM (for example from cdxgen or IBM CBOMkit) as an in-toto Statement v1. */
export function cbomToAttestation(cbom) {
  const errors = checkCbom(cbom);
  if (errors.length) throw new SignerError(errors.join("; "));
  return {
    _type: INTOTO_STATEMENT_TYPE,
    subject: [
      {
        name: cbomSubjectName(cbom),
        digest: { sha256: sha256Hex(canonicalBytes(cbom)) },
      },
    ],
    predicateType: CYCLONEDX_PREDICATE_TYPE,
    predicate: cbom,
  };
}

export function checkAttestation(att) {
  const errors = [];
  if (!isObject(att)) return ["attestation must be a JSON object"];
  if (att._type !== INTOTO_STATEMENT_TYPE) errors.push("_type must be " + INTOTO_STATEMENT_TYPE);
  if (att.predicateType !== CYCLONEDX_PREDICATE_TYPE) errors.push("predicateType must be " + CYCLONEDX_PREDICATE_TYPE);
  if (!Array.isArray(att.subject) || att.subject.length !== 1 || !isObject(att.subject[0])) {
    errors.push("subject must contain exactly one entry");
    return errors;
  }
  errors.push(...checkCbom(att.predicate).map((e) => "predicate: " + e));
  const digest = att.subject[0].digest;
  if (!isObject(digest) || typeof digest.sha256 !== "string" || !RE_SHA256.test(digest.sha256)) {
    errors.push("subject[0].digest.sha256 must be 64 lowercase hex characters");
  } else if (isObject(att.predicate) && digest.sha256 !== sha256Hex(canonicalBytes(att.predicate))) {
    errors.push("subject[0].digest.sha256 does not match the canonical JSON of the CBOM predicate");
  }
  return errors;
}

export function checkApproval(decision) {
  const errors = [];
  if (!isObject(decision)) return ["approval decision must be a JSON object"];
  if (typeof decision.decision_id !== "string" || !decision.decision_id) errors.push("decision_id is required");
  if (typeof decision.escalation_state !== "string" || !decision.escalation_state) {
    errors.push("escalation_state is required (for example SUSPEND_FOR_APPROVAL)");
  }
  const res = decision.human_resolution;
  if (!isObject(res)) {
    errors.push("human_resolution is required: sign the decision after a named human resolved it");
  } else {
    if (!["approved", "rejected"].includes(res.outcome)) errors.push("human_resolution.outcome must be approved or rejected");
    if (typeof res.approver_id !== "string" || !res.approver_id) errors.push("human_resolution.approver_id is required");
  }
  return errors;
}

export function detectHybridKind(target) {
  if (isObject(target) && (target._type === INTOTO_STATEMENT_TYPE || "predicateType" in target)) return "cbom-attestation";
  if (isObject(target) && ("escalation_state" in target || "human_resolution" in target)) return "human-approval";
  throw new SignerError("cannot detect target kind; pass --kind cbom-attestation or human-approval");
}

function checkTarget(target, kind) {
  if (kind === "cbom-attestation") return checkAttestation(target);
  if (kind === "human-approval") return checkApproval(target);
  return ["kind must be cbom-attestation or human-approval"];
}

function targetSchemaVersion(target, kind) {
  if (kind === "cbom-attestation") return "intoto-statement-v1+cyclonedx-" + target.predicate.specVersion;
  return typeof target.schema_version === "string" && target.schema_version ? target.schema_version.slice(0, 60) : "human-approval-1";
}

// ------------------------------------------------------------ hybrid sidecar

function statement(sidecar, entry) {
  return {
    schema_version: sidecar.schema_version,
    target_kind: sidecar.target_kind,
    target_schema_version: sidecar.target_schema_version,
    target_receipt_sha256: sidecar.target_receipt_sha256,
    signature_algorithm: entry.signature_algorithm,
    public_key_id: entry.public_key_id,
    signed_at_utc: sidecar.signed_at_utc,
  };
}

export function signHybrid(target, edSecretKey, mlDsaSecretKey, opts = {}) {
  const kind = opts.kind || detectHybridKind(target);
  if (!HYBRID_KINDS.includes(kind)) throw new SignerError("--kind must be cbom-attestation or human-approval");
  const detected = detectHybridKind(target);
  if (detected !== kind) throw new SignerError("--kind " + kind + " does not match the target, which looks like " + detected);
  const problems = checkTarget(target, kind);
  if (problems.length) throw new SignerError(problems.join("; "));
  const when = opts.signedAt || utcNow();
  if (!validTime(when)) throw new SignerError("signed_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ");

  const edPublic = crypto.createPublicKey(edSecretKey);
  const mlPk = ml_dsa65.getPublicKey(mlDsaSecretKey);
  const sidecar = {
    schema_version: HYBRID_SCHEMA_VERSION,
    target_kind: kind,
    target_schema_version: targetSchemaVersion(target, kind),
    target_receipt_sha256: sha256Hex(canonicalBytes(target)),
    signed_at_utc: when,
    verification_policy: "both_required",
    signatures: [
      { signature_algorithm: "Ed25519", public_key_id: ed25519PublicKeyId(edPublic) },
      { signature_algorithm: "ML-DSA-65", public_key_id: publicKeyIdFor(mlPk) },
    ],
    scope_notice: SCOPE_NOTICE,
  };
  const edMsg = canonicalBytes(statement(sidecar, sidecar.signatures[0]));
  sidecar.signatures[0].signature_b64 = crypto.sign(null, Buffer.from(edMsg), edSecretKey).toString("base64");
  const pqMsg = canonicalBytes(statement(sidecar, sidecar.signatures[1]));
  sidecar.signatures[1].signature_b64 = Buffer.from(ml_dsa65.sign(pqMsg, mlDsaSecretKey)).toString("base64");
  return sidecar;
}

export function verifyHybrid(target, sidecar, trustedEd25519Public, trustedMlDsaPublic) {
  const errors = [];
  const report = {
    result: "FAIL",
    schema_version: isObject(sidecar) ? sidecar.schema_version ?? null : null,
    verification_policy: "both_required",
    algorithms: { Ed25519: false, "ML-DSA-65": false },
    errors,
  };
  if (!isObject(sidecar)) {
    errors.push("sidecar must be a JSON object");
    return report;
  }
  const allowed = ["schema_version", "target_kind", "target_schema_version", "target_receipt_sha256", "signed_at_utc", "verification_policy", "signatures", "scope_notice"];
  for (const k of Object.keys(sidecar)) if (!allowed.includes(k)) errors.push("hybrid sidecar has unknown field " + k);
  for (const k of ["schema_version", "target_kind", "target_schema_version", "target_receipt_sha256", "signed_at_utc", "signatures"]) {
    if (!(k in sidecar)) errors.push("hybrid sidecar missing " + k);
  }
  if (errors.length) return report;
  if (sidecar.schema_version !== HYBRID_SCHEMA_VERSION) errors.push("schema_version must be 1.2-hybrid-sidecar");
  if (!HYBRID_KINDS.includes(sidecar.target_kind)) errors.push("target_kind must be cbom-attestation or human-approval");
  if (typeof sidecar.target_receipt_sha256 !== "string" || !RE_SHA256.test(sidecar.target_receipt_sha256)) errors.push("target_receipt_sha256 is invalid");
  if (!validTime(sidecar.signed_at_utc)) errors.push("signed_at_utc is invalid");
  if ("verification_policy" in sidecar && sidecar.verification_policy !== "both_required") errors.push("this helper requires verification_policy both_required");
  if ("scope_notice" in sidecar && sidecar.scope_notice !== SCOPE_NOTICE) errors.push("scope_notice does not match the required text");
  if (!Array.isArray(sidecar.signatures)) errors.push("signatures must be an array");
  if (errors.length) return report;

  let kind;
  try {
    kind = detectHybridKind(target);
  } catch (exc) {
    errors.push(exc.message);
    return report;
  }
  if (kind !== sidecar.target_kind) errors.push("target_kind is " + sidecar.target_kind + ", but the target looks like " + kind);
  errors.push(...checkTarget(target, kind));
  if (sha256Hex(canonicalBytes(target)) !== sidecar.target_receipt_sha256) {
    errors.push("target_receipt_sha256 does not match the canonical JSON of the target");
  }

  const byAlg = {};
  for (const entry of sidecar.signatures) {
    if (!isObject(entry)) { errors.push("signature entry must be an object"); continue; }
    for (const k of Object.keys(entry)) if (!["signature_algorithm", "public_key_id", "signature_b64"].includes(k)) errors.push("signature entry has unknown field " + k);
    if (!["Ed25519", "ML-DSA-65"].includes(entry.signature_algorithm)) { errors.push("signature algorithm is not allowed"); continue; }
    if (byAlg[entry.signature_algorithm]) { errors.push("duplicate " + entry.signature_algorithm + " signature"); continue; }
    if (typeof entry.signature_b64 !== "string" || typeof entry.public_key_id !== "string") { errors.push("signature entry is missing fields"); continue; }
    byAlg[entry.signature_algorithm] = entry;
  }
  for (const alg of ["Ed25519", "ML-DSA-65"]) if (!byAlg[alg]) errors.push("hybrid sidecar is missing the " + alg + " signature");

  if (!trustedEd25519Public) errors.push("a trusted Ed25519 public key is required");
  if (!trustedMlDsaPublic) errors.push("a trusted ML-DSA-65 public key is required");

  if (byAlg.Ed25519 && trustedEd25519Public) {
    if (byAlg.Ed25519.public_key_id !== ed25519PublicKeyId(trustedEd25519Public)) errors.push("Ed25519 public_key_id does not match the trusted Ed25519 public key");
    try {
      const sig = Buffer.from(byAlg.Ed25519.signature_b64, "base64");
      report.algorithms.Ed25519 = sig.length === 64 && crypto.verify(null, Buffer.from(canonicalBytes(statement(sidecar, byAlg.Ed25519))), trustedEd25519Public, sig);
    } catch {
      report.algorithms.Ed25519 = false;
    }
    if (!report.algorithms.Ed25519) errors.push("Ed25519 signature did not verify");
  }
  if (byAlg["ML-DSA-65"] && trustedMlDsaPublic) {
    if (byAlg["ML-DSA-65"].public_key_id !== publicKeyIdFor(trustedMlDsaPublic)) errors.push("ML-DSA-65 public_key_id does not match the trusted ML-DSA-65 public key");
    try {
      const sig = new Uint8Array(Buffer.from(byAlg["ML-DSA-65"].signature_b64, "base64"));
      report.algorithms["ML-DSA-65"] = ml_dsa65.verify(sig, canonicalBytes(statement(sidecar, byAlg["ML-DSA-65"])), trustedMlDsaPublic) === true;
    } catch {
      report.algorithms["ML-DSA-65"] = false;
    }
    if (!report.algorithms["ML-DSA-65"]) errors.push("ML-DSA-65 signature did not verify");
  }
  report.result = errors.length === 0 && report.algorithms.Ed25519 && report.algorithms["ML-DSA-65"] ? "PASS" : "FAIL";
  return report;
}

// ------------------------------------------------------------ CLI

function parseArgs(argv) {
  const args = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      const next = argv[i + 1];
      if (next === undefined || next.startsWith("--")) args[key] = true;
      else { args[key] = next; i++; }
    } else args._.push(a);
  }
  return args;
}

function need(args, key) {
  if (typeof args[key] !== "string") throw new SignerError("--" + key + " is required");
  return args[key];
}

export function main(argv) {
  const [command, ...rest] = argv;
  const args = parseArgs(rest);
  try {
    if (command === "keygen-ed25519") {
      console.log(JSON.stringify(ed25519Keygen(typeof args["out-dir"] === "string" ? args["out-dir"] : "keys", typeof args.name === "string" ? args.name : "ed25519"), null, 2));
      return 0;
    }
    if (command === "cbom-attest") {
      const att = cbomToAttestation(loadJson(need(args, "cbom")));
      const out = need(args, "out");
      writeJson(out, att);
      console.log(JSON.stringify({ result: "OK", attestation: out, subject: att.subject[0] }, null, 2));
      return 0;
    }
    if (command === "sign") {
      const target = loadJson(need(args, "target"));
      const ed = loadEd25519Secret(need(args, "ed25519-secret-key"));
      const ml = decodeSecretKey(fs.readFileSync(need(args, "ml-dsa-secret-key"), "utf8"));
      const sidecar = signHybrid(target, ed, ml, {
        kind: typeof args.kind === "string" ? args.kind : undefined,
        signedAt: typeof args["signed-at"] === "string" ? args["signed-at"] : undefined,
      });
      const out = typeof args.out === "string" ? args.out : args.target + ".hybrid.sig.json";
      writeJson(out, sidecar);
      console.log(JSON.stringify({ result: "OK", sidecar: out, target_kind: sidecar.target_kind, target_receipt_sha256: sidecar.target_receipt_sha256 }, null, 2));
      return 0;
    }
    if (command === "verify") {
      const target = loadJson(need(args, "target"));
      const sidecar = loadJson(need(args, "sidecar"));
      const ed = loadEd25519Public(need(args, "trusted-ed25519-public-key"));
      const ml = decodePublicKey(fs.readFileSync(need(args, "trusted-ml-dsa-public-key"), "utf8"));
      const report = verifyHybrid(target, sidecar, ed, ml);
      console.log(JSON.stringify(report, null, 2));
      return report.result === "PASS" ? 0 : 1;
    }
    throw new SignerError("usage: hybrid-gap-closers.mjs keygen-ed25519|cbom-attest|sign|verify [options]");
  } catch (exc) {
    if (exc instanceof SignerError) {
      console.error(JSON.stringify({ result: "ERROR", error: exc.message }));
      return 2;
    }
    throw exc;
  }
}

if (process.argv[1] && path.resolve(process.argv[1]) === fileURLToPath(import.meta.url)) {
  process.exit(main(process.argv.slice(2)));
}
