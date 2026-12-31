#!/usr/bin/env node
/**
 * pqc-receipt-signer (Node.js): detached NIST FIPS 204 ML-DSA-65 signature sidecars.
 *
 * Implements the v1.1 detached post-quantum signature sidecar from
 * docs/pqc-sidecar-v1.1-spec.md for sha256-compliance-receipts and
 * human-override-log-spec. ML-DSA-65 uses @noble/post-quantum (pure JS, MIT).
 *
 * Commands: keygen, sign, verify, verify-vectors
 *
 * SHA-256 hash-chained tamper-evident receipts with optional detached
 * post-quantum signature sidecar; not a SEC Rule 17a-4 compliant
 * recordkeeping archive, not a certification.
 */
import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { ml_dsa65 } from "@noble/post-quantum/ml-dsa.js";

// Node 18 does not expose the Web Crypto global by default; @noble/hashes needs
// crypto.getRandomValues for key generation and randomized signing.
if (!globalThis.crypto || typeof globalThis.crypto.getRandomValues !== "function") {
  const { webcrypto } = await import("node:crypto");
  Object.defineProperty(globalThis, "crypto", { value: webcrypto, configurable: true });
}

export const VERSION = "0.7.0";
export const ALGORITHM = "ML-DSA-65";
export const SCHEMA_VERSION = "1.1-sidecar";
export const SCOPE_NOTICE =
  "SHA-256 hash-chained tamper-evident receipts with optional detached " +
  "post-quantum signature sidecar; not a SEC Rule 17a-4 compliant " +
  "recordkeeping archive, not a certification.";
const MAX_SAFE_INT = 9007199254740991;
const PK_LEN = 1952;
const SK_LEN = 4032;
const SIG_LEN = 3309;
const TARGET_KINDS = ["receipt", "receipt-chain", "override-log", "tool-manifest"];
const ALLOWED_ALGORITHMS = [
  "ML-DSA-65",
  "ML-DSA-87",
  "SLH-DSA-SHA2-128s",
  "SLH-DSA-SHA2-256s",
  "Ed25519+ML-DSA-65",
];
const SIDECAR_FIELDS = new Set([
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
]);
const SIDECAR_REQUIRED = [
  "schema_version",
  "target_kind",
  "target_receipt_sha256",
  "signature_algorithm",
  "public_key_id",
  "public_key_pem_or_b64",
  "signature_b64",
  "signed_at_utc",
  "scope_notice",
];
const RE_SHA256 = /^[0-9a-f]{64}$/;
const RE_SHA384 = /^[0-9a-f]{96}$/;
const RE_TENANT = /^[A-Za-z0-9][A-Za-z0-9._-]{0,63}$/;
const RE_KEY_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,127}$/;
const RE_TIME = /^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$/;
const RE_B64 = /^[A-Za-z0-9+/]+={0,2}$/;
const SPKI_PREFIX = Buffer.from("308207b2300b0609608648016503040312038207a100", "hex");
const SECRET_LABEL = "ML-DSA-65 SECRET KEY";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(HERE, "..");

export class SignerError extends Error {}

// ------------------------------------------------------------ canonical JSON

function compareCodePoints(a, b) {
  const aa = Array.from(a);
  const bb = Array.from(b);
  const n = Math.min(aa.length, bb.length);
  for (let i = 0; i < n; i++) {
    const d = aa[i].codePointAt(0) - bb[i].codePointAt(0);
    if (d !== 0) return d;
  }
  return aa.length - bb.length;
}

function assertJsonValue(value, p) {
  if (value === null || typeof value === "string" || typeof value === "boolean") return;
  if (typeof value === "number") {
    if (!Number.isFinite(value)) throw new SignerError(p + ": non-finite numbers are not allowed");
    if (!Number.isInteger(value)) {
      throw new SignerError(p + ": non-integer numbers are not allowed in canonical JSON");
    }
    if (Math.abs(value) > MAX_SAFE_INT) {
      throw new SignerError(p + ": integer is outside the safe range for cross-language hashing");
    }
    return;
  }
  if (Array.isArray(value)) {
    value.forEach((item, i) => assertJsonValue(item, p + "[" + i + "]"));
    return;
  }
  if (typeof value === "object") {
    for (const key of Object.keys(value)) assertJsonValue(value[key], p + "." + key);
    return;
  }
  throw new SignerError(p + ": unsupported JSON value type");
}

function serialize(value) {
  if (value === null || typeof value !== "object") {
    if (typeof value === "number" && Object.is(value, -0)) return "0";
    return JSON.stringify(value);
  }
  if (Array.isArray(value)) return "[" + value.map(serialize).join(",") + "]";
  const keys = Object.keys(value).sort(compareCodePoints);
  return "{" + keys.map((k) => JSON.stringify(k) + ":" + serialize(value[k])).join(",") + "}";
}

export function canonicalJson(value) {
  assertJsonValue(value, "$");
  return serialize(value);
}

export function canonicalBytes(value) {
  return Buffer.from(canonicalJson(value), "utf8");
}

// Strict JSON parse that rejects duplicate object keys (JSON.parse keeps the last one silently).
function checkDuplicateKeys(text) {
  let i = 0;
  const ws = () => {
    while (i < text.length && " \t\n\r".includes(text[i])) i++;
  };
  const str = () => {
    let out = "";
    i++; // opening quote
    while (i < text.length) {
      const c = text[i];
      if (c === '"') {
        i++;
        return out;
      }
      if (c === "\\") {
        const n = text[i + 1];
        if (n === "u") {
          out += String.fromCharCode(parseInt(text.slice(i + 2, i + 6), 16));
          i += 6;
        } else {
          out += n;
          i += 2;
        }
        continue;
      }
      out += c;
      i++;
    }
    return out;
  };
  const value = () => {
    ws();
    const c = text[i];
    if (c === "{") {
      i++;
      const seen = new Set();
      ws();
      if (text[i] === "}") {
        i++;
        return;
      }
      for (;;) {
        ws();
        const key = str();
        if (seen.has(key)) throw new SignerError("duplicate object key " + JSON.stringify(key));
        seen.add(key);
        ws();
        i++; // colon
        value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        i++; // closing brace
        return;
      }
    }
    if (c === "[") {
      i++;
      ws();
      if (text[i] === "]") {
        i++;
        return;
      }
      for (;;) {
        value();
        ws();
        if (text[i] === ",") {
          i++;
          continue;
        }
        i++;
        return;
      }
    }
    if (c === '"') {
      str();
      return;
    }
    while (i < text.length && !",]} \t\n\r".includes(text[i])) i++;
  };
  value();
}

export function parseJsonStrict(text, label = "input") {
  let parsed;
  try {
    parsed = JSON.parse(text);
  } catch (exc) {
    throw new SignerError(label + ": invalid JSON: " + exc.message);
  }
  checkDuplicateKeys(text);
  return parsed;
}

export function loadJson(file) {
  let buf;
  try {
    buf = fs.readFileSync(file);
  } catch (exc) {
    throw new SignerError("cannot read " + file + ": " + (exc.code || exc.message));
  }
  let text;
  try {
    text = new TextDecoder("utf-8", { fatal: true }).decode(buf);
  } catch {
    throw new SignerError(file + ": not valid UTF-8");
  }
  return parseJsonStrict(text, file);
}

function writeJson(file, obj, mode) {
  const text = JSON.stringify(obj, null, 2) + "\n";
  if (mode === undefined) fs.writeFileSync(file, text, "utf8");
  else {
    fs.writeFileSync(file, text, { encoding: "utf8", mode });
    fs.chmodSync(file, mode);
  }
}

// ------------------------------------------------------------ targets

const isObject = (v) => v !== null && typeof v === "object" && !Array.isArray(v);

export function detectTargetKind(target) {
  if (!isObject(target)) {
    throw new SignerError("target must be a JSON object (a receipt, a receipt chain, an override log, or a tool manifest)");
  }
  if (Array.isArray(target.receipts)) return "receipt-chain";
  if (Array.isArray(target.records)) return "override-log";
  if ("receipt_hash" in target) return "receipt";
  if (Array.isArray(target.tools)) return "tool-manifest";
  throw new SignerError("cannot detect target kind; pass --kind receipt, receipt-chain, override-log, or tool-manifest");
}

function targetTenant(target, kind) {
  if (typeof target.tenant_id === "string") return target.tenant_id;
  if (kind === "override-log") {
    const tenants = new Set();
    for (const r of target.records || []) {
      if (isObject(r) && "tenant_id" in r) tenants.add(r.tenant_id);
    }
    if (tenants.size === 1) {
      const only = [...tenants][0];
      return typeof only === "string" ? only : null;
    }
  }
  return null;
}

function targetCount(target, kind) {
  if (kind === "receipt-chain" && Number.isInteger(target.receipt_count)) return target.receipt_count;
  if (kind === "override-log" && Number.isInteger(target.record_count)) return target.record_count;
  return null;
}

export function targetDigests(target) {
  const data = canonicalBytes(target);
  return [createHash("sha256").update(data).digest("hex"), createHash("sha384").update(data).digest("hex")];
}

// ------------------------------------------------------------ keys

export function publicKeyIdFor(pk) {
  return createHash("sha256").update(pk).digest("hex").slice(0, 32);
}

function pem(label, der) {
  const b64 = Buffer.from(der).toString("base64");
  const lines = [];
  for (let i = 0; i < b64.length; i += 64) lines.push(b64.slice(i, i + 64));
  return "-----BEGIN " + label + "-----\n" + lines.join("\n") + "\n-----END " + label + "-----\n";
}

function readPemOrB64(input) {
  const text = String(input).trim();
  if (text.startsWith("-----BEGIN")) {
    const m = /^-----BEGIN ([A-Z0-9 \-]+)-----([A-Za-z0-9+/=\s]+)-----END \1-----$/.exec(text);
    if (!m) throw new SignerError("malformed PEM block");
    return decodeB64(m[2].replace(/\s+/g, ""));
  }
  return decodeB64(text.replace(/\s+/g, ""));
}

function decodeB64(text) {
  if (!/^[A-Za-z0-9+/]*={0,2}$/.test(text) || text.length % 4 !== 0) {
    throw new SignerError("key is not valid base64 or PEM");
  }
  return Buffer.from(text, "base64");
}

export function decodePublicKey(value) {
  const data = readPemOrB64(value);
  if (data.length === PK_LEN) return new Uint8Array(data);
  if (data.length === SPKI_PREFIX.length + PK_LEN && data.subarray(0, SPKI_PREFIX.length).equals(SPKI_PREFIX)) {
    return new Uint8Array(data.subarray(SPKI_PREFIX.length));
  }
  throw new SignerError("public key must be a " + PK_LEN + "-byte ML-DSA-65 key or its SPKI encoding");
}

export function encodePublicKeySpkiPem(pk) {
  return pem("PUBLIC KEY", Buffer.concat([SPKI_PREFIX, Buffer.from(pk)]));
}

export function decodeSecretKey(text) {
  const data = readPemOrB64(text);
  if (data.length !== SK_LEN) {
    throw new SignerError("secret key must be the " + SK_LEN + "-byte ML-DSA-65 secret key in PEM or base64");
  }
  return new Uint8Array(data);
}

export function keygen(outDir, name = "ml-dsa-65") {
  fs.mkdirSync(outDir, { recursive: true });
  const secretPath = path.join(outDir, name + ".secret.pem");
  const publicPath = path.join(outDir, name + ".public.pem");
  for (const p of [secretPath, publicPath]) {
    if (fs.existsSync(p)) throw new SignerError("refusing to overwrite existing key file " + p);
  }
  const { secretKey, publicKey } = ml_dsa65.keygen();
  fs.writeFileSync(secretPath, pem(SECRET_LABEL, secretKey), { mode: 0o600, flag: "wx" });
  fs.chmodSync(secretPath, 0o600);
  fs.writeFileSync(publicPath, encodePublicKeySpkiPem(publicKey), "ascii");
  return {
    algorithm: ALGORITHM,
    public_key_id: publicKeyIdFor(publicKey),
    secret_key_file: secretPath,
    public_key_file: publicPath,
  };
}

// ------------------------------------------------------------ sidecar

function validTime(value) {
  if (typeof value !== "string" || !RE_TIME.test(value)) return false;
  const d = new Date(value);
  if (Number.isNaN(d.getTime())) return false;
  return d.toISOString().slice(0, 19) + "Z" === value;
}

export function utcNow() {
  return new Date().toISOString().slice(0, 19) + "Z";
}

const isInt = (v) => typeof v === "number" && Number.isInteger(v);

export function validateSidecarShape(sidecar) {
  const errors = [];
  if (!isObject(sidecar)) return ["sidecar: must be a JSON object"];
  for (const key of Object.keys(sidecar).filter((k) => !SIDECAR_FIELDS.has(k)).sort()) {
    errors.push("sidecar: unknown field " + JSON.stringify(key));
  }
  for (const key of SIDECAR_REQUIRED) {
    if (!(key in sidecar)) errors.push("sidecar: missing required field " + key);
  }
  if (errors.length) return errors;
  if (sidecar.schema_version !== SCHEMA_VERSION) errors.push('sidecar: schema_version must be "1.1-sidecar"');
  if (!TARGET_KINDS.includes(sidecar.target_kind)) {
    errors.push("sidecar: target_kind must be receipt, receipt-chain, override-log, or tool-manifest");
  }
  if ("target_schema_version" in sidecar && sidecar.target_schema_version !== "1.0") {
    errors.push('sidecar: target_schema_version must be "1.0"');
  }
  if ("tenant_id" in sidecar && !(typeof sidecar.tenant_id === "string" && RE_TENANT.test(sidecar.tenant_id))) {
    errors.push("sidecar: tenant_id has an invalid format");
  }
  if (!(typeof sidecar.target_receipt_sha256 === "string" && RE_SHA256.test(sidecar.target_receipt_sha256))) {
    errors.push("sidecar: target_receipt_sha256 must be 64 lowercase hex characters");
  }
  if (
    "target_receipt_sha384" in sidecar &&
    !(typeof sidecar.target_receipt_sha384 === "string" && RE_SHA384.test(sidecar.target_receipt_sha384))
  ) {
    errors.push("sidecar: target_receipt_sha384 must be 96 lowercase hex characters");
  }
  if ("target_head_hash" in sidecar && !(typeof sidecar.target_head_hash === "string" && RE_SHA256.test(sidecar.target_head_hash))) {
    errors.push("sidecar: target_head_hash must be 64 lowercase hex characters");
  }
  if ("target_record_count" in sidecar && !(isInt(sidecar.target_record_count) && sidecar.target_record_count >= 0)) {
    errors.push("sidecar: target_record_count must be a non-negative integer");
  }
  if (!ALLOWED_ALGORITHMS.includes(sidecar.signature_algorithm)) {
    errors.push("sidecar: signature_algorithm is not one of the v1.1 algorithms");
  }
  if (!(typeof sidecar.public_key_id === "string" && RE_KEY_ID.test(sidecar.public_key_id))) {
    errors.push("sidecar: public_key_id has an invalid format");
  }
  if (!(typeof sidecar.public_key_pem_or_b64 === "string" && sidecar.public_key_pem_or_b64.length > 0)) {
    errors.push("sidecar: public_key_pem_or_b64 must be a non-empty string");
  }
  if (!(typeof sidecar.signature_b64 === "string" && RE_B64.test(sidecar.signature_b64))) {
    errors.push("sidecar: signature_b64 must be standard base64");
  }
  if (!validTime(sidecar.signed_at_utc)) errors.push("sidecar: signed_at_utc must be YYYY-MM-DDTHH:MM:SSZ");
  if (sidecar.scope_notice !== SCOPE_NOTICE) errors.push("sidecar: scope_notice does not match the v1.1 text");
  return errors;
}

export function signedStatement(sidecar) {
  const stmt = {
    schema_version: sidecar.schema_version,
    target_kind: sidecar.target_kind,
    target_receipt_sha256: sidecar.target_receipt_sha256,
    signature_algorithm: sidecar.signature_algorithm,
    public_key_id: sidecar.public_key_id,
    signed_at_utc: sidecar.signed_at_utc,
  };
  if ("target_receipt_sha384" in sidecar) stmt.target_receipt_sha384 = sidecar.target_receipt_sha384;
  return stmt;
}

export function signTarget(target, secretKey, opts = {}) {
  const detected = detectTargetKind(target);
  let kind = opts.kind;
  if (kind === undefined || kind === null) kind = detected;
  else if (kind !== detected) {
    throw new SignerError("--kind " + kind + " does not match the target, which looks like " + detected);
  }
  const pk = ml_dsa65.getPublicKey(secretKey);
  const [sha256Hex, sha384Hex] = targetDigests(target);
  const sidecar = { schema_version: SCHEMA_VERSION, target_kind: kind, target_schema_version: "1.0" };
  const tenant = targetTenant(target, kind);
  if (tenant !== null && RE_TENANT.test(tenant)) sidecar.tenant_id = tenant;
  sidecar.target_receipt_sha256 = sha256Hex;
  if (opts.withSha384) sidecar.target_receipt_sha384 = sha384Hex;
  if (
    (kind === "receipt-chain" || kind === "override-log") &&
    typeof target.head_hash === "string" &&
    RE_SHA256.test(target.head_hash)
  ) {
    sidecar.target_head_hash = target.head_hash;
  }
  const count = targetCount(target, kind);
  if (count !== null) sidecar.target_record_count = count;
  sidecar.signature_algorithm = ALGORITHM;
  sidecar.public_key_id = opts.keyId || publicKeyIdFor(pk);
  if (!RE_KEY_ID.test(sidecar.public_key_id)) throw new SignerError("public key id has an invalid format");
  sidecar.public_key_pem_or_b64 = encodePublicKeySpkiPem(pk);
  const when = opts.signedAt || utcNow();
  if (!validTime(when)) throw new SignerError("signed_at_utc must be a real UTC time YYYY-MM-DDTHH:MM:SSZ");
  sidecar.signed_at_utc = when;
  sidecar.scope_notice = SCOPE_NOTICE;
  const signature = ml_dsa65.sign(canonicalBytes(signedStatement(sidecar)), secretKey);
  sidecar.signature_b64 = Buffer.from(signature).toString("base64");
  const problems = validateSidecarShape(sidecar);
  if (problems.length) throw new SignerError(problems.join("; "));
  return sidecar;
}

export function verifySidecar(target, sidecar, trustedPublicKey = null) {
  const errors = validateSidecarShape(sidecar);
  const warnings = [];
  const report = {
    result: "FAIL",
    signature_algorithm: isObject(sidecar) && sidecar.signature_algorithm !== undefined ? sidecar.signature_algorithm : null,
    cryptographic_verification: false,
    key_trust: "not-checked",
    errors,
    warnings,
  };
  if (errors.length) return report;
  let detected;
  try {
    detected = detectTargetKind(target);
  } catch (exc) {
    errors.push(exc.message);
    return report;
  }
  const kind = sidecar.target_kind;
  if (detected !== kind) errors.push("target_kind is " + kind + ", but the target looks like " + detected);
  const [sha256Hex, sha384Hex] = targetDigests(target);
  if (sha256Hex !== sidecar.target_receipt_sha256) {
    errors.push("target_receipt_sha256 does not match the canonical JSON of the target");
  }
  if ("target_receipt_sha384" in sidecar && sha384Hex !== sidecar.target_receipt_sha384) {
    errors.push("target_receipt_sha384 does not match the canonical JSON of the target");
  }
  if ("target_head_hash" in sidecar && target.head_hash !== sidecar.target_head_hash) {
    errors.push("target_head_hash does not match the target head_hash");
  }
  if ("target_record_count" in sidecar) {
    let count = targetCount(target, detected);
    if (count === null && detected === "receipt") count = 1;
    if (count !== sidecar.target_record_count) errors.push("target_record_count does not match the target");
  }
  if ("tenant_id" in sidecar) {
    const tenant = targetTenant(target, detected);
    if (tenant !== null && tenant !== sidecar.tenant_id) errors.push("tenant_id does not match the target tenant");
  }

  const algorithm = sidecar.signature_algorithm;
  if (algorithm !== ALGORITHM) {
    errors.push(
      "signature_algorithm " + algorithm + " is allowed by the v1.1 schema, but this tool verifies ML-DSA-65 only"
    );
    return report;
  }
  let embedded;
  try {
    embedded = decodePublicKey(sidecar.public_key_pem_or_b64);
  } catch (exc) {
    errors.push("public_key_pem_or_b64: " + exc.message);
    return report;
  }
  const signature = Buffer.from(sidecar.signature_b64, "base64");
  if (signature.length !== SIG_LEN) {
    errors.push("signature must be " + SIG_LEN + " bytes for ML-DSA-65, got " + signature.length);
    return report;
  }

  let key = embedded;
  if (trustedPublicKey !== null) {
    const same = Buffer.from(trustedPublicKey).equals(Buffer.from(embedded));
    if (!same) errors.push("the public key in the sidecar differs from the trusted public key");
    key = trustedPublicKey;
    const idMatches = sidecar.public_key_id === publicKeyIdFor(trustedPublicKey);
    if (!idMatches) errors.push("public_key_id does not match the trusted public key");
    report.key_trust = same && idMatches ? "trusted-key-matched" : "trusted-key-mismatch";
  } else {
    if (sidecar.public_key_id !== publicKeyIdFor(embedded)) {
      warnings.push("public_key_id is not the default id derived from the embedded public key");
    }
    report.key_trust = "embedded-key-only";
    warnings.push(
      "no trusted public key supplied: the key inside the sidecar is a hint only; " +
        "compare it with a key published or delivered separately"
    );
  }

  let ok = false;
  try {
    ok = ml_dsa65.verify(new Uint8Array(signature), canonicalBytes(signedStatement(sidecar)), key) === true;
  } catch {
    ok = false;
  }
  report.cryptographic_verification = ok;
  if (!ok) errors.push("ML-DSA-65 signature verification failed");
  report.result = errors.length === 0 ? "PASS" : "FAIL";
  return report;
}

// ------------------------------------------------------------ vectors

export function verifyVectors(vectorsDir) {
  const vdir = vectorsDir || path.join(ROOT, "vectors");
  const index = loadJson(path.join(vdir, "index.json"));
  const results = [];
  let allOk = true;
  for (const c of index.cases) {
    const target = loadJson(path.join(vdir, c.target));
    const sidecar = loadJson(path.join(vdir, c.sidecar));
    let trusted = null;
    if (c.trusted_public_key) {
      trusted = decodePublicKey(fs.readFileSync(path.join(vdir, c.trusted_public_key), "ascii"));
    }
    const report = verifySidecar(target, sidecar, trusted);
    const ok = report.result === c.expect;
    allOk = allOk && ok;
    results.push({ case: c.name, expect: c.expect, got: report.result, ok });
  }
  return [allOk, results];
}

// ------------------------------------------------------------ CLI

function parseArgs(argv) {
  const out = { _: [] };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a.startsWith("--")) {
      const key = a.slice(2);
      if (key === "sha384") out[key] = true;
      else {
        if (i + 1 >= argv.length) throw new SignerError("missing value for --" + key);
        out[key] = argv[++i];
      }
    } else out._.push(a);
  }
  return out;
}

function readKeyFile(file, decoder) {
  let text;
  try {
    text = fs.readFileSync(file, "ascii");
  } catch (exc) {
    throw new SignerError("cannot read " + file + ": " + (exc.code || exc.message));
  }
  return decoder(text);
}

const USAGE = `pqc-receipt-signer ${VERSION}

  node cli/pqc-signer.mjs keygen [--out-dir keys] [--name ml-dsa-65]
  node cli/pqc-signer.mjs sign --target FILE --secret-key FILE [--kind KIND] [--out FILE] [--signed-at TIME] [--sha384] [--key-id ID]
  node cli/pqc-signer.mjs verify --target FILE --sidecar FILE [--trusted-public-key FILE]
  node cli/pqc-signer.mjs verify-vectors [--vectors-dir DIR]
`;

export function main(argv) {
  if (argv.includes("--version")) {
    console.log(VERSION);
    return 0;
  }
  if (argv.length === 0 || argv.includes("--help") || argv.includes("-h")) {
    process.stdout.write(USAGE);
    return argv.length === 0 ? 2 : 0;
  }
  const command = argv[0];
  try {
    const args = parseArgs(argv.slice(1));
    if (command === "keygen") {
      console.log(JSON.stringify(keygen(args["out-dir"] || "keys", args.name || "ml-dsa-65"), null, 2));
      return 0;
    }
    if (command === "sign") {
      if (!args.target || !args["secret-key"]) throw new SignerError("sign needs --target and --secret-key");
      if (args.kind && !TARGET_KINDS.includes(args.kind)) throw new SignerError("--kind must be receipt, receipt-chain, override-log, or tool-manifest");
      const target = loadJson(args.target);
      const secret = readKeyFile(args["secret-key"], decodeSecretKey);
      const sidecar = signTarget(target, secret, {
        kind: args.kind,
        signedAt: args["signed-at"],
        withSha384: Boolean(args.sha384),
        keyId: args["key-id"],
      });
      const out = args.out || args.target + ".sig.json";
      writeJson(out, sidecar);
      console.log(
        JSON.stringify({ sidecar: out, public_key_id: sidecar.public_key_id, target_receipt_sha256: sidecar.target_receipt_sha256 }, null, 2)
      );
      return 0;
    }
    if (command === "verify") {
      if (!args.target || !args.sidecar) throw new SignerError("verify needs --target and --sidecar");
      const target = loadJson(args.target);
      const sidecar = loadJson(args.sidecar);
      const trusted = args["trusted-public-key"] ? readKeyFile(args["trusted-public-key"], decodePublicKey) : null;
      const report = verifySidecar(target, sidecar, trusted);
      console.log(JSON.stringify(report, null, 2));
      return report.result === "PASS" ? 0 : 1;
    }
    if (command === "verify-vectors") {
      const [ok, results] = verifyVectors(args["vectors-dir"]);
      console.log(JSON.stringify({ result: ok ? "PASS" : "FAIL", cases: results }, null, 2));
      return ok ? 0 : 1;
    }
    throw new SignerError("unknown command " + command);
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
