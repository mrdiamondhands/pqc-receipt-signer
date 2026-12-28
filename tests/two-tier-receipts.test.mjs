// Tests for v0.6.0 two-tier receipts, cold-path SLH-DSA archive, SCITT export, and verifier.html.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { canonicalBytes, canonicalJson } from "../cli/pqc-signer.mjs";
import {
  GENESIS_DIGEST,
  SCOPE_NOTICE,
  SLH_DSA_PARAMS,
  buildHotPathChain,
  verifyHotPathChain,
  sealHotPathChain,
  verifySealedChain,
  checkHitlProof,
  slhDsaKeygen,
  loadSlhDsaKey,
  buildColdArchiveEnvelope,
  verifyColdArchiveEnvelope,
  exportScittAgenticCommerceReceipt,
  verifyScittAgenticCommerceReceipt,
} from "../cli/two-tier-receipts.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TT = path.join(ROOT, "cli", "two-tier-receipts.mjs");
const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pqc-two-tier-"));
const cli = (...args) => spawnSync(process.execPath, [TT, ...args], { encoding: "utf8" });

const ed = crypto.generateKeyPairSync("ed25519");
let mlSecret;
let mlPublic;
const HOPS = [
  { agent_id: "planner", payload: { task: "review vendor", note: "café 😀" } },
  { agent_id: "researcher", payload: { found: 3 } },
  { agent_id: "writer", payload: { draft: true } },
  { agent_id: "checker", payload: { decision: "approve" } },
];

test.before(async () => {
  const { ml_dsa65 } = await import("@noble/post-quantum/ml-dsa.js");
  const kp = ml_dsa65.keygen();
  mlSecret = kp.secretKey;
  mlPublic = kp.publicKey;
});
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const clone = (v) => JSON.parse(JSON.stringify(v));

test("hot-path chain links 32-byte SHA-256 digests from the genesis digest", () => {
  const chain = buildHotPathChain(HOPS);
  assert.equal(chain.hop_count, 4);
  assert.equal(chain.hops[0].parent_digest, GENESIS_DIGEST);
  for (let i = 1; i < chain.hops.length; i++) assert.equal(chain.hops[i].parent_digest, chain.hops[i - 1].hop_digest);
  for (const h of chain.hops) {
    assert.match(h.hop_digest, /^[0-9a-f]{64}$/);
    assert.equal(h.payload_sha256, crypto.createHash("sha256").update(canonicalBytes(HOPS[h.hop_index].payload)).digest("hex"));
    for (const k of ["signature", "signature_b64", "signatures", "public_key"]) assert.equal(k in h, false);
  }
  assert.equal(chain.head_digest, chain.hops[3].hop_digest);
  assert.equal(chain.scope_notice, SCOPE_NOTICE);
  assert.equal(verifyHotPathChain(chain).result, "PASS");
});

test("hot-path chain size grows by a constant per hop, with no signature bloat", () => {
  const size = (n) => canonicalJson(buildHotPathChain(Array.from({ length: n }, (_, i) => ({ agent_id: "agent-" + i, payload: { i } })))).length;
  const d1 = size(3) - size(2);
  const d2 = size(9) - size(8);
  assert.equal(d1, d2);
  assert.ok(d1 < 400, "each hop should stay small, got " + d1);
});

test("hot-path chain detects a changed payload hash, a broken link, and reordering", () => {
  const chain = buildHotPathChain(HOPS);
  const a = clone(chain);
  a.hops[1].payload_sha256 = "f".repeat(64);
  assert.equal(verifyHotPathChain(a).result, "FAIL");
  const b = clone(chain);
  b.hops[2].parent_digest = GENESIS_DIGEST;
  assert.equal(verifyHotPathChain(b).result, "FAIL");
  const c = clone(chain);
  [c.hops[1], c.hops[2]] = [c.hops[2], c.hops[1]];
  assert.equal(verifyHotPathChain(c).result, "FAIL");
  const d = clone(chain);
  d.head_digest = "a".repeat(64);
  assert.equal(verifyHotPathChain(d).result, "FAIL");
  const e = clone(chain);
  e.hops[0].signature_b64 = "AAAA";
  assert.equal(verifyHotPathChain(e).result, "FAIL");
});

test("sealed chain verifies with both Ed25519 and ML-DSA-65 and fails if either key is wrong", () => {
  const chain = buildHotPathChain(HOPS);
  const sealed = sealHotPathChain(chain, ed.privateKey, mlSecret, { signedAt: "2026-12-28T20:00:00Z" });
  assert.equal(sealed.schema_version, "two-tier-sealed-1");
  assert.equal(sealed.signatures.length, 2);
  const ok = verifySealedChain(sealed, ed.publicKey, mlPublic);
  assert.equal(ok.result, "PASS", ok.errors.join("; "));
  assert.deepEqual(ok.algorithms, { Ed25519: true, "ML-DSA-65": true });
  const otherEd = crypto.generateKeyPairSync("ed25519").publicKey;
  assert.equal(verifySealedChain(sealed, otherEd, mlPublic).result, "FAIL");
  const tampered = clone(sealed);
  tampered.hot_chain.hops[0].agent_id = "intruder";
  assert.equal(verifySealedChain(tampered, ed.publicKey, mlPublic).result, "FAIL");
  const resigned = clone(sealed);
  resigned.signed_at_utc = "2026-12-28T20:00:01Z";
  assert.equal(verifySealedChain(resigned, ed.publicKey, mlPublic).result, "FAIL");
  const dropped = clone(sealed);
  dropped.signatures = dropped.signatures.filter((s) => s.signature_algorithm !== "Ed25519");
  assert.equal(verifySealedChain(dropped, ed.publicKey, mlPublic).result, "FAIL");
});

test("anti-rubber-stamp HITL proof binds payload_hash, reviewer_dwell_ms, and override_authority", () => {
  const chain = buildHotPathChain(HOPS);
  const hitl = { payload_hash: chain.hops[3].payload_sha256, reviewer_dwell_ms: 45000, override_authority: "Compliance lead", decision: "approved" };
  assert.deepEqual(checkHitlProof(hitl, chain), []);
  const sealed = sealHotPathChain(chain, ed.privateKey, mlSecret, { hitl, signedAt: "2026-12-28T20:00:00Z" });
  const ok = verifySealedChain(sealed, ed.publicKey, mlPublic);
  assert.equal(ok.result, "PASS", ok.errors.join("; "));
  assert.equal(ok.hitl_proof, "PASS");
  const wrongPayload = clone(sealed);
  wrongPayload.hitl_proof.payload_hash = chain.hops[0].payload_sha256;
  assert.equal(verifySealedChain(wrongPayload, ed.publicKey, mlPublic).result, "FAIL");
  const dwellChanged = clone(sealed);
  dwellChanged.hitl_proof.reviewer_dwell_ms = 1;
  assert.equal(verifySealedChain(dwellChanged, ed.publicKey, mlPublic).result, "FAIL");
  assert.throws(() => sealHotPathChain(chain, ed.privateKey, mlSecret, { hitl: { payload_hash: hitl.payload_hash, reviewer_dwell_ms: 5 } }));
  assert.throws(() => sealHotPathChain(chain, ed.privateKey, mlSecret, { hitl: { ...hitl, override_authority: " " } }));
  assert.throws(() => sealHotPathChain(chain, ed.privateKey, mlSecret, { hitl: { ...hitl, reviewer_dwell_ms: -1 } }));
});

test("cold-path archive envelope is signed with SLH-DSA (FIPS 205) and binds the sealed receipt", () => {
  const dir = path.join(tmp, "slh");
  const kg = slhDsaKeygen(dir, "SLH-DSA-SHAKE-128f");
  assert.equal(kg.algorithm, "SLH-DSA-SHAKE-128f");
  assert.equal(fs.statSync(kg.secret_key_file).mode & 0o777, 0o600);
  const sealed = sealHotPathChain(buildHotPathChain(HOPS), ed.privateKey, mlSecret, { signedAt: "2026-12-28T20:00:00Z" });
  const sk = loadSlhDsaKey(kg.secret_key_file, "SLH-DSA-SHAKE-128f", "secret");
  const pk = loadSlhDsaKey(kg.public_key_file, "SLH-DSA-SHAKE-128f", "public");
  const env = buildColdArchiveEnvelope(sealed, sk, { archivedAt: "2026-12-28T21:00:00Z" });
  assert.equal(env.standard, "NIST FIPS 205");
  assert.equal(env.tier, "cold-path-archival");
  assert.equal(env.ledger, "none");
  assert.equal(env.parameter_set.signature_bytes, SLH_DSA_PARAMS["SLH-DSA-SHAKE-128f"].sig);
  assert.equal(Buffer.from(env.signature_b64, "base64").length, 17088);
  const ok = verifyColdArchiveEnvelope(env, pk, sealed);
  assert.equal(ok.result, "PASS", ok.errors.join("; "));
  assert.equal(ok.sealed_binding, "matched");
  const other = sealHotPathChain(buildHotPathChain(HOPS.slice(0, 2)), ed.privateKey, mlSecret, { signedAt: "2026-12-28T20:00:00Z" });
  assert.equal(verifyColdArchiveEnvelope(env, pk, other).sealed_binding, "mismatch");
  const changed = clone(env);
  changed.retention_horizon = "short";
  assert.equal(verifyColdArchiveEnvelope(changed, pk, sealed).result, "FAIL");
  const wrongParam = clone(env);
  wrongParam.archival_signature_algorithm = "SLH-DSA-SHA2-256s";
  assert.equal(verifyColdArchiveEnvelope(wrongParam, pk, sealed).result, "FAIL");
  assert.throws(() => slhDsaKeygen(dir, "SLH-DSA-SHAKE-128f"), /refusing to overwrite/);
  assert.throws(() => buildColdArchiveEnvelope(sealed, sk, { param: "RSA" }));
});

test("SCITT agentic commerce receipt export is deterministic and binds mandate and x402 refs", () => {
  const sealed = sealHotPathChain(buildHotPathChain(HOPS), ed.privateKey, mlSecret, { signedAt: "2026-12-28T20:00:00Z" });
  const a = exportScittAgenticCommerceReceipt(sealed, { mandateRef: "mandate:ap2:123", x402PaymentRef: "x402:pay:abc" });
  const b = exportScittAgenticCommerceReceipt(sealed, { mandateRef: "mandate:ap2:123", x402PaymentRef: "x402:pay:abc" });
  assert.equal(canonicalJson(a), canonicalJson(b));
  assert.equal(a.mandate_ref, "mandate:ap2:123");
  assert.equal(a.x402_payment_ref, "x402:pay:abc");
  assert.equal(a.ledger, "none");
  assert.equal(a.proprietary_blockchain, false);
  assert.match(a.cose_mapping.envelope, /COSE_Sign1/);
  const ok = verifyScittAgenticCommerceReceipt(a, sealed);
  assert.equal(ok.result, "PASS", ok.errors.join("; "));
  assert.equal(ok.sealed_binding, "matched");
  const none = exportScittAgenticCommerceReceipt(sealed);
  assert.equal(none.mandate_ref, null);
  assert.equal(none.x402_payment_ref, null);
  const changed = clone(a);
  changed.x402_payment_ref = "x402:pay:zzz";
  assert.equal(verifyScittAgenticCommerceReceipt(changed, sealed).result, "FAIL");
  const ledger = clone(a);
  ledger.ledger = "some-chain";
  assert.equal(verifyScittAgenticCommerceReceipt(ledger).result, "FAIL");
});

test("two-tier CLI round trip exits 0 on pass and 1 on failure", () => {
  const dir = path.join(tmp, "cli");
  fs.mkdirSync(dir);
  fs.writeFileSync(path.join(dir, "ed.secret.pem"), ed.privateKey.export({ type: "pkcs8", format: "pem" }));
  fs.writeFileSync(path.join(dir, "ed.public.pem"), ed.publicKey.export({ type: "spki", format: "pem" }));
  const { ml_dsa65 } = globalThis.__ml || {};
  fs.writeFileSync(path.join(dir, "hops.json"), JSON.stringify(HOPS));
  assert.equal(cli("hot-chain", "--hops", path.join(dir, "hops.json"), "--out", path.join(dir, "chain.json")).status, 0);
  assert.equal(cli("verify-hot-chain", "--chain", path.join(dir, "chain.json")).status, 0);
  const kg = spawnSync(process.execPath, [path.join(ROOT, "cli", "pqc-signer.mjs"), "keygen", "--out-dir", path.join(dir, "ml")], { encoding: "utf8" });
  assert.equal(kg.status, 0, kg.stderr);
  const s = cli("seal", "--chain", path.join(dir, "chain.json"), "--ed25519-secret-key", path.join(dir, "ed.secret.pem"), "--ml-dsa-secret-key", path.join(dir, "ml", "ml-dsa-65.secret.pem"), "--signed-at", "2026-12-28T20:00:00Z", "--out", path.join(dir, "sealed.json"));
  assert.equal(s.status, 0, s.stderr);
  const v = cli("verify-sealed", "--sealed", path.join(dir, "sealed.json"), "--trusted-ed25519-public-key", path.join(dir, "ed.public.pem"), "--trusted-ml-dsa-public-key", path.join(dir, "ml", "ml-dsa-65.public.pem"));
  assert.equal(v.status, 0, v.stdout + v.stderr);
  const sealed = JSON.parse(fs.readFileSync(path.join(dir, "sealed.json"), "utf8"));
  sealed.hop_count = 99;
  fs.writeFileSync(path.join(dir, "bad.json"), JSON.stringify(sealed));
  assert.equal(cli("verify-sealed", "--sealed", path.join(dir, "bad.json"), "--trusted-ed25519-public-key", path.join(dir, "ed.public.pem"), "--trusted-ml-dsa-public-key", path.join(dir, "ml", "ml-dsa-65.public.pem")).status, 1);
  assert.equal(cli("scitt-export", "--sealed", path.join(dir, "sealed.json"), "--x402-payment-ref", "x402:1", "--out", path.join(dir, "scitt.json")).status, 0);
  assert.equal(cli("scitt-verify", "--statement", path.join(dir, "scitt.json"), "--sealed", path.join(dir, "sealed.json")).status, 0);
  assert.equal(cli("nope").status, 2);
  assert.equal(cli("--version").stdout.trim(), "0.6.1");
  void ml_dsa65;
});

test("verifier.html is a self-contained offline page with the required notices and no internal names", () => {
  const html = fs.readFileSync(path.join(ROOT, "verifier.html"), "utf8");
  assert.match(html, /Hi Vibes LLC/);
  assert.match(html, /neutral-witness/);
  assert.match(html, /not a SEC Rule 17a-4 compliant recordkeeping archive/);
  assert.match(html, /connect-src 'none'/);
  assert.match(html, /drop/);
  assert.doesNotMatch(html, /<script[^>]+src=/i);
  assert.doesNotMatch(html, /<link[^>]+href=/i);
  assert.doesNotMatch(html, new RegExp(Buffer.from("XGIoVHJhY2V3ZWxsfE1hZXN0cm98UGl0Y2hTbWl0aHxQcm9iZXxTZWFsd3JpZ2h0fENoaXB8QmVhbilcYg==", "base64").toString("utf8")));
  assert.doesNotMatch(html, /\bWORM\b|\bimmutable\b/i);
  assert.doesNotMatch(html, /cash\s*app/i);
  const pkg = JSON.parse(fs.readFileSync(path.join(ROOT, "package.json"), "utf8"));
  assert.equal(pkg.version, "0.6.1");
});
