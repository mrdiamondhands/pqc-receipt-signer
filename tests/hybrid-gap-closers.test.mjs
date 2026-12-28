// Tests for the hybrid CBOM attestation and human-approval helpers.
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import { cbomToAttestation, checkAttestation } from "../cli/hybrid-gap-closers.mjs";
import { loadJson } from "../cli/pqc-signer.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const HY = path.join(ROOT, "cli", "hybrid-gap-closers.mjs");
const PQ = path.join(ROOT, "cli", "pqc-signer.mjs");
const CBOM = path.join(ROOT, "examples", "cbom", "cyclonedx-1.6-cbom.sample.json");
const OACP = path.join(ROOT, "examples", "oacp", "suspend-for-approval.sample.json");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pqc-hybrid-"));
const hy = (...args) => spawnSync(process.execPath, [HY, ...args], { encoding: "utf8" });
const pq = (...args) => spawnSync(process.execPath, [PQ, ...args], { encoding: "utf8" });
const keys = path.join(tmp, "keys");
const edSec = () => path.join(keys, "ed25519.secret.pem");
const edPub = () => path.join(keys, "ed25519.public.pem");
const mlSec = () => path.join(keys, "ml-dsa-65.secret.pem");
const mlPub = () => path.join(keys, "ml-dsa-65.public.pem");

test.before(() => {
  assert.equal(hy("keygen-ed25519", "--out-dir", keys).status, 0);
  assert.equal(pq("keygen", "--out-dir", keys).status, 0);
});
test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

function signAndVerify(target, kind, name) {
  const sidecar = path.join(tmp, name + ".hybrid.sig.json");
  const s = hy("sign", "--target", target, "--kind", kind, "--ed25519-secret-key", edSec(), "--ml-dsa-secret-key", mlSec(), "--out", sidecar, "--signed-at", "2026-12-28T17:00:00Z");
  assert.equal(s.status, 0, s.stderr);
  const v = hy("verify", "--target", target, "--sidecar", sidecar, "--trusted-ed25519-public-key", edPub(), "--trusted-ml-dsa-public-key", mlPub());
  assert.equal(v.status, 0, v.stdout + v.stderr);
  const report = JSON.parse(v.stdout);
  assert.equal(report.result, "PASS");
  assert.deepEqual(report.algorithms, { Ed25519: true, "ML-DSA-65": true });
  return sidecar;
}

test("Ed25519 secret key is written with mode 0600 and never overwritten", () => {
  assert.equal(fs.statSync(edSec()).mode & 0o777, 0o600);
  assert.equal(hy("keygen-ed25519", "--out-dir", keys).status, 2);
});

test("CBOM wraps as an in-toto CycloneDX attestation whose subject digest matches the predicate", () => {
  const att = cbomToAttestation(loadJson(CBOM));
  assert.equal(att._type, "https://in-toto.io/Statement/v1");
  assert.equal(att.predicateType, "https://cyclonedx.org/bom");
  assert.equal(att.subject[0].name, "example-payments-api@2.3.1");
  assert.deepEqual(checkAttestation(att), []);
  const out = path.join(tmp, "cbom.intoto.json");
  const r = hy("cbom-attest", "--cbom", CBOM, "--out", out);
  assert.equal(r.status, 0, r.stderr);
  assert.deepEqual(loadJson(out), att);
});

test("CBOM attestation signs and verifies with hybrid Ed25519 + ML-DSA-65", () => {
  const att = path.join(tmp, "cbom.intoto.json");
  const sidecar = signAndVerify(att, "cbom-attestation", "cbom");
  const sc = loadJson(sidecar);
  assert.equal(sc.schema_version, "1.2-hybrid-sidecar");
  assert.equal(sc.verification_policy, "both_required");
  assert.deepEqual(sc.signatures.map((s) => s.signature_algorithm), ["Ed25519", "ML-DSA-65"]);
  assert.match(sc.scope_notice, /not a SEC Rule 17a-4 compliant recordkeeping archive/);
});

test("tampered CBOM predicate fails verification", () => {
  const att = path.join(tmp, "cbom.intoto.json");
  const sidecar = path.join(tmp, "cbom.hybrid.sig.json");
  const bad = loadJson(att);
  bad.predicate.components[0].cryptoProperties.algorithmProperties.nistQuantumSecurityLevel = 5;
  const badFile = path.join(tmp, "cbom.tampered.json");
  fs.writeFileSync(badFile, JSON.stringify(bad));
  const v = hy("verify", "--target", badFile, "--sidecar", sidecar, "--trusted-ed25519-public-key", edPub(), "--trusted-ml-dsa-public-key", mlPub());
  assert.equal(v.status, 1);
  const report = JSON.parse(v.stdout);
  assert.ok(report.errors.some((e) => e.includes("does not match the canonical JSON of the CBOM predicate")));
});

test("a non-CBOM CycloneDX file is rejected", () => {
  const sbom = loadJson(CBOM);
  sbom.components = sbom.components.filter((c) => c.type !== "cryptographic-asset");
  const f = path.join(tmp, "sbom.json");
  fs.writeFileSync(f, JSON.stringify(sbom));
  const r = hy("cbom-attest", "--cbom", f, "--out", path.join(tmp, "sbom.intoto.json"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /cryptographic-asset/);
});

test("OACP SUSPEND_FOR_APPROVAL human decision signs and verifies with hybrid Ed25519 + ML-DSA-65", () => {
  signAndVerify(OACP, "human-approval", "oacp");
});

test("changing the human approval outcome fails verification", () => {
  const sidecar = path.join(tmp, "oacp.hybrid.sig.json");
  const bad = loadJson(OACP);
  bad.human_resolution.outcome = "rejected";
  const f = path.join(tmp, "oacp.tampered.json");
  fs.writeFileSync(f, JSON.stringify(bad));
  const v = hy("verify", "--target", f, "--sidecar", sidecar, "--trusted-ed25519-public-key", edPub(), "--trusted-ml-dsa-public-key", mlPub());
  assert.equal(v.status, 1);
});

test("a flipped bit in either hybrid signature fails verification", () => {
  const sidecar = path.join(tmp, "oacp.hybrid.sig.json");
  for (const idx of [0, 1]) {
    const sc = loadJson(sidecar);
    const buf = Buffer.from(sc.signatures[idx].signature_b64, "base64");
    buf[10] ^= 0x01;
    sc.signatures[idx].signature_b64 = buf.toString("base64");
    const f = path.join(tmp, "oacp.badsig" + idx + ".json");
    fs.writeFileSync(f, JSON.stringify(sc));
    const v = hy("verify", "--target", OACP, "--sidecar", f, "--trusted-ed25519-public-key", edPub(), "--trusted-ml-dsa-public-key", mlPub());
    assert.equal(v.status, 1, "signature " + idx);
    assert.equal(JSON.parse(v.stdout).algorithms[sc.signatures[idx].signature_algorithm], false);
  }
});

test("removing one of the two signatures fails (both are required)", () => {
  const sc = loadJson(path.join(tmp, "oacp.hybrid.sig.json"));
  sc.signatures = sc.signatures.filter((s) => s.signature_algorithm !== "ML-DSA-65");
  const f = path.join(tmp, "oacp.only-ed.json");
  fs.writeFileSync(f, JSON.stringify(sc));
  const v = hy("verify", "--target", OACP, "--sidecar", f, "--trusted-ed25519-public-key", edPub(), "--trusted-ml-dsa-public-key", mlPub());
  assert.equal(v.status, 1);
  assert.match(v.stdout, /missing the ML-DSA-65 signature/);
});

test("a different trusted key fails verification", () => {
  const other = path.join(tmp, "other");
  assert.equal(hy("keygen-ed25519", "--out-dir", other).status, 0);
  const v = hy("verify", "--target", OACP, "--sidecar", path.join(tmp, "oacp.hybrid.sig.json"), "--trusted-ed25519-public-key", path.join(other, "ed25519.public.pem"), "--trusted-ml-dsa-public-key", mlPub());
  assert.equal(v.status, 1);
});

test("an unresolved SUSPEND_FOR_APPROVAL decision is not signed", () => {
  const d = loadJson(OACP);
  delete d.human_resolution;
  const f = path.join(tmp, "oacp.pending.json");
  fs.writeFileSync(f, JSON.stringify(d));
  const r = hy("sign", "--target", f, "--kind", "human-approval", "--ed25519-secret-key", edSec(), "--ml-dsa-secret-key", mlSec(), "--out", path.join(tmp, "pending.sig.json"));
  assert.equal(r.status, 2);
  assert.match(r.stderr, /human_resolution is required/);
});

test("kind mismatch is rejected", () => {
  const r = hy("sign", "--target", OACP, "--kind", "cbom-attestation", "--ed25519-secret-key", edSec(), "--ml-dsa-secret-key", mlSec(), "--out", path.join(tmp, "mismatch.sig.json"));
  assert.equal(r.status, 2);
});
