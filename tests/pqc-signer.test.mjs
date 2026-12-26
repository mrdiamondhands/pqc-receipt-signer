import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

import {
  canonicalJson,
  decodePublicKey,
  decodeSecretKey,
  loadJson,
  parseJsonStrict,
  publicKeyIdFor,
  signedStatement,
  verifySidecar,
  verifyVectors,
  canonicalBytes,
} from "../cli/pqc-signer.mjs";

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const CLI = path.join(ROOT, "cli", "pqc-signer.mjs");
const PY_CLI = path.join(ROOT, "cli", "pqc_signer.py");
const VECTORS = path.join(ROOT, "vectors");

const tmp = fs.mkdtempSync(path.join(os.tmpdir(), "pqc-node-"));
const node = (...args) => spawnSync(process.execPath, [CLI, ...args], { encoding: "utf8" });
const py = (...args) => spawnSync("python3", [PY_CLI, ...args], { encoding: "utf8" });

test.before(() => {
  assert.equal(node("keygen", "--out-dir", path.join(tmp, "a"), "--name", "a").status, 0);
  assert.equal(py("keygen", "--out-dir", path.join(tmp, "b"), "--name", "b").status, 0);
});

test.after(() => fs.rmSync(tmp, { recursive: true, force: true }));

const secretA = () => path.join(tmp, "a", "a.secret.pem");
const publicA = () => path.join(tmp, "a", "a.public.pem");
const secretB = () => path.join(tmp, "b", "b.secret.pem");
const publicB = () => path.join(tmp, "b", "b.public.pem");

test("canonical JSON sorts keys, stays compact, keeps UTF-8", () => {
  assert.equal(canonicalJson({ b: 1, a: "café 😀" }), '{"a":"café 😀","b":1}');
  assert.equal(canonicalJson({ "\u{1F600}": 1, "\uFF21": 2 }), '{"\uFF21":2,"\u{1F600}":1}');
  assert.equal(canonicalJson({ z: -0 }), '{"z":0}');
  assert.throws(() => canonicalJson({ n: 1.5 }));
});

test("canonical JSON matches the Python CLI byte for byte", () => {
  for (const name of ["receipt.json", "receipt-chain.json", "override-log.json"]) {
    const file = path.join(VECTORS, "targets", name);
    const res = spawnSync("python3", ["-c", "import sys; sys.path.insert(0, sys.argv[1]); import pqc_signer as p; sys.stdout.write(p.canonical_json(p.load_json(sys.argv[2])))", path.join(ROOT, "cli"), file], { encoding: "utf8" });
    assert.equal(res.status, 0, res.stderr);
    assert.equal(canonicalJson(loadJson(file)), res.stdout);
  }
});

test("duplicate keys are rejected", () => {
  assert.throws(() => parseJsonStrict('{"a":1,"a":2}'), /duplicate/);
  assert.throws(() => parseJsonStrict('{"x":{"k":"}'+String.fromCharCode(92)+'"}","k":1}}'), /duplicate/);
  assert.deepEqual(parseJsonStrict('{"a":[1,{"b":"c,d}"}],"e":null}'), { a: [1, { b: "c,d}" }], e: null });
});

test("keygen writes a 0600 secret key and an SPKI public key", () => {
  const mode = fs.statSync(secretA()).mode & 0o777;
  assert.equal(mode, 0o600);
  const pk = decodePublicKey(fs.readFileSync(publicA(), "ascii"));
  assert.equal(pk.length, 1952);
  assert.equal(decodeSecretKey(fs.readFileSync(secretA(), "ascii")).length, 4032);
  assert.equal(publicKeyIdFor(pk).length, 32);
  assert.equal(node("keygen", "--out-dir", path.join(tmp, "a"), "--name", "a").status, 2);
});

for (const kind of ["receipt", "receipt-chain", "override-log"]) {
  test("node roundtrip for " + kind, () => {
    const target = path.join(VECTORS, "targets", kind + ".json");
    const sidecar = path.join(tmp, "rt-" + kind + ".sig.json");
    const s = node("sign", "--target", target, "--secret-key", secretA(), "--out", sidecar, "--sha384");
    assert.equal(s.status, 0, s.stderr);
    const doc = JSON.parse(fs.readFileSync(sidecar, "utf8"));
    assert.equal(doc.target_kind, kind);
    assert.equal(Buffer.from(doc.signature_b64, "base64").length, 3309);
    const v = node("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", publicA());
    assert.equal(v.status, 0, v.stdout + v.stderr);
    assert.equal(JSON.parse(v.stdout).key_trust, "trusted-key-matched");
  });

  test("cross-language: node signs " + kind + ", python verifies", () => {
    const target = path.join(VECTORS, "targets", kind + ".json");
    const sidecar = path.join(tmp, "np-" + kind + ".sig.json");
    assert.equal(node("sign", "--target", target, "--secret-key", secretA(), "--out", sidecar).status, 0);
    const v = py("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", publicA());
    assert.equal(v.status, 0, v.stdout + v.stderr);
  });

  test("cross-language: python signs " + kind + ", node verifies", () => {
    const target = path.join(VECTORS, "targets", kind + ".json");
    const sidecar = path.join(tmp, "pn-" + kind + ".sig.json");
    const s = py("sign", "--target", target, "--secret-key", secretB(), "--out", sidecar, "--sha384");
    assert.equal(s.status, 0, s.stderr);
    const v = node("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", publicB());
    assert.equal(v.status, 0, v.stdout + v.stderr);
  });
}

test("tampered target fails", () => {
  const target = path.join(VECTORS, "targets", "receipt-chain.json");
  const sidecar = path.join(tmp, "t.sig.json");
  assert.equal(node("sign", "--target", target, "--secret-key", secretA(), "--out", sidecar).status, 0);
  const doc = JSON.parse(fs.readFileSync(target, "utf8"));
  doc.receipts[2].event_type = "edited";
  const bad = path.join(tmp, "t-bad.json");
  fs.writeFileSync(bad, JSON.stringify(doc));
  const v = node("verify", "--target", bad, "--sidecar", sidecar, "--trusted-public-key", publicA());
  assert.equal(v.status, 1);
  assert.match(v.stdout, /target_receipt_sha256/);
});

test("wrong trusted key fails", () => {
  const target = path.join(VECTORS, "targets", "receipt.json");
  const sidecar = path.join(tmp, "w.sig.json");
  assert.equal(node("sign", "--target", target, "--secret-key", secretA(), "--out", sidecar).status, 0);
  const v = node("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", publicB());
  assert.equal(v.status, 1);
  assert.equal(JSON.parse(v.stdout).key_trust, "trusted-key-mismatch");
});

test("signature checked against a different embedded key fails", () => {
  const target = path.join(VECTORS, "targets", "receipt.json");
  const sidecar = path.join(tmp, "f.sig.json");
  assert.equal(node("sign", "--target", target, "--secret-key", secretB(), "--out", sidecar).status, 0);
  const doc = JSON.parse(fs.readFileSync(sidecar, "utf8"));
  doc.public_key_pem_or_b64 = fs.readFileSync(publicA(), "ascii");
  const forged = path.join(tmp, "f-forged.sig.json");
  fs.writeFileSync(forged, JSON.stringify(doc));
  const report = verifySidecar(loadJson(target), loadJson(forged));
  assert.equal(report.result, "FAIL");
  assert.equal(report.cryptographic_verification, false);
});

test("library verify accepts raw base64 public keys", () => {
  const sidecar = loadJson(path.join(VECTORS, "valid-chain-python.sig.json"));
  const raw = Buffer.from(decodePublicKey(fs.readFileSync(path.join(VECTORS, "test-public-key-a.pem"), "ascii"))).toString("base64");
  const report = verifySidecar(loadJson(path.join(VECTORS, "targets", "receipt-chain.json")), sidecar, decodePublicKey(raw));
  assert.equal(report.result, "PASS");
  assert.ok(signedStatement(sidecar).target_receipt_sha384);
});

test("bundled vectors match expectations", () => {
  const [ok, results] = verifyVectors();
  assert.ok(ok, JSON.stringify(results));
  assert.ok(results.length >= 15);
  assert.equal(node("verify-vectors").status, 0);
});

test("no secret keys committed", () => {
  const walk = (dir) => fs.readdirSync(dir, { withFileTypes: true }).flatMap((e) => {
    if (["node_modules", ".git", "__pycache__"].includes(e.name)) return [];
    const full = path.join(dir, e.name);
    return e.isDirectory() ? walk(full) : [full];
  });
  for (const f of walk(ROOT)) {
    const text = fs.readFileSync(f, "utf8");
    assert.ok(!/-----BEGIN ML-DSA-65 SECRET KEY-----\s+[A-Za-z0-9+/]{64}/.test(text), f);
    assert.ok(!f.endsWith(".secret.pem"), f);
  }
  assert.ok(canonicalBytes({}).length === 2);
});
