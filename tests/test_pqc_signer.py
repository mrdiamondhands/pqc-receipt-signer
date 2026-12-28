"""Tests for the Python ML-DSA-65 sidecar CLI and library."""
import base64
import json
import os
import re
import shutil
import stat
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))

import pqc_signer as p  # noqa: E402

CLI = ROOT / "cli" / "pqc_signer.py"
NODE_CLI = ROOT / "cli" / "pqc-signer.mjs"
VECTORS = ROOT / "vectors"
NODE = shutil.which("node")


def run(*args):
    return subprocess.run([sys.executable, str(CLI), *map(str, args)], capture_output=True, text=True)


def run_node(*args):
    return subprocess.run([NODE, str(NODE_CLI), *map(str, args)], capture_output=True, text=True)


class KeyMixin:
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="pqc-test-"))
        out = run("keygen", "--out-dir", cls.tmp / "a", "--name", "a")
        assert out.returncode == 0, out.stderr
        cls.info_a = json.loads(out.stdout)
        out = run("keygen", "--out-dir", cls.tmp / "b", "--name", "b")
        assert out.returncode == 0, out.stderr
        cls.secret_a = cls.tmp / "a" / "a.secret.pem"
        cls.public_a = cls.tmp / "a" / "a.public.pem"
        cls.secret_b = cls.tmp / "b" / "b.secret.pem"
        cls.public_b = cls.tmp / "b" / "b.public.pem"

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)


class TestCanonicalJson(unittest.TestCase):
    def test_sorted_compact_utf8(self):
        self.assertEqual(p.canonical_json({"b": 1, "a": "café 😀"}), '{"a":"café 😀","b":1}')

    def test_code_point_key_order(self):
        # U+FF21 sorts before U+1F600 by code point, but after it by UTF-16 code unit.
        obj = {"\U0001F600": 1, "\uFF21": 2}
        self.assertEqual(p.canonical_json(obj), '{"\uFF21":2,"\U0001F600":1}')

    def test_integral_float_normalized(self):
        self.assertEqual(p.canonical_json({"n": 2.0, "z": -0.0}), '{"n":2,"z":0}')

    def test_non_integer_rejected(self):
        with self.assertRaises(p.SignerError):
            p.canonical_json({"n": 1.5})

    def test_matches_reference_receipt_cli(self):
        ref = ROOT.parent / "sha256-compliance-receipts" / "cli" / "receipts.py"
        if not ref.exists():
            self.skipTest("sibling sha256-compliance-receipts checkout not present")
        import importlib.util

        spec = importlib.util.spec_from_file_location("ref_receipts", ref)
        mod = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(mod)
        for name in ("receipt.json", "receipt-chain.json", "override-log.json"):
            target = p.load_json(VECTORS / "targets" / name)
            self.assertEqual(p.canonical_json(target), mod.canonical_json(mod.normalize_numbers(target)))

    def test_duplicate_keys_rejected(self):
        with tempfile.TemporaryDirectory() as d:
            f = Path(d) / "dup.json"
            f.write_text('{"a": 1, "a": 2}', encoding="utf-8")
            with self.assertRaises(p.SignerError):
                p.load_json(f)


class TestKeygen(KeyMixin, unittest.TestCase):
    def test_secret_key_permissions(self):
        mode = stat.S_IMODE(os.stat(self.secret_a).st_mode)
        self.assertEqual(mode, 0o600)

    def test_public_key_is_spki_pem_openssl_readable(self):
        pk = p.decode_public_key(self.public_a.read_text())
        self.assertEqual(len(pk), 1952)
        self.assertEqual(p.public_key_id_for(pk), self.info_a["public_key_id"])

    def test_refuses_overwrite(self):
        out = run("keygen", "--out-dir", self.tmp / "a", "--name", "a")
        self.assertEqual(out.returncode, 2)

    def test_secret_matches_public(self):
        sk = p.decode_secret_key(self.secret_a.read_text())
        self.assertEqual(p.ML_DSA_65.pk_from_sk(sk), p.decode_public_key(self.public_a.read_text()))


class TestSignVerify(KeyMixin, unittest.TestCase):
    def sign(self, target, secret, name, *extra):
        out_path = self.tmp / name
        res = run("sign", "--target", target, "--secret-key", secret, "--out", out_path, *extra)
        self.assertEqual(res.returncode, 0, res.stderr)
        return out_path

    def test_roundtrip_all_kinds(self):
        for kind in ("receipt", "receipt-chain", "override-log"):
            target = VECTORS / "targets" / f"{kind}.json"
            sidecar = self.sign(target, self.secret_a, f"{kind}.sig.json", "--sha384")
            res = run("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", self.public_a)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)
            report = json.loads(res.stdout)
            self.assertTrue(report["cryptographic_verification"])
            self.assertEqual(report["key_trust"], "trusted-key-matched")
            doc = json.loads(sidecar.read_text())
            self.assertEqual(doc["target_kind"], kind)
            self.assertEqual(doc["signature_algorithm"], "ML-DSA-65")
            self.assertEqual(len(base64.b64decode(doc["signature_b64"])), 3309)

    def test_default_sidecar_name(self):
        target = self.tmp / "copy-receipt.json"
        shutil.copy(VECTORS / "targets" / "receipt.json", target)
        res = run("sign", "--target", target, "--secret-key", self.secret_a)
        self.assertEqual(res.returncode, 0, res.stderr)
        self.assertTrue((self.tmp / "copy-receipt.json.sig.json").exists())

    def test_tampered_target_fails(self):
        sidecar = self.sign(VECTORS / "targets" / "receipt-chain.json", self.secret_a, "c.sig.json")
        target = json.loads((VECTORS / "targets" / "receipt-chain.json").read_text())
        target["receipts"][0]["payload"]["decision"] = "changed"
        bad = self.tmp / "bad-chain.json"
        bad.write_text(json.dumps(target), encoding="utf-8")
        res = run("verify", "--target", bad, "--sidecar", sidecar, "--trusted-public-key", self.public_a)
        self.assertEqual(res.returncode, 1)
        self.assertIn("target_receipt_sha256", res.stdout)

    def test_wrong_trusted_key_fails(self):
        sidecar = self.sign(VECTORS / "targets" / "receipt.json", self.secret_a, "r.sig.json")
        res = run("verify", "--target", VECTORS / "targets" / "receipt.json", "--sidecar", sidecar, "--trusted-public-key", self.public_b)
        self.assertEqual(res.returncode, 1)
        self.assertEqual(json.loads(res.stdout)["key_trust"], "trusted-key-mismatch")

    def test_signature_from_other_key_fails(self):
        sidecar = self.sign(VECTORS / "targets" / "receipt.json", self.secret_b, "rb.sig.json")
        doc = json.loads(sidecar.read_text())
        doc["public_key_pem_or_b64"] = self.public_a.read_text()
        forged = self.tmp / "forged.sig.json"
        forged.write_text(json.dumps(doc), encoding="utf-8")
        res = run("verify", "--target", VECTORS / "targets" / "receipt.json", "--sidecar", forged)
        self.assertEqual(res.returncode, 1)
        self.assertIn("ML-DSA-65 signature verification failed", res.stdout)

    def test_signed_statement_binds_algorithm_key_and_time(self):
        sidecar = self.sign(VECTORS / "targets" / "receipt.json", self.secret_a, "bind.sig.json")
        base = json.loads(sidecar.read_text())
        for field, value in (("signed_at_utc", "2026-01-01T00:00:00Z"), ("public_key_id", "another-id")):
            doc = dict(base)
            doc[field] = value
            f = self.tmp / f"bind-{field}.sig.json"
            f.write_text(json.dumps(doc), encoding="utf-8")
            res = run("verify", "--target", VECTORS / "targets" / "receipt.json", "--sidecar", f)
            self.assertEqual(res.returncode, 1, field)

    def test_kind_mismatch_rejected_on_sign(self):
        res = run("sign", "--target", VECTORS / "targets" / "receipt.json", "--secret-key", self.secret_a, "--kind", "override-log", "--out", self.tmp / "x.json")
        self.assertEqual(res.returncode, 2)

    def test_bad_signed_at_rejected(self):
        res = run("sign", "--target", VECTORS / "targets" / "receipt.json", "--secret-key", self.secret_a, "--signed-at", "2026-02-30T00:00:00Z", "--out", self.tmp / "y.json")
        self.assertEqual(res.returncode, 2)

    def test_missing_file_exit_2(self):
        res = run("verify", "--target", self.tmp / "nope.json", "--sidecar", self.tmp / "nope.sig.json")
        self.assertEqual(res.returncode, 2)

    @unittest.skipUnless(NODE, "node not installed")
    def test_cross_language_python_signs_node_verifies(self):
        for kind in ("receipt", "receipt-chain", "override-log"):
            target = VECTORS / "targets" / f"{kind}.json"
            sidecar = self.sign(target, self.secret_a, f"x-{kind}.sig.json", "--sha384")
            res = run_node("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", self.public_a)
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    @unittest.skipUnless(NODE, "node not installed")
    def test_cross_language_node_signs_python_verifies(self):
        node_dir = self.tmp / "nodekeys"
        res = run_node("keygen", "--out-dir", node_dir)
        self.assertEqual(res.returncode, 0, res.stderr)
        for kind in ("receipt", "receipt-chain", "override-log"):
            target = VECTORS / "targets" / f"{kind}.json"
            sidecar = self.tmp / f"n-{kind}.sig.json"
            res = run_node("sign", "--target", target, "--secret-key", node_dir / "ml-dsa-65.secret.pem", "--out", sidecar, "--sha384")
            self.assertEqual(res.returncode, 0, res.stderr)
            res = run("verify", "--target", target, "--sidecar", sidecar, "--trusted-public-key", node_dir / "ml-dsa-65.public.pem")
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    @unittest.skipUnless(NODE, "node not installed")
    def test_cross_language_tamper_detected_by_both(self):
        sidecar = self.sign(VECTORS / "targets" / "override-log.json", self.secret_a, "o.sig.json")
        doc = json.loads(sidecar.read_text())
        raw = bytearray(base64.b64decode(doc["signature_b64"]))
        raw[10] ^= 0x80
        doc["signature_b64"] = base64.b64encode(bytes(raw)).decode()
        bad = self.tmp / "o-bad.sig.json"
        bad.write_text(json.dumps(doc), encoding="utf-8")
        for runner in (run, run_node):
            res = runner("verify", "--target", VECTORS / "targets" / "override-log.json", "--sidecar", bad)
            self.assertEqual(res.returncode, 1)


class TestVectors(unittest.TestCase):
    def test_vectors_python(self):
        ok, results = p.verify_vectors()
        self.assertTrue(ok, results)
        self.assertGreaterEqual(len(results), 15)

    def test_vectors_cli(self):
        res = run("verify-vectors")
        self.assertEqual(res.returncode, 0, res.stdout)

    def test_no_secret_keys_in_repo(self):
        for f in ROOT.rglob("*"):
            if f.is_file() and "node_modules" not in f.parts and ".git" not in f.parts:
                if f.suffix in (".pem", ".json", ".md", ".txt", ".py", ".mjs"):
                    text = f.read_text(encoding="utf-8", errors="ignore")
                    # A real secret key block is followed by base64 lines; a bare mention of the label is fine.
                    self.assertIsNone(re.search(r"-----BEGIN ML-DSA-65 SECRET KEY-----\s+[A-Za-z0-9+/]{64}", text), str(f))
                    self.assertNotEqual(f.suffix, ".secret.pem", str(f))

    def test_valid_vectors_match_schema(self):
        try:
            import jsonschema
        except ImportError:
            self.skipTest("jsonschema not installed")
        schema = json.loads((ROOT / "schemas" / "receipt-signature-sidecar-v1.1.schema.json").read_text())
        validator = jsonschema.Draft202012Validator(schema)
        index = json.loads((VECTORS / "index.json").read_text())
        for case in index["cases"]:
            if case["expect"] == "PASS":
                validator.validate(json.loads((VECTORS / case["sidecar"]).read_text()))

    def test_openssl_independent_verification(self):
        openssl = shutil.which("openssl")
        if not openssl:
            self.skipTest("openssl not installed")
        algorithm_check = subprocess.run([openssl, "list", "-signature-algorithms"], capture_output=True, text=True)
        if "ML-DSA-65" not in algorithm_check.stdout:
            self.skipTest("openssl build has no ML-DSA-65")
        sidecar = json.loads((VECTORS / "valid-chain-python.sig.json").read_text())
        with tempfile.TemporaryDirectory() as d:
            stmt = Path(d) / "stmt.bin"
            sig = Path(d) / "sig.bin"
            stmt.write_bytes(p.canonical_bytes(p.signed_statement(sidecar)))
            sig.write_bytes(base64.b64decode(sidecar["signature_b64"]))
            res = subprocess.run(
                [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(VECTORS / "test-public-key-a.pem"), "-rawin", "-in", str(stmt), "-sigfile", str(sig)],
                capture_output=True,
                text=True,
            )
            self.assertEqual(res.returncode, 0, res.stdout + res.stderr)


if __name__ == "__main__":
    unittest.main()
