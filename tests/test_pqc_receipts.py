"""Python tests for required ML-DSA-65 receipts, legacy hybrid verification, and Ed25519-only receipts."""
from __future__ import annotations

import json
import shutil
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "cli"))

import hybrid_gap_closers as hy  # noqa: E402
import pqc_signer as pqc  # noqa: E402
import two_tier_receipts as tt  # noqa: E402

NODE = shutil.which("node")
HOPS = [
    {"agent_id": "planner", "payload": {"task": "review vendor"}},
    {"agent_id": "writer", "payload": {"draft": True}},
]


def run_py(script, *args):
    return subprocess.run([sys.executable, str(ROOT / "cli" / script), *map(str, args)], capture_output=True, text=True)


def run_node(script, *args):
    return subprocess.run([NODE, str(ROOT / "cli" / script), *map(str, args)], capture_output=True, text=True)


class ReceiptPolicyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.tmp = Path(tempfile.mkdtemp(prefix="pqc-receipts-"))
        out = run_py("pqc_signer.py", "keygen", "--out-dir", cls.tmp / "ml")
        assert out.returncode == 0, out.stderr
        kg = run_py("hybrid_gap_closers.py", "keygen-ed25519", "--out-dir", cls.tmp / "ed")
        assert kg.returncode == 0, kg.stderr
        cls.ml_sk = pqc.decode_secret_key((cls.tmp / "ml" / "ml-dsa-65.secret.pem").read_text())
        cls.ml_pk = pqc.decode_public_key((cls.tmp / "ml" / "ml-dsa-65.public.pem").read_text())
        cls.ed_sk = (cls.tmp / "ed" / "ed25519.secret.pem").read_text()
        cls.ed_pk = (cls.tmp / "ed" / "ed25519.public.pem").read_text()
        cls.chain = tt.build_hot_path_chain(HOPS)

    @classmethod
    def tearDownClass(cls):
        shutil.rmtree(cls.tmp, ignore_errors=True)

    def test_new_seal_requires_ml_dsa_and_omits_ed25519(self):
        sealed = tt.seal_hot_path_chain(self.chain, self.ml_sk, {"signed_at": "2026-12-31T12:00:00Z"})
        self.assertEqual(sealed["verification_policy"], "ml_dsa_required")
        self.assertEqual([s["signature_algorithm"] for s in sealed["signatures"]], ["ML-DSA-65"])
        report = tt.verify_sealed_chain(sealed, None, self.ml_pk)
        self.assertEqual(report["result"], "PASS", report["errors"])
        with self.assertRaises(tt.SignerError):
            tt.seal_hot_path_chain(self.chain, b"", {})

    def test_legacy_hybrid_receipt_verifies_with_ed25519_labeled_legacy(self):
        sealed = tt.seal_hot_path_chain(
            self.chain,
            self.ml_sk,
            {"signed_at": "2026-12-31T12:00:00Z", "legacy_ed25519": True, "ed25519_secret_pem": self.ed_sk},
        )
        sealed["verification_policy"] = "both_required"
        report = tt.verify_sealed_chain(sealed, self.ed_pk, self.ml_pk)
        self.assertEqual(report["result"], "PASS", report["errors"])
        self.assertEqual(report["algorithm_labels"]["Ed25519"], "legacy/classical")
        self.assertTrue(any("legacy classical" in w for w in report["warnings"]))
        self.assertTrue(report["algorithms"]["ML-DSA-65"])

    def test_ed25519_only_receipt_fails_with_warning(self):
        sealed = tt.seal_hot_path_chain(
            self.chain,
            self.ml_sk,
            {"signed_at": "2026-12-31T12:00:00Z", "legacy_ed25519": True, "ed25519_secret_pem": self.ed_sk},
        )
        sealed["signatures"] = [s for s in sealed["signatures"] if s["signature_algorithm"] == "Ed25519"]
        report = tt.verify_sealed_chain(sealed, self.ed_pk, self.ml_pk)
        self.assertEqual(report["result"], "FAIL")
        self.assertTrue(any("only an Ed25519 signature" in w for w in report["warnings"]))
        strict = tt.verify_sealed_chain(sealed, self.ed_pk, self.ml_pk, strict=True)
        self.assertEqual(strict["result"], "FAIL")

    def test_hybrid_sidecar_required_pqc_and_ed25519_only(self):
        target = pqc.load_json(ROOT / "examples" / "oacp" / "suspend-for-approval.sample.json")
        sidecar = hy.sign_hybrid(target, self.ml_sk, {"kind": "human-approval", "signed_at": "2026-12-31T12:00:00Z"})
        self.assertEqual([s["signature_algorithm"] for s in sidecar["signatures"]], ["ML-DSA-65"])
        ok = hy.verify_hybrid(target, sidecar, None, self.ml_pk)
        self.assertEqual(ok["result"], "PASS", ok["errors"])
        legacy = hy.sign_hybrid(
            target,
            self.ml_sk,
            {"kind": "human-approval", "signed_at": "2026-12-31T12:00:00Z", "legacy_ed25519": True, "ed25519_secret_pem": self.ed_sk},
        )
        legacy["verification_policy"] = "both_required"
        legacy_ok = hy.verify_hybrid(target, legacy, self.ed_pk, self.ml_pk)
        self.assertEqual(legacy_ok["result"], "PASS", legacy_ok["errors"])
        self.assertEqual(legacy_ok["algorithm_labels"]["Ed25519"], "legacy/classical")
        only_ed = dict(legacy)
        only_ed["signatures"] = [s for s in legacy["signatures"] if s["signature_algorithm"] == "Ed25519"]
        bad = hy.verify_hybrid(target, only_ed, self.ed_pk, self.ml_pk)
        self.assertEqual(bad["result"], "FAIL")
        self.assertTrue(any("only an Ed25519 signature" in w for w in bad["warnings"]))

    @unittest.skipUnless(NODE, "node not installed")
    def test_cross_language_python_seal_node_verify(self):
        sealed = tt.seal_hot_path_chain(self.chain, self.ml_sk, {"signed_at": "2026-12-31T12:00:00Z"})
        path = self.tmp / "py-sealed.json"
        path.write_text(json.dumps(sealed), encoding="utf-8")
        res = run_node("two-tier-receipts.mjs", "verify-sealed", "--sealed", path, "--trusted-ml-dsa-public-key", self.tmp / "ml" / "ml-dsa-65.public.pem")
        self.assertEqual(res.returncode, 0, res.stdout + res.stderr)

    @unittest.skipUnless(NODE, "node not installed")
    def test_cross_language_node_seal_python_verify(self):
        chain_path = self.tmp / "chain.json"
        chain_path.write_text(json.dumps(self.chain), encoding="utf-8")
        sealed_path = self.tmp / "node-sealed.json"
        res = run_node(
            "two-tier-receipts.mjs",
            "seal",
            "--chain",
            chain_path,
            "--ml-dsa-secret-key",
            self.tmp / "ml" / "ml-dsa-65.secret.pem",
            "--signed-at",
            "2026-12-31T12:00:00Z",
            "--out",
            sealed_path,
        )
        self.assertEqual(res.returncode, 0, res.stderr)
        sealed = json.loads(sealed_path.read_text())
        report = tt.verify_sealed_chain(sealed, None, self.ml_pk)
        self.assertEqual(report["result"], "PASS", report["errors"])
        py = run_py("two_tier_receipts.py", "verify-sealed", "--sealed", sealed_path, "--trusted-ml-dsa-public-key", self.tmp / "ml" / "ml-dsa-65.public.pem")
        self.assertEqual(py.returncode, 0, py.stdout + py.stderr)


if __name__ == "__main__":
    unittest.main()
