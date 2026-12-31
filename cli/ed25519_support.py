"""Ed25519 helpers for legacy classical compatibility.

Ed25519 is not protection for new receipts. These helpers exist so older hybrid
receipts can still be checked, and so the optional --legacy-ed25519 flag can
attach a classical signature beside the required ML-DSA-65 signature.
"""
from __future__ import annotations

import os
import subprocess
import tempfile
from pathlib import Path

SIGNER_ERROR = None  # filled by callers if they want a typed error


class Ed25519Error(ValueError):
    pass


def _cryptography():
    try:
        from cryptography.hazmat.primitives.asymmetric.ed25519 import (
            Ed25519PrivateKey,
            Ed25519PublicKey,
        )
        from cryptography.hazmat.primitives.serialization import (
            Encoding,
            NoEncryption,
            PrivateFormat,
            PublicFormat,
            load_pem_private_key,
            load_pem_public_key,
        )
    except ImportError:
        return None
    return {
        "Ed25519PrivateKey": Ed25519PrivateKey,
        "Ed25519PublicKey": Ed25519PublicKey,
        "Encoding": Encoding,
        "NoEncryption": NoEncryption,
        "PrivateFormat": PrivateFormat,
        "PublicFormat": PublicFormat,
        "load_pem_private_key": load_pem_private_key,
        "load_pem_public_key": load_pem_public_key,
    }


def _openssl() -> str:
    from shutil import which

    path = which("openssl")
    if not path:
        raise Ed25519Error("Ed25519 needs the cryptography package or OpenSSL")
    return path


def keygen(out_dir: str | Path, name: str = "ed25519") -> dict[str, str]:
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    secret_path = out / f"{name}.secret.pem"
    public_path = out / f"{name}.public.pem"
    for p in (secret_path, public_path):
        if p.exists():
            raise Ed25519Error(f"refusing to overwrite existing key file {p}")
    crypto = _cryptography()
    if crypto:
        key = crypto["Ed25519PrivateKey"].generate()
        secret_pem = key.private_bytes(
            crypto["Encoding"].PEM,
            crypto["PrivateFormat"].PKCS8,
            crypto["NoEncryption"](),
        )
        public_pem = key.public_key().public_bytes(crypto["Encoding"].PEM, crypto["PublicFormat"].SubjectPublicKeyInfo)
        fd = os.open(str(secret_path), os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as fh:
            fh.write(secret_pem)
        os.chmod(str(secret_path), 0o600)
        public_path.write_bytes(public_pem)
    else:
        openssl = _openssl()
        subprocess.run([openssl, "genpkey", "-algorithm", "ED25519", "-out", str(secret_path)], check=True, capture_output=True)
        os.chmod(str(secret_path), 0o600)
        subprocess.run([openssl, "pkey", "-in", str(secret_path), "-pubout", "-out", str(public_path)], check=True, capture_output=True)
    raw = public_raw_from_pem(public_path.read_text(encoding="ascii"))
    import hashlib

    return {
        "algorithm": "Ed25519",
        "public_key_id": hashlib.sha256(raw).hexdigest()[:32],
        "secret_key_file": str(secret_path),
        "public_key_file": str(public_path),
    }


def load_secret_pem(path: str | Path) -> str:
    text = Path(path).read_text(encoding="ascii")
    crypto = _cryptography()
    if crypto:
        key = crypto["load_pem_private_key"](text.encode("ascii"), password=None)
        if key.__class__.__name__ != "Ed25519PrivateKey":
            raise Ed25519Error(f"{path} is not an Ed25519 private key")
    elif "PRIVATE KEY" not in text:
        raise Ed25519Error(f"{path} is not an Ed25519 private key")
    return text


def load_public_pem(path: str | Path) -> str:
    text = Path(path).read_text(encoding="ascii")
    public_raw_from_pem(text)
    return text


def public_raw_from_pem(pem: str) -> bytes:
    crypto = _cryptography()
    if crypto:
        try:
            key = crypto["load_pem_public_key"](pem.encode("ascii"))
        except Exception:
            priv = crypto["load_pem_private_key"](pem.encode("ascii"), password=None)
            key = priv.public_key()
        if key.__class__.__name__ not in ("Ed25519PublicKey", "Ed25519PrivateKey"):
            if not hasattr(key, "public_bytes"):
                raise Ed25519Error("not an Ed25519 public key")
        raw = key.public_bytes(crypto["Encoding"].Raw, crypto["PublicFormat"].Raw)
        if len(raw) != 32:
            raise Ed25519Error("Ed25519 public key must be 32 raw bytes")
        return raw
    openssl = _openssl()
    with tempfile.TemporaryDirectory() as d:
        pub = Path(d) / "pub.pem"
        der = Path(d) / "pub.der"
        src = Path(d) / "in.pem"
        src.write_text(pem, encoding="ascii")
        if "PRIVATE KEY" in pem:
            subprocess.run([openssl, "pkey", "-in", str(src), "-pubout", "-out", str(pub)], check=True, capture_output=True)
        else:
            pub.write_text(pem, encoding="ascii")
        subprocess.run([openssl, "pkey", "-pubin", "-in", str(pub), "-outform", "DER", "-out", str(der)], check=True, capture_output=True)
        data = der.read_bytes()
        if len(data) < 32:
            raise Ed25519Error("Ed25519 public key must be 32 raw bytes")
        return data[-32:]


def public_raw_from_secret_pem(pem: str) -> bytes:
    return public_raw_from_pem(pem)


def sign(secret_pem: str, message: bytes) -> bytes:
    crypto = _cryptography()
    if crypto:
        key = crypto["load_pem_private_key"](secret_pem.encode("ascii"), password=None)
        return key.sign(message)
    openssl = _openssl()
    with tempfile.TemporaryDirectory() as d:
        key = Path(d) / "sk.pem"
        msg = Path(d) / "msg.bin"
        sig = Path(d) / "sig.bin"
        key.write_text(secret_pem, encoding="ascii")
        msg.write_bytes(message)
        subprocess.run(
            [openssl, "pkeyutl", "-sign", "-inkey", str(key), "-rawin", "-in", str(msg), "-out", str(sig)],
            check=True,
            capture_output=True,
        )
        return sig.read_bytes()


def verify(public_pem: str, message: bytes, signature: bytes) -> bool:
    crypto = _cryptography()
    if crypto:
        try:
            key = crypto["load_pem_public_key"](public_pem.encode("ascii"))
            key.verify(signature, message)
            return True
        except Exception:
            return False
    openssl = _openssl()
    with tempfile.TemporaryDirectory() as d:
        key = Path(d) / "pk.pem"
        msg = Path(d) / "msg.bin"
        sig = Path(d) / "sig.bin"
        key.write_text(public_pem, encoding="ascii")
        msg.write_bytes(message)
        sig.write_bytes(signature)
        res = subprocess.run(
            [openssl, "pkeyutl", "-verify", "-pubin", "-inkey", str(key), "-rawin", "-in", str(msg), "-sigfile", str(sig)],
            capture_output=True,
        )
        return res.returncode == 0
