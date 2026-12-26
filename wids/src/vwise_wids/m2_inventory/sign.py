"""Ed25519 detached signing and verification for ap_inventory.yaml (S09 M2)."""

from __future__ import annotations

import argparse
import base64
from pathlib import Path

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey


def generate_keypair(priv_path: Path, pub_path: Path) -> None:
    priv = Ed25519PrivateKey.generate()
    pub = priv.public_key()
    priv_pem = priv.private_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PrivateFormat.PKCS8,
        encryption_algorithm=serialization.NoEncryption(),
    )
    pub_pem = pub.public_bytes(
        encoding=serialization.Encoding.PEM,
        format=serialization.PublicFormat.SubjectPublicKeyInfo,
    )
    priv_path.parent.mkdir(parents=True, exist_ok=True)
    pub_path.parent.mkdir(parents=True, exist_ok=True)
    priv_path.write_bytes(priv_pem)
    pub_path.write_bytes(pub_pem)


def sign_file(data_path: Path, priv_path: Path, sig_path: Path) -> Path:
    priv_obj = serialization.load_pem_private_key(priv_path.read_bytes(), password=None)
    if not isinstance(priv_obj, Ed25519PrivateKey):
        raise TypeError("Expected an Ed25519 private key")
    sig = priv_obj.sign(data_path.read_bytes())
    sig_path.write_text(base64.b64encode(sig).decode("ascii") + "\n", encoding="ascii")
    return sig_path


def verify_file(data_path: Path, pub_path: Path, sig_path: Path) -> bool:
    if not data_path.exists() or not pub_path.exists() or not sig_path.exists():
        return False
    try:
        pub_obj = serialization.load_pem_public_key(pub_path.read_bytes())
        if not isinstance(pub_obj, Ed25519PublicKey):
            return False
        sig_bytes = base64.b64decode(sig_path.read_text(encoding="ascii").strip(), validate=True)
        pub_obj.verify(sig_bytes, data_path.read_bytes())
        return True
    except (InvalidSignature, ValueError, TypeError):
        return False


def main() -> None:
    parser = argparse.ArgumentParser(description="Sign or verify V-WISE ap_inventory.yaml")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_gen = sub.add_parser("keygen", help="Generate Ed25519 keypair")
    p_gen.add_argument("--priv", required=True, type=Path)
    p_gen.add_argument("--pub", required=True, type=Path)

    p_sign = sub.add_parser("sign", help="Sign inventory YAML")
    p_sign.add_argument("--file", required=True, type=Path)
    p_sign.add_argument("--priv", required=True, type=Path)
    p_sign.add_argument("--sig", type=Path, default=None)

    p_ver = sub.add_parser("verify", help="Verify inventory YAML signature")
    p_ver.add_argument("--file", required=True, type=Path)
    p_ver.add_argument("--pub", required=True, type=Path)
    p_ver.add_argument("--sig", type=Path, default=None)

    args = parser.parse_args()
    if args.cmd == "keygen":
        generate_keypair(args.priv, args.pub)
        print(f"generated keypair: {args.priv} / {args.pub}")
    elif args.cmd == "sign":
        sig = args.sig or Path(str(args.file) + ".sig")
        sign_file(args.file, args.priv, sig)
        print(f"signed {args.file} -> {sig}")
    elif args.cmd == "verify":
        sig = args.sig or Path(str(args.file) + ".sig")
        ok = verify_file(args.file, args.pub, sig)
        if not ok:
            raise SystemExit(1)
        print("signature OK")


if __name__ == "__main__":
    main()
