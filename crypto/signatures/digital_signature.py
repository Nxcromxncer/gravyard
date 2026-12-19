#!/usr/bin/env python3
"""Sign and verify messages with RSA-PSS — the production signature scheme.

Pairs with `gravyard crypto keypair --algo rsa2048|3072|4096`: sign with the
private PEM, hand the public PEM + detached signature to anyone (or CI) for
verification. Ed25519 signing lives in the `ed25519` tool; this tool is the
RSA-PSS counterpart used by TLS certificates and code signing.

The signature is probabilistic (PSS with SHA-256): signing the same message
twice yields different signatures — that is correct and by design.

Requires the `cryptography` package.

Examples:
    gravyard crypto sig sign --key release.priv.pem --file update.zip --out update.sig
    gravyard crypto sig sign --key release.priv.pem --text "manifest v3"
    gravyard crypto sig verify --pub release.pub.pem --sig-file update.sig --file update.zip
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, failure, render_record, success
from crypto.hashing.hash_generator import resolve_source


def _load_private(path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    try:
        key = serialization.load_pem_private_key(path.read_bytes(), password=None)
    except (ValueError, TypeError):
        fail(f"{path} is not a readable private key PEM")
    if not isinstance(key, rsa.RSAPrivateKey):
        fail(f"{path} is not an RSA key (use the `ed25519` tool for Ed25519 keys)")
    return key


def _load_public(path: Path):
    from cryptography.hazmat.primitives import serialization
    from cryptography.hazmat.primitives.asymmetric import rsa

    try:
        key = serialization.load_pem_public_key(path.read_bytes())
    except (ValueError, TypeError):
        fail(f"{path} is not a readable public key PEM")
    if not isinstance(key, rsa.RSAPublicKey):
        fail(f"{path} is not an RSA public key")
    return key


def _pss_padding():
    from cryptography.hazmat.primitives import hashes
    from cryptography.hazmat.primitives.asymmetric import padding

    return padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=padding.PSS.DIGEST_LENGTH)


def _read_signature(args) -> bytes:
    if args.sig:
        try:
            return bytes.fromhex(args.sig)
        except ValueError:
            fail("--sig is not valid hex")
    if args.sig_file:
        text = args.sig_file.read_text(encoding="utf-8").strip()
        try:
            return bytes.fromhex(text)
        except ValueError:
            fail(f"{args.sig_file} does not contain a hex signature")
    fail("provide --sig HEX or --sig-file FILE")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("sign", "verify"))
    parser.add_argument("--key", type=Path, help="sign: RSA private key PEM (see: crypto keypair)")
    parser.add_argument("--pub", type=Path, help="verify: RSA public key PEM")
    parser.add_argument("--sig", help="verify: signature as hex")
    parser.add_argument("--sig-file", type=Path, help="verify: file containing the hex signature")
    parser.add_argument("--out", type=Path, help="sign: write the hex signature to a file")
    parser.add_argument("--text", help="message ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="message file (signed byte for byte)")


def run(args: argparse.Namespace) -> int:
    try:
        from cryptography.exceptions import InvalidSignature
        from cryptography.hazmat.primitives import hashes
    except ModuleNotFoundError:
        fail("this tool needs the 'cryptography' package: pip install 'gravyard[crypto]'")
    fmt = "json" if args.json else "table"

    kind, value, label = resolve_source(args)
    data = value if kind == "bytes" else Path(value).read_bytes()

    if args.action == "sign":
        if not args.key:
            fail("sign needs --key PRIV.pem")
        key = _load_private(args.key)
        signature = key.sign(data, _pss_padding(), hashes.SHA256())
        if args.out:
            args.out.write_text(signature.hex() + "\n", encoding="utf-8")
        print(render_record({
            "input": label, "bytes": len(data), "scheme": "RSA-PSS (SHA-256, MGF1)",
            "signature_bits": key.key_size,
            "signature_hex": signature.hex(),
            "written_to": str(args.out) if args.out else None,
        }, fmt))
        return 0

    if not args.pub:
        fail("verify needs --pub PUB.pem")
    signature = _read_signature(args)
    try:
        _load_public(args.pub).verify(signature, data, _pss_padding(), hashes.SHA256())
    except InvalidSignature:
        failure(f"signature INVALID for this message/key ({label}, {len(data)} bytes)")
        print(render_record({"valid": False, "input": label, "bytes": len(data)}, fmt))
        return 1
    success(f"signature valid ({label}, {len(data)} bytes)")
    print(render_record({"valid": True, "input": label, "bytes": len(data)}, fmt))
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "sig",
        parents=[common_flags()],
        help="RSA-PSS detached signatures: sign / verify",
        description="RSA-PSS (SHA-256) detached signatures over files or messages.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="sig",
        description="RSA-PSS (SHA-256) detached signatures over files or messages.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
