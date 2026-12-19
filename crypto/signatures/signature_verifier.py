#!/usr/bin/env python3
"""Verify detached signatures with a PUBLIC key only.

The counterpart to `sig` / `ed25519 keygen` for the machines that must
check a signature but must never hold the private key (CI, deploy boxes,
a friend's laptop). The key type is auto-detected from the PEM, so the
same command verifies RSA-PSS, Ed25519 and ECDSA signatures.

Requires the `cryptography` package.

Examples:
    gravyard crypto verify-sig --pub release.pub.pem --sig-file update.sig --file update.zip
    gravyard crypto verify-sig --pub signing.pub.pem --sig <hex> --text "hello"
    cat msg | gravyard crypto verify-sig --pub k.pub.pem --sig <hex> --stdin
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

try:
    from cryptography.hazmat.primitives import hashes, serialization
    from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
    from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey
    from cryptography.exceptions import InvalidSignature
except ModuleNotFoundError:  # keep the module import-safe; run() reports it
    serialization = None


def _require_cryptography() -> None:
    if serialization is None:
        fail("this tool needs the 'cryptography' package: pip install 'gravyard[crypto]'")


def _load_public(path: Path):
    try:
        return serialization.load_pem_public_key(path.read_bytes())
    except (ValueError, TypeError):
        fail(f"{path} is not a readable public key PEM")


def _read_signature(args) -> bytes:
    if args.sig:
        try:
            return bytes.fromhex(args.sig)
        except ValueError:
            fail("--sig is not valid hex")
    if args.sig_file:
        if args.raw:
            return args.sig_file.read_bytes()
        try:
            return bytes.fromhex(args.sig_file.read_text(encoding="utf-8").strip())
        except ValueError:
            fail(f"{args.sig_file} is neither hex nor used with --raw")
    fail("provide --sig HEX or --sig-file FILE")


def _verify(pub, signature: bytes, data: bytes) -> bool:
    if isinstance(pub, Ed25519PublicKey):
        if len(signature) != 64:
            fail(f"ed25519 signatures are 64 bytes, got {len(signature)}")
        try:
            pub.verify(signature, data)
            return True
        except InvalidSignature:
            return False
    if isinstance(pub, rsa.RSAPublicKey):
        try:
            pub.verify(signature, data,
                       padding.PSS(mgf=padding.MGF1(hashes.SHA256()),
                                   salt_length=padding.PSS.DIGEST_LENGTH),
                       hashes.SHA256())
            return True
        except InvalidSignature:
            return False
    if isinstance(pub, ec.EllipticCurvePublicKey):
        try:
            pub.verify(signature, data, ec.ECDSA(hashes.SHA256()))
            return True
        except InvalidSignature:
            return False
    fail(f"unsupported key type: {type(pub).__name__}")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--pub", type=Path, required=True, help="public key PEM (any supported type)")
    parser.add_argument("--sig", help="signature as hex")
    parser.add_argument("--sig-file", type=Path, help="signature file (hex text, or raw with --raw)")
    parser.add_argument("--raw", action="store_true", help="treat --sig-file as raw signature bytes")
    parser.add_argument("--text", help="message ('-' reads stdin)")
    parser.add_argument("--file", type=Path, help="message file")
    parser.add_argument("--stdin", action="store_true", help="read the message from stdin")


def run(args: argparse.Namespace) -> int:
    _require_cryptography()
    fmt = "json" if args.json else "table"
    if args.stdin:
        data = sys.stdin.buffer.read()
        label = "stdin"
    else:
        kind, value, label = resolve_source(args)
        data = value if kind == "bytes" else Path(value).read_bytes()

    pub = _load_public(args.pub)
    signature = _read_signature(args)
    scheme = type(pub).__name__.replace("PublicKey", "")
    valid = _verify(pub, signature, data)
    if valid:
        success(f"signature valid ({scheme}, {label}, {len(data)} bytes)")
    else:
        failure(f"signature INVALID ({scheme}, {label}, {len(data)} bytes)")
    print(render_record({"valid": valid, "scheme": scheme, "input": label, "bytes": len(data)}, fmt))
    return 0 if valid else 1


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "verify-sig",
        parents=[common_flags()],
        help="verify detached signatures with a public key only (RSA-PSS/Ed25519/ECDSA)",
        description="Public-key-only detached signature verifier with key-type auto-detection.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="verify-sig",
        description="Public-key-only detached signature verifier with key-type auto-detection.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
