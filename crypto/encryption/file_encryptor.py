#!/usr/bin/env python3
"""Encrypt and decrypt files with AES-256-GCM or ChaCha20-Poly1305.

Authenticated encryption (AEAD): modifying any byte of the file — including
the KDF parameters in the header — is detected at decrypt time. Keys come
from a password (PBKDF2-HMAC-SHA256 or Argon2id) or from a raw key file
produced by `gravyard crypto keygen --out key.bin`.

File layout (gravyard encrypted-file format v1)::

    bytes 0-3    magic "GRY1"
    byte  4      key source: 1=PBKDF2-SHA256, 2=Argon2id, 3=key file (SHA-256)
    byte  5      cipher: 1=AES-256-GCM, 2=ChaCha20-Poly1305
    bytes 6-21   salt (16)
    bytes 22-33  nonce (12)
    bytes 34-35  params length (big-endian u16)
    bytes 36-..  params (KDF-specific), then ciphertext + 16-byte tag

The header doubles as the AEAD additional-authenticated-data, so KDF
parameters cannot be swapped without breaking decryption. Files are
processed in memory — keep them under a few hundred MB.

Requires the `cryptography` package (pip install "gravyard[crypto]").

Examples:
    gravyard crypto fileenc encrypt notes.txt
    gravyard crypto fileenc encrypt notes.txt --cipher chacha20 --kdf argon2id
    gravyard crypto fileenc decrypt notes.txt.enc
    gravyard crypto fileenc info notes.txt.enc
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import secrets
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, failure, render_record, success, warn

MAGIC = b"GRY1"
KDF_PBKDF2, KDF_ARGON2ID, KDF_KEYFILE = 1, 2, 3
CIPHER_AESGCM, CIPHER_CHACHA20 = 1, 2
KDF_NAMES = {KDF_PBKDF2: "pbkdf2", KDF_ARGON2ID: "argon2id", KDF_KEYFILE: "keyfile"}
CIPHER_NAMES = {CIPHER_AESGCM: "aes256gcm", CIPHER_CHACHA20: "chacha20"}
DEFAULT_ITERATIONS = 600_000
# sanity caps: a tampered header must not trick us into an expensive
# derivation (e.g. billions of PBKDF2 iterations = CPU DoS)
MAX_ITERATIONS = 50_000_000
MAX_ARGON2_MEMORY_KIB = 4 * 1024 * 1024  # 4 GiB
MAX_ARGON2_TIME = 64
SALT_LEN, NONCE_LEN, KEY_LEN, TAG_LEN = 16, 12, 32, 16
LARGE_FILE = 512 * 1024 * 1024


def _require_cryptography() -> None:
    try:
        import cryptography  # noqa: F401
    except ModuleNotFoundError:
        fail("this tool needs the 'cryptography' package: pip install 'gravyard[crypto]'")


def _aead(cipher_id: int):
    from cryptography.hazmat.primitives.ciphers.aead import AESGCM, ChaCha20Poly1305

    if cipher_id == CIPHER_AESGCM:
        return AESGCM
    if cipher_id == CIPHER_CHACHA20:
        return ChaCha20Poly1305
    fail(f"unknown cipher id {cipher_id}")


def _argon2_raw():
    try:
        from argon2.low_level import Type, hash_secret_raw

        return hash_secret_raw, Type
    except ModuleNotFoundError:
        fail("argon2id needs the 'argon2-cffi' package: pip install argon2-cffi")


def _derive_key(key_source: int, secret: bytes, salt: bytes, params: bytes) -> bytes:
    if key_source == KDF_PBKDF2:
        iterations = int.from_bytes(params, "big")
        if not 1 <= iterations <= MAX_ITERATIONS:
            fail("implausible PBKDF2 iteration count in header — file is corrupt or malicious")
        return hashlib.pbkdf2_hmac("sha256", secret, salt, iterations, dklen=KEY_LEN)
    if key_source == KDF_ARGON2ID:
        time_cost = params[0]
        memory_cost = int.from_bytes(params[1:5], "big")
        if not 1 <= time_cost <= MAX_ARGON2_TIME or memory_cost > MAX_ARGON2_MEMORY_KIB:
            fail("implausible Argon2id parameters in header — file is corrupt or malicious")
        hash_secret_raw, Type = _argon2_raw()
        return hash_secret_raw(
            secret=secret, salt=salt,
            time_cost=time_cost, memory_cost=memory_cost,
            parallelism=params[5], hash_len=KEY_LEN, type=Type.ID,
        )
    if key_source == KDF_KEYFILE:
        return hashlib.sha256(secret).digest()
    fail(f"unknown key source {key_source}")


def _build_header(key_source: int, cipher_id: int, salt: bytes, nonce: bytes, params: bytes) -> bytes:
    return MAGIC + bytes([key_source, cipher_id]) + salt + nonce + len(params).to_bytes(2, "big") + params


def _parse_header(data: bytes):
    if len(data) < 37 or not data.startswith(MAGIC):
        fail("not a gravyard-encrypted file (bad magic or truncated header)")
    plen = int.from_bytes(data[34:36], "big")
    if len(data) < 36 + plen + TAG_LEN:
        fail("truncated file: header or ciphertext incomplete")
    return data[4], data[5], data[6:22], data[22:34], data[36:36 + plen], data[36 + plen:]


def _secret(args) -> bytes:
    """Key material: key-file bytes, --password, or a prompted password."""
    if args.key_file:
        if not args.key_file.is_file():
            fail(f"no such key file: {args.key_file}")
        return args.key_file.read_bytes()
    if args.password is not None:
        return args.password.encode("utf-8")
    password = getpass.getpass("Password: ")
    if args.action == "encrypt":
        if getpass.getpass("Confirm password: ") != password:
            fail("passwords do not match")
    if not password:
        fail("empty password")
    return password.encode("utf-8")


def _key_source_and_params(args):
    if args.key_file:
        return KDF_KEYFILE, b"", _secret(args)
    secret = _secret(args)
    if args.kdf == "pbkdf2":
        return KDF_PBKDF2, args.iterations.to_bytes(4, "big"), secret
    return (
        KDF_ARGON2ID,
        bytes([args.argon2_time]) + args.argon2_memory.to_bytes(4, "big") + bytes([args.argon2_parallelism]),
        secret,
    )


def _resolve_output(args, data_len: int) -> Path:
    if args.output:
        return args.output
    if args.action == "encrypt":
        return Path(str(args.input) + ".enc")
    name = str(args.input)
    return Path(name[:-4] if name.endswith(".enc") else name + ".dec")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("encrypt", "decrypt", "info"))
    parser.add_argument("input", type=Path, help="file to encrypt/decrypt/inspect")
    parser.add_argument("-o", "--output", type=Path, help="output path (default: input + .enc / without .enc)")
    parser.add_argument("--cipher", choices=("aes256gcm", "chacha20"), default="aes256gcm", help="encrypt only")
    parser.add_argument("--kdf", choices=("pbkdf2", "argon2id"), default="pbkdf2", help="password KDF, encrypt only")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help=f"PBKDF2 iterations (default {DEFAULT_ITERATIONS})")
    parser.add_argument("--argon2-time", type=int, default=3)
    parser.add_argument("--argon2-memory", type=int, default=65536, help="KiB (default 64 MiB)")
    parser.add_argument("--argon2-parallelism", type=int, default=4)
    parser.add_argument("--password", help="password (visible in shell history — prefer a prompt or key file)")
    parser.add_argument("--key-file", type=Path, help="raw key material file (see: crypto keygen)")
    parser.add_argument("--force", action="store_true", help="overwrite the output file if it exists")


def run(args: argparse.Namespace) -> int:
    _require_cryptography()
    if not args.input.is_file():
        fail(f"no such file: {args.input}")
    data = args.input.read_bytes()
    fmt = "json" if args.json else "table"

    if args.action == "info":
        key_source, cipher_id, salt, nonce, params, ct = _parse_header(data)
        desc = {"file": str(args.input), "format": "gravyard v1", "cipher": CIPHER_NAMES.get(cipher_id, f"?{cipher_id}")}
        if key_source == KDF_PBKDF2:
            desc["key_source"] = "pbkdf2"
            desc["iterations"] = int.from_bytes(params, "big")
        elif key_source == KDF_ARGON2ID:
            desc["key_source"] = "argon2id"
            desc["argon2"] = f"t={params[0]}, m={int.from_bytes(params[1:5], 'big')} KiB, p={params[5]}"
        else:
            desc["key_source"] = "keyfile (sha256)"
        desc.update({"salt_hex": salt.hex(), "nonce_hex": nonce.hex(), "payload_bytes": len(ct)})
        print(render_record(desc, fmt))
        return 0

    if len(data) > LARGE_FILE:
        warn(f"{args.input} is {len(data) / 1e6:.0f} MB — files are processed in memory")

    out_path = _resolve_output(args, len(data))
    if out_path.exists() and not args.force:
        fail(f"refusing to overwrite {out_path} (use --force)")

    if args.action == "encrypt":
        key_source, params, secret = _key_source_and_params(args)
        cipher_id = CIPHER_AESGCM if args.cipher == "aes256gcm" else CIPHER_CHACHA20
        salt, nonce = secrets.token_bytes(SALT_LEN), secrets.token_bytes(NONCE_LEN)
        header = _build_header(key_source, cipher_id, salt, nonce, params)
        key = _derive_key(key_source, secret, salt, params)
        ciphertext = _aead(cipher_id)(key).encrypt(nonce, data, header)
        out_path.write_bytes(header + ciphertext)
        success(f"encrypted {args.input} -> {out_path} ({CIPHER_NAMES[cipher_id]}, {KDF_NAMES[key_source]})")
        return 0

    key_source, cipher_id, salt, nonce, params, ciphertext = _parse_header(data)
    if args.key_file and key_source != KDF_KEYFILE:
        warn("file was encrypted with a password, not a key file — decryption will likely fail")
    secret = _secret(args)
    key = _derive_key(key_source, secret, salt, params)
    from cryptography.exceptions import InvalidTag

    try:
        plaintext = _aead(cipher_id)(key).decrypt(nonce, ciphertext, data[: len(data) - len(ciphertext)])
    except InvalidTag:
        failure("decryption failed: wrong password/key, or the file was modified")
        return 1
    out_path.write_bytes(plaintext)
    success(f"decrypted {args.input} -> {out_path} ({len(plaintext)} bytes, tag verified)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "fileenc",
        parents=[common_flags()],
        help="encrypt/decrypt files (AES-256-GCM / ChaCha20-Poly1305)",
        description="Authenticated file encryption: AES-256-GCM or ChaCha20-Poly1305, "
        "PBKDF2/Argon2id key derivation, self-describing tamper-evident header.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fileenc",
        description="Authenticated file encryption: AES-256-GCM or ChaCha20-Poly1305.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
