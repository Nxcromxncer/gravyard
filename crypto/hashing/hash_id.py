#!/usr/bin/env python3
"""Identify a hash type from its format (length, charset, prefix).

Format-based identification narrows candidates; it cannot prove the
algorithm. Standard-length hex digests and the common prefixed password-hash
formats ($2b$..., $6$..., $argon2id$...) are recognised.

Examples:
    gravyard crypto hash-id 5d41402abc4b2a76b9719d911017c592
    gravyard crypto hash-id '$2b$12$C6UzMDM.H6dfI/f/IKcEeO7ZbK...'
    python crypto/hashing/hash_id.py --json <hash>
"""
from __future__ import annotations

import argparse
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows

# hex length (chars) -> [(name, note), ...] ordered most-likely first
HEX_DIGESTS: dict[int, list[tuple[str, str]]] = {
    8: [
        ("CRC32", "32-bit checksum, not cryptographic"),
        ("Adler-32", "32-bit checksum, not cryptographic"),
    ],
    32: [
        ("MD5", "most common 128-bit digest"),
        ("NTLM", "Windows password hash — MD4 of UTF-16LE password"),
        ("MD4", "obsolete 128-bit digest"),
        ("LM", "legacy Windows LAN Manager (usually uppercase hex)"),
        ("MD2", "obsolete 128-bit digest"),
        ("RIPEMD-128", "rare 128-bit digest"),
    ],
    40: [
        ("SHA-1", "very common 160-bit digest"),
        ("RIPEMD-160", "160-bit alternative to SHA-1"),
    ],
    48: [
        ("Tiger-192", "192-bit digest, rare"),
        ("HAVAL-192", "192-bit digest, rare"),
    ],
    56: [
        ("SHA-224", "224-bit digest"),
        ("SHA3-224", "SHA-3 family"),
        ("SHA-512/224", "truncated SHA-512"),
    ],
    64: [
        ("SHA-256", "most common 256-bit digest"),
        ("SHA3-256", "SHA-3 family"),
        ("BLAKE2s-256", "fast 256-bit digest"),
        ("SHA-512/256", "truncated SHA-512"),
    ],
    96: [
        ("SHA-384", "384-bit digest"),
        ("SHA3-384", "SHA-3 family"),
    ],
    128: [
        ("SHA-512", "very common 512-bit digest"),
        ("SHA3-512", "SHA-3 family"),
        ("BLAKE2b-512", "fast 512-bit digest"),
        ("Whirlpool", "512-bit digest, rare"),
    ],
}

# (regex on the whole string, name, note) — definitive matches
PREFIX_SIGNATURES: list[tuple[str, str, str]] = [
    (r"^\$2[aby]\$\d{2}\$", "bcrypt", "adaptive password hash (Linux/Windows/passlib)"),
    (r"^\$argon2(id|d|i)\$", "Argon2", "memory-hard KDF, Password Hashing Competition winner"),
    (r"^\$6\$", "sha512crypt", "Linux /etc/shadow ($6$)"),
    (r"^\$5\$", "sha256crypt", "Linux /etc/shadow ($5$)"),
    (r"^\$1\$", "md5crypt", "Linux /etc/shadow ($1$, obsolete)"),
    (r"^\$y\$", "yescrypt", "modern /etc/shadow format (Debian 11+, $y$)"),
    (r"^\$7\$", "scrypt", "scrypt-based crypt format"),
    (r"^\$pbkdf2", "PBKDF2", "PBKDF2 crypt format (Django/Werkzeug variants)"),
    (r"^\$P\$", "PHPass", "portable hash (WordPress/phpBB)"),
    (r"^\$NT\$", "NTLM", "NTLM with the $NT$ prefix"),
    (r"^\*[0-9A-Fa-f]{40}$", "MySQL5 PASSWORD", "double SHA-1, '*' + 40 hex"),
    (r"^eyJ[A-Za-z0-9_-]{4,}", "JWT", "JSON Web Token (base64url header) — decode it, don't crack it"),
]


def identify(value: str) -> dict:
    """Return {input_format, length, note, candidates: [{name, match, note}]}."""
    v = value.strip()
    result: dict = {"input_format": "unknown", "length": len(v), "note": None, "candidates": []}

    for pattern, name, desc in PREFIX_SIGNATURES:
        if re.search(pattern, v):
            result["input_format"] = "prefixed"
            result["candidates"].append({"name": name, "match": "definitive", "note": desc})
            return result

    if re.fullmatch(r"[0-9a-fA-F]+", v):
        result["input_format"] = "hex"
        entries = HEX_DIGESTS.get(len(v))
        if not entries:
            result["note"] = f"{len(v)} hex chars is not a standard digest length"
            return result
        ordered = list(entries)
        if len(v) == 32 and v.isupper():
            # uppercase hex is the NTLM/LM output convention
            ordered.sort(key=lambda e: 0 if e[0] in ("NTLM", "LM") else 1)
        for i, (name, desc) in enumerate(ordered):
            result["candidates"].append(
                {"name": name, "match": "most likely" if i == 0 else "possible", "note": desc}
            )
        return result

    if re.fullmatch(r"[A-Za-z0-9+/]+={0,2}", v) and len(v) % 4 == 0:
        result["input_format"] = "base64"
        result["note"] = "looks like base64 — possibly an encoded digest or binary blob"
        return result

    result["note"] = "unrecognized format (not plain hex, base64, or a known prefix)"
    return result


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("hashes", nargs="*", metavar="HASH", help="hash string(s) to identify")


def run(args: argparse.Namespace) -> int:
    if not args.hashes:
        fail("provide at least one hash (positional argument)")
    results = [identify(h) for h in args.hashes]

    if args.json:
        print(json.dumps(results if len(results) > 1 else results[0], indent=2))
        return 0

    for result in results:
        summary = {
            "input_format": result["input_format"],
            "length": result["length"],
            "most_likely": result["candidates"][0]["name"] if result["candidates"] else None,
        }
        print(render_record(summary))
        if result.get("note"):
            note(result["note"])
        if result["candidates"]:
            print()
            print(render_rows(result["candidates"], columns=["name", "match", "note"]))
        print()
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "hash-id",
        parents=[common_flags()],
        help="identify a hash algorithm from its format",
        description="Identify a hash type from its format (length, charset, prefix).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="hash-id",
        description="Identify a hash type from its format (length, charset, prefix).",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
