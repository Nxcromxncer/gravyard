#!/usr/bin/env python3
"""Local password vault: entries encrypted under a master password.

The vault is a single JSON envelope. Entries live inside AES-256-GCM
ciphertext; the master password is stretched with PBKDF2-HMAC-SHA256
(600,000 iterations by default). The header (version/kdf/iterations/salt)
is bound into the AEAD as additional authenticated data, so swapping KDF
parameters in the file is detected as tampering.

One vault = one file, defaulting to ~/.local/share/gravyard/vault.json
(override with --vault or [crypto] vault_path in gravyard.toml).

There is no recovery: lose the master password, lose the vault.

Examples:
    gravyard crypto vault init
    gravyard crypto vault add --name github --username me@example.com --generate
    gravyard crypto vault list
    gravyard crypto vault get --name github --show
    gravyard crypto vault remove --name github --yes
"""
from __future__ import annotations

import argparse
import datetime
import getpass
import hashlib
import json
import os
import secrets
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.config import get_setting
from core.output import fail, failure, note, render_record, render_rows, success, warn
from crypto.passwords.generator import build_pool, make_password

DEFAULT_ITERATIONS = 600_000
DEFAULT_VAULT = Path.home() / ".local" / "share" / "gravyard" / "vault.json"
AAD_PREFIX = "gravyard-vault"


def _vault_path(args) -> Path:
    if args.vault:
        return Path(args.vault)
    configured = get_setting("crypto", "vault_path")
    return Path(configured) if configured else DEFAULT_VAULT


def _aad(header: dict) -> bytes:
    return (
        f"{AAD_PREFIX}|{header['version']}|{header['kdf']}|"
        f"{header['iterations']}|{header['salt']}"
    ).encode("utf-8")


def _aead():
    try:
        from cryptography.hazmat.primitives.ciphers.aead import AESGCM
    except ModuleNotFoundError:
        fail("the vault needs the 'cryptography' package: pip install 'gravyard[crypto]'")
    return AESGCM


def _master_password(confirm: bool) -> bytes:
    master = getpass.getpass("Master password: ")
    if confirm:
        if getpass.getpass("Confirm master password: ") != master:
            fail("master passwords do not match")
    if not master:
        fail("empty master password")
    return master.encode("utf-8")


def _seal(entries: dict, master: bytes, iterations: int) -> dict:
    salt, nonce = secrets.token_bytes(16), secrets.token_bytes(12)
    header = {
        "version": 1,
        "kdf": "pbkdf2_sha256",
        "iterations": iterations,
        "salt": salt.hex(),
    }
    key = hashlib.pbkdf2_hmac("sha256", master, salt, iterations, dklen=32)
    plaintext = json.dumps({"entries": entries}, ensure_ascii=False).encode("utf-8")
    ciphertext = _aead()(key).encrypt(nonce, plaintext, _aad(header))
    return {**header, "nonce": nonce.hex(), "ciphertext": ciphertext.hex(), "entries_count": len(entries)}


def _open(path: Path) -> tuple[dict, dict, bytes]:
    """Decrypt the vault; return (envelope, entries, master password bytes)."""
    if not path.is_file():
        fail(f"no vault at {path} — create one first: gravyard crypto vault init")
    try:
        envelope = json.loads(path.read_text(encoding="utf-8"))
    except json.JSONDecodeError:
        fail(f"{path} is not a valid vault file")
    for field in ("version", "kdf", "iterations", "salt", "nonce", "ciphertext"):
        if field not in envelope:
            fail(f"vault file missing field: {field}")
    master = _master_password(confirm=False)
    key = hashlib.pbkdf2_hmac("sha256", master, bytes.fromhex(envelope["salt"]),
                              envelope["iterations"], dklen=32)
    from cryptography.exceptions import InvalidTag

    try:
        plaintext = _aead()(key).decrypt(
            bytes.fromhex(envelope["nonce"]),
            bytes.fromhex(envelope["ciphertext"]),
            _aad(envelope),
        )
    except InvalidTag:
        failure("wrong master password, or the vault was modified/corrupted")
        raise SystemExit(1)
    return envelope, json.loads(plaintext)["entries"], master


def _write(path: Path, envelope: dict) -> None:
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(envelope, indent=2), encoding="utf-8")
    os.chmod(path, 0o600)


def _timestamp() -> str:
    return datetime.datetime.now().isoformat(timespec="seconds")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("init", "add", "get", "list", "remove"))
    parser.add_argument("--vault", type=Path, help="vault file (default: ~/.local/share/gravyard/vault.json)")
    parser.add_argument("--name", help="entry name (e.g. github)")
    parser.add_argument("--username", help="username/email for the entry")
    parser.add_argument("--url", help="optional URL")
    parser.add_argument("--notes", help="optional notes")
    parser.add_argument("--password", help="entry password (prefer --generate or a prompt)")
    parser.add_argument("--generate", action="store_true", help="generate a strong entry password")
    parser.add_argument("--length", type=int, default=20, help="length for --generate (default 20)")
    parser.add_argument("--show", action="store_true", help="get: reveal the password (masked by default)")
    parser.add_argument("--yes", action="store_true", help="remove: skip the confirmation")
    parser.add_argument("--force", action="store_true", help="init: overwrite an existing vault")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help="PBKDF2 iterations for init/add")


def run(args: argparse.Namespace) -> int:
    path = _vault_path(args)
    fmt = "json" if args.json else "table"

    if args.action == "init":
        if path.exists() and not args.force:
            fail(f"{path} already exists (use --force to overwrite)")
        master = _master_password(confirm=True)
        envelope = _seal({}, master, args.iterations)
        _write(path, envelope)
        success(f"new vault at {path} (mode 600) — there is no recovery if you forget the master password")
        return 0

    if args.action == "list":
        _, entries, _ = _open(path)
        rows = [
            {"name": name, "username": item.get("username", ""), "modified": item.get("modified", "")}
            for name, item in sorted(entries.items())
        ]
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            print(render_rows(rows) if rows else "(vault is empty)")
        return 0

    if args.action == "add":
        if not args.name:
            fail("add needs --name")
        _, entries, master = _open(path)
        if args.name in entries:
            fail(f"entry {args.name!r} exists — remove it first or pick another name")
        if args.generate:
            groups, combined = build_pool(True, True, True, True, False, "!@#$%^&*()-_=+")
            password = make_password(groups, combined, args.length)
            note_generated = password  # show once when generated
        elif args.password is not None:
            password = args.password
            warn("password given on the command line — it may land in shell history")
            note_generated = None
        else:
            password = getpass.getpass(f"Password for {args.name!r}: ")
            if getpass.getpass("Confirm: ") != password:
                fail("passwords do not match")
            note_generated = None
        if not password:
            fail("empty password")
        now = _timestamp()
        entries[args.name] = {
            "username": args.username or "",
            "url": args.url or "",
            "password": password,
            "notes": args.notes or "",
            "created": now,
            "modified": now,
        }
        _write(path, _seal(entries, master, args.iterations))
        success(f"saved entry {args.name!r} ({len(entries)} entries)")
        if note_generated:
            print(render_record({"name": args.name, "generated_password": note_generated,
                                 "note": "shown once — store it now"}, fmt))
        return 0

    if args.action == "get":
        if not args.name:
            fail("get needs --name")
        _, entries, _ = _open(path)
        if args.name not in entries:
            fail(f"no entry named {args.name!r}")
        item = dict(entries[args.name])
        shown = item["password"]
        if not args.show:
            item["password"] = "******** (use --show to reveal)"
        record = {"name": args.name, **item}
        print(render_record(record, fmt))
        return 0

    if args.action == "remove":
        if not args.name:
            fail("remove needs --name")
        _, entries, master = _open(path)
        if args.name not in entries:
            fail(f"no entry named {args.name!r}")
        if not args.yes:
            answer = input(f"remove entry {args.name!r}? [y/N] ").strip().lower()
            if answer not in ("y", "yes"):
                note("aborted")
                return 0
        del entries[args.name]
        _write(path, _seal(entries, master, args.iterations))
        success(f"removed {args.name!r} ({len(entries)} entries left)")
        return 0

    fail(f"unknown action {args.action!r}")  # unreachable


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "vault",
        parents=[common_flags()],
        help="encrypted local password vault (master-password protected)",
        description="Local password vault: AES-256-GCM entries under a PBKDF2-stretched master password.",
        epilog="No recovery: lose the master password, lose the vault. The vault file is one JSON envelope — "
        "back it up like a key file.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vault",
        description="Local password vault: AES-256-GCM entries under a PBKDF2-stretched master password.",
        epilog="No recovery: lose the master password, lose the vault.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
