#!/usr/bin/env python3
"""Password-based key derivation: PBKDF2 and Argon2id — demos and benchmarks.

Key derivation turns a (weak, human) password into key material by making
the computation deliberately slow, so offline guessing attacks stay
expensive. This tool shows what the parameters do and whether your machine
can afford them:

- PBKDF2-HMAC-SHA256: FIPS-friendly, memory-light; GPU/ASIC friendly too
  (that is the downside). OWASP recommends >= 600,000 iterations.
- Argon2id: memory-hard, the modern default (needs `argon2-cffi`).

Examples:
    gravyard crypto kdf derive --kdf pbkdf2 --iterations 600000
    gravyard crypto kdf derive --kdf argon2id
    gravyard crypto kdf benchmark
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import secrets
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn

KEY_LEN = 32
DEFAULT_ITERATIONS = 600_000
ARGON2_DEFAULTS = {"time_cost": 3, "memory_cost": 65536, "parallelism": 4}  # 64 MiB
TARGET_SECONDS = 0.5  # aim for >= 0.5s per derivation on password storage


def _argon2_raw():
    try:
        from argon2.low_level import Type, hash_secret_raw

        return hash_secret_raw, Type
    except ModuleNotFoundError:
        fail("argon2id needs the 'argon2-cffi' package: pip install argon2-cffi")


def derive(kdf: str, secret: bytes, salt: bytes, iterations: int,
           a_time: int, a_memory: int, a_parallel: int) -> tuple[dict, float]:
    """Return (record fields, duration seconds)."""
    t0 = time.monotonic()
    if kdf == "pbkdf2":
        key = hashlib.pbkdf2_hmac("sha256", secret, salt, iterations, dklen=KEY_LEN)
        fields = {"kdf": "pbkdf2_sha256", "iterations": iterations}
    else:
        hash_secret_raw, Type = _argon2_raw()
        key = hash_secret_raw(
            secret=secret, salt=salt, time_cost=a_time, memory_cost=a_memory,
            parallelism=a_parallel, hash_len=KEY_LEN, type=Type.ID,
        )
        fields = {"kdf": "argon2id", "time_cost": a_time, "memory_kib": a_memory, "parallelism": a_parallel}
    duration = time.monotonic() - t0
    fields.update({"salt_hex": salt.hex(), "key_hex": key.hex(), "duration_s": round(duration, 3)})
    return fields, duration


def _benchmark_pbkdf2(test_iters: int) -> dict:
    salt = b"0" * 16
    t0 = time.monotonic()
    hashlib.pbkdf2_hmac("sha256", b"benchmark", salt, test_iters, dklen=KEY_LEN)
    dt = time.monotonic() - t0
    rate = test_iters / max(dt, 1e-9)
    est = DEFAULT_ITERATIONS / rate
    return {
        "kdf": "pbkdf2_sha256", "test": f"{test_iters} iterations",
        "measured_s": round(dt, 4),
        "recommended": f"{DEFAULT_ITERATIONS} iterations",
        "est_recommended_s": round(est, 3),
        "verdict": "ok" if est >= TARGET_SECONDS else "too fast — raise --iterations",
    }


def _benchmark_argon2() -> dict | None:
    try:
        from argon2.low_level import Type, hash_secret_raw
    except ModuleNotFoundError:
        warn("argon2-cffi not installed — skipping the Argon2 benchmark")
        return None
    t0 = time.monotonic()
    hash_secret_raw(secret=b"benchmark", salt=b"1" * 16, time_cost=1,
                    memory_cost=8192, parallelism=1, hash_len=KEY_LEN, type=Type.ID)
    dt = time.monotonic() - t0
    # rough extrapolation: linear in time_cost and memory_cost
    est = dt * ARGON2_DEFAULTS["time_cost"] * (ARGON2_DEFAULTS["memory_cost"] / 8192)
    p = ARGON2_DEFAULTS
    return {
        "kdf": "argon2id", "test": "t=1, m=8 MiB, p=1",
        "measured_s": round(dt, 4),
        "recommended": f"t={p['time_cost']}, m={p['memory_cost'] // 1024} MiB, p={p['parallelism']}",
        "est_recommended_s": round(est, 3),
        "verdict": "ok" if est >= TARGET_SECONDS else "too fast — raise memory/time",
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", nargs="?", choices=("derive", "benchmark"), default="derive")
    parser.add_argument("--kdf", choices=("pbkdf2", "argon2id"), default="pbkdf2", help="derive only")
    parser.add_argument("--password", help="password to derive from (prefer the prompt)")
    parser.add_argument("--salt", help="salt as hex (default: random 16 bytes)")
    parser.add_argument("--iterations", type=int, default=DEFAULT_ITERATIONS, help="PBKDF2 iterations")
    parser.add_argument("--argon2-time", type=int, default=ARGON2_DEFAULTS["time_cost"])
    parser.add_argument("--argon2-memory", type=int, default=ARGON2_DEFAULTS["memory_cost"], help="KiB")
    parser.add_argument("--argon2-parallelism", type=int, default=ARGON2_DEFAULTS["parallelism"])
    parser.add_argument("--test-iters", type=int, default=2000, help="benchmark: PBKDF2 test iterations")


def run(args: argparse.Namespace) -> int:
    fmt = "json" if args.json else "table"
    if args.action == "benchmark":
        rows = [_benchmark_pbkdf2(args.test_iters)]
        argon2_row = _benchmark_argon2()
        if argon2_row:
            rows.append(argon2_row)
        if args.json:
            print(json.dumps(rows, indent=2))
        else:
            print(render_rows(rows))
            note = (f"aim for >= {TARGET_SECONDS}s per derivation for password storage; "
                    "faster than that means an attacker's guesses are cheap too")
            success(note) if rows[0]["verdict"] == "ok" else warn(note)
        return 0

    if args.password is not None:
        secret = args.password.encode("utf-8")
    else:
        secret = getpass.getpass("Password: ").encode("utf-8")
    if not secret:
        fail("empty password")
    if args.salt:
        try:
            salt = bytes.fromhex(args.salt)
        except ValueError:
            fail(f"--salt is not valid hex: {args.salt!r}")
        if len(salt) < 8:
            fail("--salt should be at least 8 bytes")
    else:
        salt = secrets.token_bytes(16)
    if args.iterations < 1:
        fail("--iterations must be >= 1")

    fields, duration = derive(args.kdf, secret, salt, args.iterations,
                              args.argon2_time, args.argon2_memory, args.argon2_parallelism)
    fields["entropy_bits_of_key"] = 256
    if duration < TARGET_SECONDS and args.kdf == "pbkdf2" and args.iterations < DEFAULT_ITERATIONS:
        warn(f"{duration:.3f}s per derivation is fast — an offline attacker gets guesses cheaply")
    print(render_record(fields, fmt))
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "kdf",
        parents=[common_flags()],
        help="PBKDF2/Argon2id key derivation: derive keys, benchmark parameters",
        description="Password-based key derivation (PBKDF2-HMAC-SHA256, Argon2id) — derive and benchmark.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="kdf",
        description="Password-based key derivation (PBKDF2-HMAC-SHA256, Argon2id) — derive and benchmark.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
