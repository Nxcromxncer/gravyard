#!/usr/bin/env python3
"""Evaluate password strength: entropy, patterns, breach databases.

Checks, in order of importance:
1. breach databases — Have I Been Pwned's range API via k-anonymity: only a
   5-character SHA-1 prefix ever leaves the machine, never the password
2. common-password lists — built-in top list + optional --wordlist file
3. patterns — sequential runs (abc/123), repeats, embedded common passwords
4. entropy — length x log2(charset pool), with crack-time estimates for
   online (throttled/unthrottled) and offline (slow hash / GPU) attackers

Exit code: 0 = acceptable, 1 = weak (score <= 1, or found in breach data) —
handy for scripting.

Examples:
    gravyard crypto passcheck            # prompts without echo (recommended)
    gravyard crypto passcheck --hibp
    echo 'S3cret!pass' | gravyard crypto passcheck --stdin --json
"""
from __future__ import annotations

import argparse
import getpass
import hashlib
import json
import math
import sys
import urllib.request
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, failure, note, render_record, render_rows, success, warn

# Classic most-common passwords (truncated list; extend via --wordlist)
COMMON_PASSWORDS = frozenset("""\
1234 12345 123456 1234567 12345678 123456789 1234567890 123123 123321 112233 111111 121212 123qwe
password password1 password123 passw0rd passwd pa55word p@ssword abc123 qwerty qwerty123 qwertyuiop
azerty letmein welcome admin administrator login guest master monkey dragon liontiger superman
batman spiderman starwars hello freedom whatever trustno1 iloveyou sunshine butterflies purple
princess princess1 football baseball basketball hockey soccer shadow michael jessica jennifer
charlie thomas robert access flower hello123 test test123 root toor changeme secret summer winter
qazwsx 1q2w3e4r 1qaz2wsx zaq12wsx iloveu pokemon minecraft fortnite facebook youtube google samsung
liverpool chelsea arsenal realmadrid barcelona michael1 ashley banana cookie pepper tiger
""".split())

HIBP_RANGE_URL = "https://api.pwnedpasswords.com/range/{prefix}"

# (label, guesses per second, note)
SCENARIOS = (
    ("online, throttled", 100 / 3600, "rate-limited login endpoint"),
    ("online, unthrottled", 10.0, "no lockout, parallel requests"),
    ("offline, slow hash", 10_000.0, "argon2/bcrypt on a strong server"),
    ("offline, fast hash", 10_000_000_000.0, "unsalted MD5/SHA-1 on GPU rigs"),
)


def hibp_prefix_suffix(password: str) -> tuple[str, str]:
    sha1 = hashlib.sha1(password.encode("utf-8")).hexdigest().upper()
    return sha1[:5], sha1[5:]


def parse_hibp_response(body: str, suffix: str) -> int:
    """Count matches for our suffix in a Pwned Passwords range response."""
    for line in body.splitlines():
        head, _, count = line.strip().partition(":")
        if head.strip() == suffix:
            return int(count.strip())
    return 0


def hibp_count(password: str) -> int:
    prefix, suffix = hibp_prefix_suffix(password)
    request = urllib.request.Request(
        HIBP_RANGE_URL.format(prefix=prefix),
        headers={"User-Agent": "gravyard-passcheck"},
    )
    with urllib.request.urlopen(request, timeout=10) as resp:
        return parse_hibp_response(resp.read().decode("utf-8", errors="replace"), suffix)


def charset_pool(password: str) -> int:
    pool = 0
    if any("a" <= c <= "z" for c in password):
        pool += 26
    if any("A" <= c <= "Z" for c in password):
        pool += 26
    if any(c.isdigit() and c.isascii() for c in password):
        pool += 10
    if any(not c.isalnum() for c in password):
        pool += 33  # printable ASCII symbols incl. space
    if any(ord(c) > 127 for c in password):
        pool += 100  # non-ASCII — coarse bonus
    return pool


def find_patterns(password: str) -> list[str]:
    problems: list[str] = []
    low = password.lower()
    if len(password) >= 3 and len(set(password)) == 1:
        problems.append("all characters identical")
    for i in range(len(low) - 2):
        a, b, c = ord(low[i]), ord(low[i + 1]), ord(low[i + 2])
        if b == a + 1 and c == a + 2 and chr(a).isalnum():
            problems.append(f"sequential run {low[i:i + 3]!r} (position {i + 1})")
            break
    for i in range(len(low) - 2):
        a, b, c = ord(low[i]), ord(low[i + 1]), ord(low[i + 2])
        if b == a - 1 and c == a - 2 and chr(a).isalnum():
            problems.append(f"reverse sequence {low[i:i + 3]!r} (position {i + 1})")
            break
    for i in range(len(low) - 2):
        if low[i] == low[i + 1] == low[i + 2]:
            problems.append(f"repeated character {low[i]!r} x3")
            break
    for word in COMMON_PASSWORDS:
        if word in low and word != low:
            problems.append(f"contains common password {word!r}")
    return problems


def common_match(password: str, extra: list[str]) -> list[str]:
    low = password.lower()
    hits = [w for w in COMMON_PASSWORDS if w == low]
    for line in extra:
        if line.strip().lower() == low:
            hits.append(line.strip())
    return hits


def score_for(entropy_bits: float, common: bool, pwned: bool, patterns: list[str]) -> int:
    if pwned:
        return 0
    if common:
        return 1
    if entropy_bits >= 100:
        base = 4
    elif entropy_bits >= 75:
        base = 3
    elif entropy_bits >= 50:
        base = 2
    elif entropy_bits >= 28:
        base = 1
    else:
        base = 0
    if patterns and base > 1:
        base -= 1
    return base


VERDICTS = {0: "very weak", 1: "weak", 2: "fair", 3: "strong", 4: "excellent"}


def humanize_duration(seconds: float) -> str:
    if seconds < 1:
        return "instantly"
    if seconds < 60:
        return f"{seconds:.0f} seconds"
    if seconds < 3600:
        return f"{seconds / 60:.0f} minutes"
    if seconds < 86400:
        return f"{seconds / 3600:.1f} hours"
    if seconds < 86400 * 365.25:
        return f"{seconds / 86400:.1f} days"
    years = seconds / (86400 * 365.25)
    if years >= 1e12:
        return f"{years:.1e} years"
    if years >= 1000:
        return f"{years:,.0f} years"
    return f"{years:.1f} years"


def _read_password(args) -> str:
    if args.stdin:
        return sys.stdin.readline().rstrip("\r\n")
    if args.password is not None:
        warn("password given on the command line — it may land in shell history")
        return args.password
    return getpass.getpass("Password to check: ")


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--password", help="password to check (prefer the prompt or --stdin)")
    parser.add_argument("--stdin", action="store_true", help="read the password from the first stdin line")
    parser.add_argument("--hibp", action="store_true", help="check haveibeenpwned.com (k-anonymity: only a 5-char SHA-1 prefix is sent)")
    parser.add_argument("--wordlist", type=Path, help="extra common-password list, one per line")


def run(args: argparse.Namespace) -> int:
    password = _read_password(args)
    if not password:
        fail("empty password")
    extra = args.wordlist.read_text(encoding="utf-8", errors="replace").splitlines() if args.wordlist else []

    pool = charset_pool(password)
    entropy = len(password) * math.log2(pool) if pool else 0.0
    common = common_match(password, extra)
    patterns = find_patterns(password)

    pwned: int | None = None
    if args.hibp:
        try:
            pwned = hibp_count(password)
        except OSError as exc:
            warn(f"HIBP check skipped (network error: {exc})")

    score = score_for(entropy, bool(common), bool(pwned), patterns)
    guesses = max(2 ** entropy / 2, 1.0)
    crack_rows = [
        {
            "scenario": name,
            "rate": f"{rate:,.0f}/s" if rate >= 1 else f"{rate:.2f}/s",
            "crack_time": humanize_duration(guesses / rate),
        }
        for name, rate, _ in SCENARIOS
    ]

    record = {
        "length": len(password),
        "charset_pool": pool,
        "entropy_bits": round(entropy, 1),
        "common_password": common[0] if common else None,
        "patterns": patterns,
        "hibp_breaches": pwned if pwned is not None else "not checked",
        "score": score,
        "verdict": VERDICTS[score],
    }
    if args.json:
        print(json.dumps({**record, "crack_times": crack_rows}, indent=2))
    else:
        print(render_record(record))
        print()
        print(render_rows(crack_rows))
        if common:
            failure(f"this is a well-known password ({common[0]!r} lists) — never use it")
        if pwned:
            failure(f"seen {pwned:,} times in public breach data (HIBP) — never use it")
        if patterns:
            for problem in patterns:
                warn(f"pattern: {problem}")
        if score >= 3 and not common:
            success(f"verdict: {VERDICTS[score]}")
    return 1 if score <= 1 else 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "passcheck",
        parents=[common_flags()],
        help="password strength: entropy, patterns, common lists, HIBP",
        description="Evaluate password strength and estimate crack times across attacker scenarios.",
        epilog="Privacy: --hibp uses k-anonymity — only a 5-char SHA-1 prefix is sent, never the password. "
        "Exit code 1 marks weak passwords for scripting.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="passcheck",
        description="Evaluate password strength and estimate crack times across attacker scenarios.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
