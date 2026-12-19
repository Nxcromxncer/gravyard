#!/usr/bin/env python3
"""Certificate Transparency explorer — subdomains from public CT logs.

Queries crt.sh (the public CT log search) for every certificate that names
the target domain or one of its subdomains. CT logs are public records of
TLS certificate issuance — a domain owner already publishes this data.

Passive: one-two HTTP GETs against crt.sh (which can be slow; be patient).

Examples:
    gravyard crawler ct example.org
    gravyard crawler ct example.org --limit 100 --json
"""
from __future__ import annotations

import argparse
import json
import sys
import time
from datetime import datetime, timezone
from pathlib import Path
from urllib.parse import quote

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

CRTSH_URL = "https://crt.sh/?q={}&output=json"
EXPIRY_SOON_DAYS = 30


def _parse_names(cert: dict) -> list[str]:
    names = set()
    for field in ("common_name", "name_value"):
        value = cert.get(field) or ""
        for name in str(value).split("\n"):
            name = name.strip().lower().lstrip("*.").rstrip(".")
            if name and "/" not in name and "@" not in name:
                names.add(name)
    return sorted(names)


def _not_after(cert: dict) -> str:
    return str(cert.get("not_after") or "")


def query_crtsh(domain: str, timeout: float = 60.0) -> list[dict]:
    """Fetch CT log entries for domain + wildcards; raises ValueError."""
    domain = domain.lower().rstrip(".")
    rm = RequestManager(timeout=timeout, max_retries=0, delay=1.0)
    seen, merged = set(), []
    for pattern in (domain, f"%.{domain}"):
        try:
            response = rm.get(CRTSH_URL.format(quote(pattern, safe="%.")))
        finally:
            pass
        if not response.ok:
            continue
        try:
            entries = response.json()
        except ValueError:
            continue
        if not isinstance(entries, list):
            continue
        for entry in entries:
            cert_id = entry.get("id") or entry.get("entry_timestamp")
            if cert_id in seen:
                continue
            seen.add(cert_id)
            merged.append(entry)
    rm.close()
    if not merged:
        raise ValueError("crt.sh returned no data (slow, down, or unknown domain)")
    return merged


def summarize(domain: str, certs: list[dict]) -> dict:
    subdomains: set[str] = set()
    issuers: dict[str, int] = {}
    expiring, expired = [], []
    now = time.time()
    for cert in certs:
        for name in _parse_names(cert):
            if name == domain or name.endswith(f".{domain}"):
                if name != domain:
                    subdomains.add(name)
        issuer = str(cert.get("issuer_name") or "unknown")
        issuers[issuer] = issuers.get(issuer, 0) + 1
        try:
            expiry = datetime.strptime(_not_after(cert)[:10], "%Y-%m-%d")
            age = expiry.replace(tzinfo=timezone.utc).timestamp() - now
            if age < 0:
                expired.append(name or domain)
            elif age < EXPIRY_SOON_DAYS * 86400:
                expiring.append(name or domain)
        except ValueError:
            pass
    return {
        "cert_count": len(certs),
        "subdomain_count": len(subdomains),
        "subdomains": sorted(subdomains),
        "issuers": dict(sorted(issuers.items(), key=lambda kv: -kv[1])),
        "expiring_soon": sorted(set(expiring)),
        "expired_seen": len(set(expired)),
    }


def lookup(domain: str, timeout: float = 60.0) -> dict:
    certs = query_crtsh(domain, timeout)
    summary = summarize(domain, certs)
    recent = sorted(certs, key=_not_after, reverse=True)
    return {
        "domain": domain.lower().rstrip("."),
        "source": "crt.sh (certificate transparency logs)",
        **summary,
        "certificates": [{
            "names": _parse_names(cert)[:8],
            "issuer": str(cert.get("issuer_name") or "")[:80],
            "not_before": cert.get("not_before", ""),
            "not_after": cert.get("not_after", ""),
        } for cert in recent[:200]],
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("domain", help="domain to search CT logs for")
    parser.add_argument("--limit", type=int, default=50,
                        help="certificates shown in table output (default 50)")
    parser.add_argument("--timeout", type=float, default=60.0,
                        help="crt.sh can be slow (default 60s)")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    domain = args.domain.lower().rstrip(".")
    note("querying crt.sh — this can take a while...")
    try:
        results = lookup(domain, args.timeout)
    except ValueError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in (
            "cert_count", "subdomain_count", "issuers", "expiring_soon",
            "expired_seen")}))
        if results["subdomains"]:
            print()
            rows = [{"subdomain": s} for s in results["subdomains"][:args.limit]]
            print(render_rows(rows))
            if results["subdomain_count"] > args.limit:
                note(f"... {results['subdomain_count'] - args.limit} more — use --json")
        if results["expiring_soon"]:
            warn(f"certificates expiring within {EXPIRY_SOON_DAYS}d: "
                 f"{', '.join(results['expiring_soon'][:5])}")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "ct", domain, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "ct",
        parents=[common_flags()],
        help="subdomains and issuers from public Certificate Transparency logs",
        description="Certificate Transparency explorer — crt.sh log search: "
                    "subdomains, issuers, expiring certificates.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ct", parents=[common_flags()],
        description="Certificate Transparency explorer (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
