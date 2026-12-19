#!/usr/bin/env python3
"""WHOIS lookup — domain registration data via RDAP (no API key needed).

RDAP is the modern, machine-readable WHOIS: this tool follows rdap.org to
the authoritative registry server and maps the response to registrar,
registration/expiration dates, statuses, nameservers and abuse contacts.
If RDAP is unavailable for a TLD, python-whois (optional extra) is used.

Passive: one public registry query.

Examples:
    gravyard crawler whois example.org
    gravyard crawler whois example.org --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success, warn

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore

RDAP_BASE = "https://rdap.org/domain/"


def _vcard_value(entity: dict, key: str) -> str | None:
    """Pull a field out of an RDAP vcardArray."""
    vcard = entity.get("vcardArray")
    if not vcard or len(vcard) < 2:
        return None
    for item in vcard[1]:
        if item and item[0] == key:
            return str(item[3]) if item[3] is not None else None
    return None


def parse_rdap(data: dict) -> dict:
    """Map an RDAP domain object to a flat record — pure, unit-testable."""
    events = {event.get("eventAction"): event.get("eventDate")
              for event in data.get("events") or []}
    record = {
        "domain": (data.get("ldhName") or data.get("unicodeName") or "").lower(),
        "handle": data.get("handle"),
        "status": data.get("status") or [],
        "registration": events.get("registration"),
        "expiration": events.get("expiration"),
        "last_changed": events.get("last changed") or events.get("last update of RDAP database"),
        "nameservers": sorted({ns.get("ldhName", "").lower()
                               for ns in data.get("nameservers") or [] if ns.get("ldhName")}),
        "dnssec": bool((data.get("secureDNS") or {}).get("delegationSigned")),
        "registrar": None,
        "registrar_iana_id": None,
        "abuse_contact": None,
        "registrant": None,
    }
    for entity in data.get("entities") or []:
        roles = entity.get("roles") or []
        if "registrar" in roles:
            record["registrar"] = _vcard_value(entity, "fn") or entity.get("handle")
            for public_id in entity.get("publicIds") or []:
                if public_id.get("type", "").lower().startswith("iana"):
                    record["registrar_iana_id"] = public_id.get("identifier")
            for vcard_item in (entity.get("vcardArray") or [None, []])[1]:
                if vcard_item and vcard_item[0] == "email" and not record["abuse_contact"]:
                    record["abuse_contact"] = str(vcard_item[3])
        if "registrant" in roles and not record["registrant"]:
            record["registrant"] = _vcard_value(entity, "fn") or _vcard_value(entity, "org")
        if "abuse" in roles:
            abuse_email = _vcard_value(entity, "email")
            if abuse_email:
                record["abuse_contact"] = abuse_email
    return {k: v for k, v in record.items() if v not in (None, [], "")}


def rdap_lookup(domain: str, timeout: float = 20.0) -> dict:
    rm = RequestManager(timeout=timeout, max_retries=1)
    try:
        response = rm.get(RDAP_BASE + domain.lower())
    finally:
        rm.close()
    if not response.ok:
        detail = response.error or f"HTTP {response.status}"
        if response.status == 404:
            detail = "no RDAP record (domain may be unregistered, or TLD lacks RDAP)"
        raise ValueError(f"RDAP lookup failed: {detail}")
    try:
        data = response.json()
    except ValueError as exc:
        raise ValueError(f"RDAP response was not JSON: {exc}") from exc
    record = parse_rdap(data)
    record["source"] = "rdap"
    record["rdap_url"] = response.url
    return record


def whois_library_lookup(domain: str) -> dict | None:
    """python-whois fallback (optional extra; TLDs without RDAP)."""
    try:
        import whois  # python-whois, optional
    except ModuleNotFoundError:
        return None
    try:
        data = whois.whois(domain)
    except Exception as exc:
        raise ValueError(f"python-whois lookup failed: {exc}") from exc
    if not data:
        return None

    def first(value):
        if isinstance(value, list):
            return value[0] if value else None
        return value

    return {
        "domain": domain,
        "source": "python-whois",
        "registrar": first(data.get("registrar")),
        "registration": str(first(data.get("creation_date")) or ""),
        "expiration": str(first(data.get("expiration_date")) or ""),
        "last_changed": str(first(data.get("updated_date")) or ""),
        "nameservers": [str(ns).lower() for ns in (data.get("name_servers") or [])],
        "status": [str(s) for s in (data.get("status") or [])][:5],
        "registrant": data.get("name") or data.get("org"),
        "emails": [str(e) for e in (data.get("emails") or []) if e],
    }


def lookup(domain: str, timeout: float = 20.0) -> dict:
    domain = domain.lower().rstrip(".")
    try:
        return rdap_lookup(domain, timeout)
    except ValueError as rdap_error:
        fallback = whois_library_lookup(domain)
        if fallback:
            note(f"RDAP unavailable ({rdap_error}) — used python-whois fallback")
            return fallback
        raise rdap_error


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("domain", help="domain to look up")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    domain = args.domain.lower().rstrip(".")
    try:
        record = lookup(domain, args.timeout)
    except ValueError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        print(render_record(record))
    if record.get("expiration"):
        warn("check expiration against your target's authorization window")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "whois", domain, record)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "whois",
        parents=[common_flags()],
        help="domain registration data via RDAP (python-whois fallback)",
        description="WHOIS lookup — registrar, dates, statuses, nameservers "
                    "and abuse contacts from public registries.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="whois", parents=[common_flags()],
        description="WHOIS/RDAP lookup (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
