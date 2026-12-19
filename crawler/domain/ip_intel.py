#!/usr/bin/env python3
"""IP intelligence — ownership, ASN, geolocation and reverse DNS.

Accepts an IP or a domain (resolved first). Combines three public,
keyless sources:
- ip-api.com free endpoint (geolocation, ISP/org, ASN, hosting/proxy flags)
  — note: the free tier is plain HTTP
- RDAP (rdap.org) for the network object: who runs the netblock
- reverse DNS (PTR) for the host's own name

Passive: public lookups only.

Examples:
    gravyard crawler ip 93.184.216.34
    gravyard crawler ip example.org --json
"""
from __future__ import annotations

import argparse
import ipaddress
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success, warn

from crawler.core.request_manager import RequestManager
from crawler.core.storage import ResultStore
from crawler.domain.dns_intel import resolve_host, reverse_dns

IPAPI_URL = "http://ip-api.com/json/{ip}?fields=status,message,country,countryCode,region,regionName,city,zip,lat,lon,timezone,isp,org,as,asname,reverse,mobile,proxy,hosting,query"
RDAP_URL = "https://rdap.org/ip/"


def is_ip(value: str) -> bool:
    try:
        ipaddress.ip_address(value)
        return True
    except ValueError:
        return False


def normalize_ip(value: str) -> str:
    """IP literal → itself; domain → first resolved address (raises ValueError)."""
    value = value.strip().rstrip(".")
    if is_ip(value):
        return value
    addresses = resolve_host(value)
    if not addresses:
        raise ValueError(f"cannot resolve {value}")
    return next((a for a in addresses if ":" not in a), addresses[0])


def ipapi_lookup(ip: str, timeout: float = 15.0) -> dict:
    rm = RequestManager(timeout=timeout, max_retries=0)
    try:
        response = rm.get(IPAPI_URL.format(ip=ip))
    finally:
        rm.close()
    if not response.ok:
        raise ValueError(f"ip-api failed: {response.error or response.status}")
    data = response.json()
    if data.get("status") != "success":
        raise ValueError(f"ip-api error: {data.get('message') or 'unknown'}")
    return {k: v for k, v in data.items() if k not in ("status",) and v not in ("", None)}


def rdap_lookup(ip: str, timeout: float = 20.0) -> dict | None:
    rm = RequestManager(timeout=timeout, max_retries=0)
    try:
        response = rm.get(RDAP_URL + ip)
    finally:
        rm.close()
    if not response.ok:
        return None
    try:
        data = response.json()
    except ValueError:
        return None
    network = {
        "handle": data.get("handle"),
        "name": data.get("name"),
        "type": data.get("type"),
        "country": data.get("country"),
        "start_address": data.get("startAddress"),
        "end_address": data.get("endAddress"),
    }
    for entity in data.get("entities") or []:
        if "registrant" in (entity.get("roles") or []):
            vcard = entity.get("vcardArray") or [None, []]
            for item in vcard[1]:
                if item and item[0] in ("fn", "org"):
                    network.setdefault("registrant", str(item[3]))
    return {k: v for k, v in network.items() if v}


def lookup(target: str, timeout: float = 20.0) -> dict:
    target = target.lower().rstrip(".")
    ip = normalize_ip(target)
    geo = ipapi_lookup(ip, timeout)
    network = rdap_lookup(ip, timeout)
    ptr = geo.get("reverse") or reverse_dns(ip)
    return {
        "target": target,
        "ip": ip,
        "geo_ip": geo,
        "network_rdap": network or {"note": "no RDAP record"},
        "reverse_dns": ptr,
        "sources": ["ip-api.com (http, free tier)", "rdap.org", "PTR"],
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", help="IP address or domain")
    parser.add_argument("--timeout", type=float, default=20.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    try:
        results = lookup(args.target, args.timeout)
    except ValueError as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        geo = results["geo_ip"]
        print(render_record({
            "target": results["target"],
            "ip": results["ip"],
            "org": geo.get("org") or geo.get("isp"),
            "asn": geo.get("as"),
            "location": ", ".join(filter(None, (
                geo.get("city"), geo.get("regionName"), geo.get("country")))),
            "hosting": geo.get("hosting"), "proxy_or_vpn": geo.get("proxy"),
            "reverse_dns": results["reverse_dns"],
            "rdap_network": (results["network_rdap"] or {}).get("name"),
            "registrant": (results["network_rdap"] or {}).get("registrant"),
        }))
    if geo_flagged := results["geo_ip"].get("hosting"):
        note("flagged as hosting/datacenter by ip-api")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "ip", results["ip"], results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "ip",
        parents=[common_flags()],
        help="IP ownership, ASN, geolocation and reverse DNS",
        description="IP intelligence — who owns the netblock, where it sits, "
                    "hosting/proxy flags, PTR. Accepts a domain too.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ip", parents=[common_flags()],
        description="IP intelligence (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
