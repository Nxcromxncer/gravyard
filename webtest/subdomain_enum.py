#!/usr/bin/env python3
"""Subdomain enumerator: certificate-transparency logs + DNS guessing.

Two passive-to-light sources:
- crt.sh (certificate transparency): every TLS certificate ever issued for
  the domain is publicly logged — query the index, no packets touch the
  target
- DNS: resolve a candidate list (built-in ~140 common names + --wordlist)
  through your system resolver

Wildcard domains make every candidate resolve — the tool probes with a
random label first and tells you when results are noise.

AUTHORIZED USE: reconnaissance is part of an engagement only when the
domain is in your written scope. CT lookups touch crt.sh, DNS touches your
resolver — never the target's web apps.

Examples:
    gravyard webtest subdomain-enum --domain example.com
    gravyard webtest subdomain-enum --domain example.com --source dns
    gravyard webtest subdomain-enum --domain example.com --wordlist names.txt
"""
from __future__ import annotations

import argparse
import json
import secrets
import socket
import sys
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.logging import get_logger
from core.output import fail, render_rows, success, warn
from webtest import http_client

log = get_logger("gravyard.subdomain-enum")

CT_URL = "https://crt.sh/?q=%25.{domain}&output=json"
RESOLVE_WORKERS = 24

DNS_CANDIDATES = """www www2 www3 mail webmail smtp imap pop pop3 mx ns ns1 ns2 dns resolver gw router
fw vpn portal remote intranet internal private corp sso auth id login oauth signon account accounts
api api2 apis rest graphql ws wss dev development test testing qa uat staging stage preprod prod demo
beta alpha sandbox lab git gitlab github svn jenkins ci cd build artifact registry docker k8s kubernetes
app apps admin administrator panel cpanel whm webdisk dashboard manage manager console adminpanel
blog shop store cart checkout payment pay billing invoice crm erp hr cms content docs wiki help support
status monitor monitoring grafana prometheus kibana elastic elasticsearch sentry sentry analytics
cdn static assets img images image media files file download downloads upload uploads backup backups
old new archive beta db mysql postgres redis cache memcache proxy nginx apache lb loadbalancer
jira confluence wiki2 m mobile wap autoconfig autodiscover mx2 relay mail2 smtp2 ftp sftp ssh
matrix chat slack teams zoom meet video conference ldap ad directory radius dhcp tftp ntp syslog
""".split()


def parse_ct_json(text: str, domain: str) -> set[str]:
    """Extract in-scope names from a crt.sh JSON response — pure, testable."""
    data = json.loads(text)
    names: set[str] = set()
    for entry in data if isinstance(data, list) else []:
        for name in entry.get("name_value", "").split("\n"):
            name = name.strip().lstrip("*.").lower()
            if name and (name == domain or name.endswith("." + domain)):
                names.add(name)
    return names


def ct_names(domain: str, timeout: float) -> set[str]:
    """Names from certificate-transparency logs (crt.sh)."""
    url = CT_URL.format(domain=domain)
    response = http_client.request(url, timeout=timeout, follow=True)
    if response.status != 200:
        raise ConnectionError(f"crt.sh returned HTTP {response.status}")
    return parse_ct_json(response.text, domain)


def resolve(host: str) -> list[str] | None:
    """IPv4/IPv6 addresses for host, or None when it does not resolve."""
    try:
        infos = socket.getaddrinfo(host, None)
    except socket.gaierror:
        return None
    except OSError as exc:
        log.debug("resolve %s: %s", host, exc)
        return None
    return sorted({info[4][0] for info in infos})


def resolve_many(hosts: list[str], workers: int = RESOLVE_WORKERS) -> dict[str, list[str]]:
    results: dict[str, list[str]] = {}
    with ThreadPoolExecutor(max_workers=workers) as pool:
        for host, addresses in zip(hosts, pool.map(resolve, hosts)):
            if addresses:
                results[host] = addresses
    return results


def _detect_wildcard(domain: str) -> bool:
    probe = f"{secrets.token_hex(10)}.{domain}"
    return resolve(probe) is not None


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--domain", required=True, help="base domain (e.g. example.com)")
    parser.add_argument("--source", choices=("all", "ct", "dns"), default="all")
    parser.add_argument("--wordlist", type=Path, help="extra DNS candidate names, one per line")
    parser.add_argument("--timeout", type=float, default=20.0, help="crt.sh request timeout")
    parser.add_argument("--no-wildcard-check", action="store_true", help="skip the wildcard probe")


def run(args: argparse.Namespace) -> int:
    domain = args.domain.lower().strip(".")
    if "/" in domain or "." not in domain:
        fail(f"--domain must be a bare domain like example.com (got {args.domain!r})")

    sources: dict[str, set[str]] = {"ct": set(), "dns": set()}

    if args.source in ("all", "ct"):
        started = time.monotonic()
        try:
            sources["ct"] = ct_names(domain, args.timeout)
            success(f"crt.sh: {len(sources['ct'])} names from certificate transparency "
                    f"({time.monotonic() - started:.1f}s)")
        except (ConnectionError, json.JSONDecodeError, OSError) as exc:
            warn(f"certificate-transparency lookup skipped: {exc}")

    if args.source in ("all", "dns"):
        candidates = set(DNS_CANDIDATES)
        if args.wordlist:
            if not args.wordlist.is_file():
                fail(f"no such wordlist: {args.wordlist}")
            candidates |= {line.strip().lower() for line in
                           args.wordlist.read_text(errors="replace").splitlines() if line.strip()}
        hosts = [f"{c}.{domain}" for c in candidates]
        log.info("resolving %s candidate names...", len(hosts))
        resolved = resolve_many(hosts)
        if not args.no_wildcard_check and _detect_wildcard(domain):
            warn(f"wildcard DNS detected for *.{domain} — every candidate resolves, "
                 "DNS results are noise until filtered")
        sources["dns"] = set(resolved)
        success(f"DNS: {len(sources['dns'])} candidates resolved")

    found = sources["ct"] | sources["dns"]
    rows = []
    for name in sorted(found):
        tags = "+".join(tag for tag in ("ct", "dns") if name in sources[tag])
        rows.append({"subdomain": name, "source": tags})
    print(render_rows(rows, columns=["subdomain", "source"]) if rows else "(no subdomains found)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "subdomain-enum",
        parents=[common_flags()],
        help="discover subdomains via certificate transparency + DNS",
        description="Subdomain discovery: crt.sh certificate-transparency logs and DNS candidate "
        "resolution. Recon only — never sends requests to the target's web apps.",
        epilog="Authorized use only: the domain must be in your engagement scope. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="subdomain-enum",
        description="Subdomain discovery: crt.sh certificate-transparency logs and DNS candidate resolution.",
        epilog="Authorized use only: the domain must be in your engagement scope.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
