#!/usr/bin/env python3
"""Vulnerability mapper: map fingerprinted versions to known CVEs.

Takes technology+version pairs — from `gravyard webtest fingerprint --json`
or `--tech "nginx 1.14.0"` — and matches them against an OFFLINE
MINI-DATABASE of well-known web-stack CVEs. It exists to teach the
version → exposure mapping; it is deliberately NOT exhaustive — always
cross-check NVD/OSV before reporting anything.

Matching is range-based (e.g. nginx >= 1.17.0 and < 1.17.3) with plain
version-tuple comparison. Products without a version are skipped with a
note.

Examples:
    gravyard webtest vuln-map --tech "nginx 1.14.0" --tech "PHP 7.2.34"
    gravyard webtest fingerprint --url http://localhost:8080 --json > fp.json
    gravyard webtest vuln-map --input fp.json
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
from core.output import fail, note, render_record, render_rows, success, warn

# Offline mini-database: product, CVE, affected ranges (OR-ed rules of
# AND-ed "<op><version>" tokens), severity, fix version, one-line summary.
# Curriculum-sized on purpose — not a vulnerability feed.
ALIASES = {
    "apache": "httpd", "httpd": "httpd", "apache-httpd": "httpd",
    "nginx": "nginx", "php": "php", "wordpress": "wordpress", "drupal": "drupal",
    "tomcat": "tomcat", "apache-tomcat": "tomcat", "struts": "struts", "struts2": "struts",
    "openssl": "openssl", "log4j": "log4j", "log4j2": "log4j", "jquery": "jquery",
}

CVE_DB = (
    {"product": "nginx", "cve": "CVE-2019-9511..9516", "severity": "high",
     "fixed_in": "1.16.1 / 1.17.3", "rules": [["<1.16.1"], [">=1.17.0", "<1.17.3"]],
     "summary": "HTTP/2 Data Dribble / Reset Ping flood DoS set"},
    {"product": "nginx", "cve": "CVE-2021-23017", "severity": "high",
     "fixed_in": "1.21.0 / 1.20.1", "rules": [["<1.20.1"], [">=1.20.1", "<1.21.0"]],
     "summary": "DNS resolver off-by-one — potential code execution"},
    {"product": "httpd", "cve": "CVE-2021-41773", "severity": "critical",
     "fixed_in": "2.4.51", "rules": [[">=2.4.49", "<2.4.50"]],
     "summary": "Path traversal + RCE with mod_cgi enabled"},
    {"product": "httpd", "cve": "CVE-2021-42013", "severity": "critical",
     "fixed_in": "2.4.51", "rules": [[">=2.4.49", "<=2.4.50"]],
     "summary": "Incomplete fix of CVE-2021-41773 — traversal/RCE again"},
    {"product": "httpd", "cve": "CVE-2019-0211", "severity": "high",
     "fixed_in": "2.4.39", "rules": [[">=2.4.0", "<2.4.39"]],
     "summary": "Local privilege escalation via scoreboard corruption"},
    {"product": "php", "cve": "CVE-2019-11043", "severity": "critical",
     "fixed_in": "7.1.33 / 7.2.24 / 7.3.11",
     "rules": [[">=7.1.0", "<7.1.33"], [">=7.2.0", "<7.2.24"], [">=7.3.0", "<7.3.11"]],
     "summary": "PHP-FPM buffer underflow — RCE on nginx setups"},
    {"product": "wordpress", "cve": "CVE-2022-21661", "severity": "high",
     "fixed_in": "5.8.3", "rules": [["<5.8.3"]],
     "summary": "WP_Query SQL injection via plugin/theme misuse"},
    {"product": "drupal", "cve": "CVE-2018-7600", "severity": "critical",
     "fixed_in": "7.58 / 8.5.1", "rules": [[">=7.0.0", "<7.58"], [">=8.0.0", "<8.5.1"]],
     "summary": "Drupalgeddon2 — unauthenticated remote code execution"},
    {"product": "tomcat", "cve": "CVE-2017-12617", "severity": "critical",
     "fixed_in": "7.0.82 / 8.0.47 / 8.5.23 / 9.0.1",
     "rules": [["<7.0.82"], [">=8.0.0", "<8.0.47"], [">=8.5.0", "<8.5.23"], [">=9.0.0", "<9.0.1"]],
     "summary": "JSP upload via PUT when write-enabled"},
    {"product": "struts", "cve": "CVE-2017-5638", "severity": "critical",
     "fixed_in": "2.3.32 / 2.5.10.1",
     "rules": [[">=2.3.5", "<2.3.32"], [">=2.5.0", "<2.5.10.1"]],
     "summary": "Jakarta multipart parser RCE (Equifax breach)"},
    {"product": "openssl", "cve": "CVE-2014-0160", "severity": "high",
     "fixed_in": "1.0.1g", "rules": [[">=1.0.1", "<=1.0.1f"]],
     "summary": "Heartbleed — memory disclosure over TLS heartbeat"},
    {"product": "log4j", "cve": "CVE-2021-44228", "severity": "critical",
     "fixed_in": "2.15.0 (2.12.2 LTS)", "rules": [[">=2.0.0", "<2.15.0"]],
     "summary": "Log4Shell — JNDI lookup remote code execution"},
    {"product": "jquery", "cve": "CVE-2020-11023", "severity": "medium",
     "fixed_in": "3.5.1", "rules": [["<3.5.1"]],
     "summary": "XSS via <option> passed to DOM manipulation methods"},
)


def version_tuple(version: str) -> tuple:
    return tuple(int(part) for part in re.findall(r"\d+", version)[:4])


def _compare(a: tuple, b: tuple) -> int:
    width = max(len(a), len(b))
    a = a + (0,) * (width - len(a))
    b = b + (0,) * (width - len(b))
    return (a > b) - (a < b)


def satisfies(version: tuple, token: str) -> bool:
    """One rule token like '<1.16.1' or '>=2.4.49' — pure, testable."""
    match = re.match(r"^(<=|>=|==|<|>)\s*v?(\d[\w.]*)$", token.strip().lower())
    if not match:
        raise ValueError(f"bad range token: {token!r}")
    operator, bound = match.group(1), version_tuple(match.group(2))
    cmp = _compare(version, bound)
    return {"<": cmp < 0, "<=": cmp <= 0, "==": cmp == 0,
            ">": cmp > 0, ">=": cmp >= 0}[operator]


def version_in_range(version: str, rules: list[list[str]]) -> bool:
    """Any rule fully satisfied (OR between rules, AND within) — pure, testable."""
    v = version_tuple(version)
    return any(all(satisfies(v, token) for token in rule) for rule in rules)


def parse_tech_string(tech: str) -> tuple[str, str | None]:
    """'nginx 1.14.0' -> ('nginx', '1.14.0'); 'jQuery' -> ('jquery', None)."""
    match = re.match(r"^(?P<product>[\w. -]+?)\s*v?(?P<version>\d[\w.\-]*)$", tech.strip())
    if not match:
        return tech.strip().lower(), None
    return match.group("product").strip().lower(), match.group("version")


def map_vulnerabilities(technologies: list[str]) -> tuple[list[dict], list[str]]:
    """Match every technology against the DB — pure, testable.

    Returns (finding rows, skipped notes).
    """
    rows: list[dict] = []
    notes: list[str] = []
    for tech in technologies:
        product, version = parse_tech_string(tech)
        canonical = ALIASES.get(product, product)
        if version is None:
            notes.append(f"{tech!r}: no version known — cannot map (find the version first)")
            continue
        matched = False
        for entry in CVE_DB:
            if entry["product"] != canonical:
                continue
            if version_in_range(version, entry["rules"]):
                matched = True
                rows.append({"product": f"{canonical} {version}", "cve": entry["cve"],
                             "severity": entry["severity"], "fixed_in": entry["fixed_in"],
                             "summary": entry["summary"]})
        if not matched and any(e["product"] == canonical for e in CVE_DB):
            notes.append(f"{canonical} {version}: no known CVE in the mini-database "
                         "(patched or not tracked here)")
        if not any(e["product"] == canonical for e in CVE_DB):
            notes.append(f"{canonical}: not in the mini-database")
    return rows, notes


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--tech", action="append", default=None, metavar="\"PRODUCT VERSION\"",
                        help='technology string, repeatable (e.g. --tech "nginx 1.14.0")')
    parser.add_argument("--input", type=Path,
                        help="fingerprint --json output file to read technologies from")


def run(args: argparse.Namespace) -> int:
    technologies: list[str] = []
    if args.input:
        if not args.input.is_file():
            fail(f"no such file: {args.input}")
        try:
            payload = json.loads(args.input.read_text(encoding="utf-8"))
        except json.JSONDecodeError as exc:
            fail(f"{args.input} is not valid JSON: {exc}")
        technologies = [t for t in payload.get("technologies", []) if t]
    technologies += [t for t in (args.tech or []) if t]
    if not technologies:
        fail('provide --tech "product version" (repeatable) or --input fingerprint.json')

    rows, notes = map_vulnerabilities(technologies)
    summary = {"technologies": len(technologies), "matches": len(rows),
               "database": f"{len(CVE_DB)} offline entries (curriculum-sized, not exhaustive)"}
    if args.json:
        print(json.dumps({**summary, "matches": rows, "notes": notes}, indent=2))
    else:
        print(render_record(summary))
        if rows:
            print()
            print(render_rows(rows, columns=["severity", "product", "cve", "fixed_in", "summary"]))
    for entry in notes:
        note(entry)
    if rows:
        warn(f"{len(rows)} CVE match(es) — verify applicability against NVD/OSV and your "
             "actual configuration before reporting")
        return 1
    success("no CVE matches in the offline mini-database")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "vuln-map",
        parents=[common_flags()],
        help="map fingerprinted versions to known CVEs (offline mini-database)",
        description="Version → CVE mapping against a small offline database of well-known "
        "web-stack vulnerabilities. Educational — cross-check NVD/OSV.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="vuln-map",
        description="Version → CVE mapping against a small offline database of well-known "
        "web-stack vulnerabilities. Educational — cross-check NVD/OSV.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
