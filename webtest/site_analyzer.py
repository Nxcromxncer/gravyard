#!/usr/bin/env python3
"""Site analyzer: one pass over a target, one consolidated security report.

Runs the passive audit battery (fingerprint, headers, cookies, security.txt,
robots, CORS, clickjacking, cache, content-type) against a base URL by
reusing each tool's analysis functions directly — roughly ten requests total,
all bounded — and renders a single self-contained HTML report (plus --json).

This is a summary, not a substitute for the individual tools: run the active
tools (dirbrute, sqli, xss, ...) separately against your lab and attach their
findings to your engagement notes.

AUTHORIZED USE: targets in your scope. Roughly ten GET/OPTIONS requests.

Examples:
    gravyard webtest site --url http://localhost:8080 --out report.html
    gravyard webtest site --url https://in-scope.example --json
"""
from __future__ import annotations

import argparse
import html as html_module
import json
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success, warn
from webtest import http_client
from webtest import cache_analyzer, clickjacking_tester, content_type_analyzer, \
    cookie_analyzer, cors_tester, fingerprint, header_auditor, robots_analyzer, \
    security_txt

SEVERITY_ORDER = ("high", "medium", "low", "info", "ok")
_BADGE = {"high": "#c0392b", "medium": "#d68910", "low": "#2874a6",
          "info": "#7f8c8d", "ok": "#1e8449"}


def _add(check: str, severity: str, title: str, detail: str) -> dict:
    return {"check": check, "severity": severity, "title": title, "detail": detail}


def collect(base: str, insecure: bool, timeout: float) -> tuple[list[dict], dict]:
    """Run every passive audit; returns (findings, meta) — testable."""
    findings: list[dict] = []
    try:
        main = http_client.request(base, timeout=timeout, insecure=insecure, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    is_https = main.url.lower().startswith("https")
    meta: dict = {"url": main.url, "status": main.status}

    # fingerprint
    fingerprint_result = fingerprint.detect(main.headers, main.set_cookies, main.text)
    meta["technologies"] = fingerprint_result["technologies"]
    for value in fingerprint_result["exposed_versions"]:
        findings.append(_add("fingerprint", "low", "version exposed in response headers",
                             value))
    for tech in fingerprint_result["technologies"]:
        findings.append(_add("fingerprint", "info", "technology detected", tech))

    # headers
    for row in header_auditor.audit(main.headers, main.set_cookies, is_https):
        findings.append(_add("headers", row["severity"], f"{row['header']}: {row['status']}",
                             row["detail"]))

    # cookies
    for raw in main.set_cookies:
        cookie = cookie_analyzer.parse_set_cookie(raw)
        for severity, issue in cookie_analyzer.analyze_cookie(cookie, main.url):
            findings.append(_add("cookies", severity,
                                 f"cookie {cookie['name']!r}: {issue}", raw[:60]))

    # clickjacking
    verdict, severity, reason = clickjacking_tester.judge(
        main.header("x-frame-options"), main.header("content-security-policy"))
    findings.append(_add("clickjacking", severity, f"framing: {verdict}", reason))

    # cache
    cache_verdict, cache_severity, cache_notes = cache_analyzer.judge(
        main.headers, bool(main.set_cookies))
    findings.append(_add("cache", cache_severity, f"caching: {cache_verdict}",
                         "; ".join(cache_notes) or
                         main.header("cache-control") or "no cache headers"))

    # content-type
    declared = main.header("content-type").split(";")[0].strip().lower()
    guessed = content_type_analyzer.sniff(main.body)
    nosniff = main.header("x-content-type-options").lower() == "nosniff"
    if declared and not content_type_analyzer._related(declared, guessed):
        severity = "high" if not nosniff else "medium"
        findings.append(_add("content-type", severity, "MIME mismatch",
                             f"declared {declared!r}, body looks like {guessed!r}"
                             + ("" if nosniff else " (no nosniff)")))
    else:
        findings.append(_add("content-type", "ok", "content type matches body",
                             declared or "unspecified"))

    # cors (three probes against the base URL)
    worst = "ok"
    worst_detail = "no cross-origin policy observed"
    for origin_sent, method, extra in (
            (cors_tester.EVIL_ORIGIN, "GET", None),
            ("null", "GET", None),
            (cors_tester.EVIL_ORIGIN, "OPTIONS",
             {"Access-Control-Request-Method": "POST"})):
        headers = {"Origin": origin_sent}
        if extra:
            headers.update(extra)
        probe = http_client.request(base, method=method, headers=headers,
                                    timeout=timeout, insecure=insecure)
        finding, severity = cors_tester.judge(probe.header("access-control-allow-origin"),
                                              probe.header("access-control-allow-credentials"),
                                              origin_sent)
        rank = SEVERITY_ORDER.index(severity) if severity in SEVERITY_ORDER else 99
        worst_rank = SEVERITY_ORDER.index(worst) if worst in SEVERITY_ORDER else 99
        if rank < worst_rank:
            worst, worst_detail = severity, finding
    findings.append(_add("cors", worst, f"CORS: {worst_detail}", f"probed with {method} requests"))

    # security.txt
    sec_found = False
    for path in ("/.well-known/security.txt", "/security.txt"):
        response = http_client.request(base.rstrip("/") + path, timeout=timeout,
                                       insecure=insecure, follow=True)
        if response.status == 200 and "text/" in response.header("content-type", "text/plain"):
            fields = security_txt.parse_security_txt(response.text)
            flags = security_txt.analyze(fields)
            sec_found = True
            findings.append(_add("security-txt", "ok" if not flags else "low",
                                 f"security.txt found at {path}",
                                 "; ".join(flags) or "RFC 9116 fields present"))
            break
    if not sec_found:
        findings.append(_add("security-txt", "low", "no security.txt",
                             "no documented vulnerability-disclosure channel (RFC 9116)"))

    # robots
    robots_response = http_client.request(base.rstrip("/") + "/robots.txt", timeout=timeout,
                                          insecure=insecure, follow=True)
    if robots_response.status == 200 and "<html" not in robots_response.text[:200].lower():
        parsed = robots_analyzer.parse_robots(robots_response.text)
        highlights = robots_analyzer.interesting_paths(parsed)
        findings.append(_add("robots", "info", "robots.txt present",
                             f"{len(highlights)} interesting path(s) declared"
                             + (f": {', '.join(p['path'] for p in highlights[:5])}"
                                if highlights else "")))
    else:
        findings.append(_add("robots", "info", "no robots.txt", "no crawler rules declared"))
    return findings, meta


def html_report(target: str, findings: list[dict], meta: dict, generated: str) -> str:
    """Self-contained HTML report — pure (no I/O), testable."""
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}
    rows = "".join(
        f"<tr><td><span class='badge' style='background:{_BADGE.get(f['severity'], '#777')}'>"
        f"{html_module.escape(f['severity'])}</span></td>"
        f"<td>{html_module.escape(f['check'])}</td>"
        f"<td>{html_module.escape(f['title'])}</td>"
        f"<td class='detail'>{html_module.escape(f['detail'])}</td></tr>"
        for f in sorted(findings, key=lambda f: SEVERITY_ORDER.index(f["severity"])
                        if f["severity"] in SEVERITY_ORDER else 99)
    )
    tech = ", ".join(html_module.escape(t) for t in meta.get("technologies", [])) or "—"
    return f"""<!doctype html>
<html lang="en"><head><meta charset="utf-8">
<title>gravyard report — {html_module.escape(target)}</title>
<style>
body {{ font-family: -apple-system, Segoe UI, sans-serif; margin: 2rem; color: #222 }}
h1 {{ margin-bottom: 0 }}
.meta {{ color: #666; margin-bottom: 1.5rem }}
.badge {{ color: #fff; padding: 2px 8px; border-radius: 3px; font-size: 0.85em }}
table {{ border-collapse: collapse; width: 100% }}
td, th {{ border-bottom: 1px solid #ddd; padding: 8px; text-align: left; vertical-align: top }}
.detail {{ color: #555; font-family: monospace; font-size: 0.85em }}
.summary span {{ margin-right: 1rem; font-weight: 600 }}
footer {{ margin-top: 2rem; color: #888; font-size: 0.85em }}
</style></head><body>
<h1>gravyard webtest report</h1>
<div class="meta">target: {html_module.escape(target)} &middot; generated: {generated}</div>
<div class="summary">
<span>high: {counts['high']}</span><span>medium: {counts['medium']}</span>
<span>low: {counts['low']}</span><span>info: {counts['info']}</span>
<span>ok: {counts['ok']}</span></div>
<p>technologies: {tech}</p>
<table><tr><th>severity</th><th>check</th><th>title</th><th>detail</th></tr>{rows}</table>
<footer>Generated by gravyard webtest — authorized use only (SCOPE.md).
Findings are indicators; verify before reporting.</footer>
</body></html>"""


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="site base URL")
    parser.add_argument("--out", type=Path, default=Path("gravyard-report.html"),
                        help="HTML report path (default: gravyard-report.html)")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    findings, meta = collect(args.url, args.insecure, args.timeout)
    generated = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime())
    counts = {s: sum(1 for f in findings if f["severity"] == s) for s in SEVERITY_ORDER}

    if args.json:
        print(json.dumps({"target": meta.get("url"), "generated": generated,
                          "summary": counts, "findings": findings}, indent=2))
    else:
        args.out.write_text(html_report(meta.get("url", args.url), findings, meta, generated),
                            encoding="utf-8")
        success(f"report written: {args.out} "
                f"(high {counts['high']}, medium {counts['medium']}, low {counts['low']}, "
                f"info {counts['info']}, ok {counts['ok']})")
        print(render_record({"url": meta.get("url"), "technologies": meta.get("technologies"),
                             "report": str(args.out),
                             "high": counts["high"], "medium": counts["medium"]}))
    if counts["high"]:
        warn(f"{counts['high']} HIGH finding(s) in the report — verify manually")
        return 1
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "site",
        parents=[common_flags()],
        help="run the passive audit battery and render one HTML report",
        description="Site analyzer — passive audits aggregated into a self-contained "
        "HTML/JSON report (~10 requests).",
        epilog="AUTHORIZED USE: targets in your scope. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="site",
        description="Site analyzer — passive audits aggregated into a self-contained "
        "HTML/JSON report (~10 requests).",
        epilog="AUTHORIZED USE: targets in your scope.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
