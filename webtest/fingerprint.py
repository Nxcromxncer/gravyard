#!/usr/bin/env python3
"""Technology fingerprinter: identify server, frameworks and CMS from responses.

Reads the story a web server tells about itself — Server/X-Powered-By
headers, session-cookie names, the HTML generator meta tag, and known
markers in the markup (wp-content, __NEXT_DATA__, ng-version, ...) — and
maps every signal to a technology. Exposed versions feed the `vuln-mapper`
tool (roadmap phase 6).

AUTHORIZED USE: one GET per URL, against targets in your scope.

Examples:
    gravyard webtest fingerprint --url http://localhost:8000/
    gravyard webtest fingerprint --url https://in-scope.example --insecure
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
from core.output import fail, render_record, render_rows, success
from webtest import http_client

COOKIE_HINTS = {
    "phpsessid": "PHP",
    "jsessionid": "Java (Tomcat/Jetty)",
    "asp.net_sessionid": "ASP.NET",
    "connect.sid": "Node.js (Express)",
    "csrftoken": "Django",
    "csrfmiddlewaretoken": "Django",
    "laravel_session": "Laravel",
    "xsrf-token": "ASP.NET / Angular stacks",
    "rack.session": "Ruby (Rack/Sinatra)",
    "cf_clearance": "Cloudflare",
    "awsalb": "AWS load balancer",
    "_github_sess": "GitHub Enterprise",
}

HTML_HINTS = (
    (r"wp-content|wp-includes|wp-json", "WordPress"),
    (r"/sites/default/files|drupal-settings-json", "Drupal"),
    (r"Joomla!", "Joomla"),
    (r"__NEXT_DATA__", "Next.js"),
    (r"__nuxt", "Nuxt"),
    (r"data-reactroot|/react/", "React"),
    (r"ng-version|/angular/", "Angular"),
    (r"/vue\.|vue\.min\.js|data-v-", "Vue.js"),
    (r"csrfmiddlewaretoken", "Django"),
    (r"/cdn-cgi/", "Cloudflare"),
    (r"jquery", "jQuery"),
    (r"bootstrap(\.min)?\.(css|js)", "Bootstrap"),
    (r"googletagmanager|google-analytics", "Google Analytics"),
    (r"/typo3", "TYPO3"),
    (r"shopify", "Shopify"),
    (r"squarespace", "Squarespace"),
)

GENERATOR_RE = re.compile(
    r"<meta[^>]+name=[\"']generator[\"'][^>]+content=[\"']([^\"']+)[\"']", re.IGNORECASE
)
VERSION_RE = re.compile(r"([\w./-]+)[/ ]v?(\d[\w.\-]*)")


def detect(headers: dict, set_cookies: list[str], body_text: str) -> dict:
    """Map response signals to technologies — pure, unit-testable."""
    findings: list[dict] = []

    def add(signal: str, where: str, value: str, tech: str) -> None:
        findings.append({"signal": signal, "found_in": where, "value": value, "technology": tech})

    for header, where in (("server", "Server header"), ("x-powered-by", "X-Powered-By header"),
                          ("x-generator", "X-Generator header")):
        value = headers.get(header, "")
        if value:
            match = VERSION_RE.match(value.strip())
            tech = f"{match.group(1)} {match.group(2)}" if match else value.strip()
            add(header, where, value.strip(), tech)

    for cookie in set_cookies:
        name = cookie.split("=", 1)[0].strip().lower()
        if name in COOKIE_HINTS:
            add(name, "session cookie name", cookie.split(";", 1)[0], COOKIE_HINTS[name])

    generator = GENERATOR_RE.search(body_text)
    if generator:
        add("generator meta", "HTML <meta name=generator>", generator.group(1), generator.group(1))

    for pattern, tech in HTML_HINTS:
        if re.search(pattern, body_text, re.IGNORECASE):
            add(pattern, "HTML markers", pattern, tech)

    technologies = sorted({f["technology"] for f in findings})
    exposed_versions = [f["value"] for f in findings
                        if f["found_in"].endswith("header") and re.search(r"\d", f["value"])]
    return {"findings": findings, "technologies": technologies,
            "exposed_versions": exposed_versions}


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="target URL (one GET is sent)")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")


def run(args: argparse.Namespace) -> int:
    try:
        response = http_client.request(args.url, insecure=args.insecure, follow=True)
    except ConnectionError as exc:
        fail(str(exc))
    if response.status >= 400:
        fail(f"{args.url} returned HTTP {response.status} — fingerprinting needs a fetchable page")

    result = detect(response.headers, response.set_cookies, response.text)
    result["url"] = response.url
    result["status"] = response.status

    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(render_record({"url": result["url"], "technologies": result["technologies"],
                             "exposed_versions": result["exposed_versions"]}))
        if result["findings"]:
            print()
            print(render_rows(result["findings"], columns=["found_in", "value", "technology"]))
        else:
            success("no recognizable technology signals — a hardened or unusual stack")
    if result["exposed_versions"]:
        from core.output import warn

        warn("server headers expose exact versions — strip them and keep the `vuln-mapper` "
             "(roadmap) in mind")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "fingerprint",
        parents=[common_flags()],
        help="identify server/framework/CMS from headers, cookies and HTML",
        description="Technology fingerprinting from one GET: headers, cookie names, generator "
        "meta tag and HTML markers.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="fingerprint",
        description="Technology fingerprinting from one GET: headers, cookie names, generator "
        "meta tag and HTML markers.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
