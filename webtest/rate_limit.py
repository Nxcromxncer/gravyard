#!/usr/bin/env python3
"""Rate-limit tester: does the endpoint throttle repeated requests?

Fires a bounded burst of identical requests (default 30, hard-capped) at one
endpoint and grades the outcome:

- all accepted          no throttling, no lockout — brute-force friendly
- 429 after N           proper throttling (records the threshold + Retry-After)
- progressive delay     latency ramps up — soft throttling
- message change        lockout or error flip after N attempts

AUTHORIZED USE: lab apps you run, or targets in your written scope. The
request count is capped so the burst stays a test, not an attack.

Examples:
    gravyard webtest ratelimit --url http://localhost:8080/login \
        --data "username=admin&password=wrong" --requests 30
    gravyard webtest ratelimit --url http://localhost:8080/api/unlimited --requests 15
"""
from __future__ import annotations

import argparse
import json
import statistics
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn
from webtest import http_client

MAX_REQUESTS = 200


def analyze(statuses: list[int], latencies: list[float], retry_afters: list[str]) -> tuple[str, str, str]:
    """(verdict, severity, threshold-note) — pure, testable."""
    if not statuses:
        return "no responses", "info", ""
    throttled_at = next((i + 1 for i, s in enumerate(statuses) if s == 429), None)
    if throttled_at:
        retry = next((r for r in retry_afters if r), "-")
        return (f"throttled after {throttled_at} requests", "ok",
                f"429 responses with Retry-After: {retry}")
    locked = len({s for s in statuses[1:]}) > 1
    if locked:
        return "behavior changed mid-run", "medium", "statuses varied — inspect the log"
    lat_med = statistics.median(latencies) if latencies else 0.0
    if latencies and max(latencies) > lat_med * 3 and max(latencies) > 1.0:
        return ("progressive delay", "medium",
                f"median {lat_med:.2f}s, max {max(latencies):.2f}s — soft throttling")
    return "no rate limiting observed", "high", "every request was accepted"


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--method", default="POST", choices=("GET", "POST"))
    parser.add_argument("--data", default="", help='request body, e.g. "username=a&password=b"')
    parser.add_argument("--requests", type=int, default=30,
                        help=f"burst size (default 30, max {MAX_REQUESTS})")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification")
    parser.add_argument("--timeout", type=float, default=8.0)


def run(args: argparse.Namespace) -> int:
    if not 1 <= args.requests <= MAX_REQUESTS:
        fail(f"--requests must be 1-{MAX_REQUESTS} (this tool stays a test, not an attack)")
    statuses: list[int] = []
    latencies: list[float] = []
    retry_afters: list[str] = []
    samples: list[str] = []

    started = time.monotonic()
    for index in range(args.requests):
        try:
            response = http_client.request(
                args.url, method=args.method,
                data=args.data.encode() if args.data else None,
                headers={"Content-Type": "application/x-www-form-urlencoded"} if args.data else None,
                timeout=args.timeout, insecure=args.insecure)
        except ConnectionError as exc:
            fail(str(exc))
        statuses.append(response.status)
        latencies.append(response.elapsed)
        retry_afters.append(response.header("retry-after"))
        if index < 3 or (index + 1) % 10 == 0 or response.status != statuses[-2]:
            samples.append(f"#{index + 1}: {response.status} "
                           f"{response.text.strip()[:40]!r}")

    verdict, severity, threshold = analyze(statuses, latencies, retry_afters)
    summary = {
        "url": args.url, "requests": args.requests,
        "statuses": {str(s): statuses.count(s) for s in sorted(set(statuses))},
        "median_seconds": round(statistics.median(latencies), 3) if latencies else None,
        "total_seconds": round(time.monotonic() - started, 1),
        "verdict": verdict, "severity": severity, "note": threshold,
    }
    if args.json:
        print(json.dumps({**summary, "samples": samples, "all_statuses": statuses}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows([{"request": f"#{i+1}", "detail": s} for i, s in enumerate(samples)],
                          columns=["request", "detail"]))
    if severity == "high":
        warn("no rate limiting observed — brute-force attacks face no throttling here")
        return 1
    success(f"rate-limit posture: {verdict}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "ratelimit",
        parents=[common_flags()],
        help="rate-limit tester: burst an endpoint, grade the throttling",
        description="Rate-limit tester — bounded burst (max 200 requests) with 429/lockout/"
        "progressive-delay analysis.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ratelimit",
        description="Rate-limit tester — bounded burst (max 200 requests) with 429/lockout/"
        "progressive-delay analysis.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
