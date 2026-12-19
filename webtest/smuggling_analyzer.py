#!/usr/bin/env python3
"""HTTP request-smuggling analyzer: CL/TE parsing discrepancy probes.

Sends a handful of hand-crafted raw requests over individual connections and
watches how the server's parser behaves:

- smuggled-get    a POST carrying a second, "hidden" GET in its body
                  (Content-Length framing + Transfer-Encoding header). If the
                  server executes the hidden request as its own, responses
                  reveal it.
- duplicate-cl    two differing Content-Length headers — tolerated ambiguity
- te-obfuscated   "Transfer-Encoding : chunked" / "xchunked" spellings — do
                  they switch the parser?

This tool only ever sends self-contained probes; it does not attempt to
poison connections for other users. Even so: run it against YOUR lab, once —
smuggling probes can destabilize sloppy servers.

Requires nothing but raw sockets (stdlib).

Examples:
    gravyard webtest smuggle --url http://localhost:8080/
    gravyard webtest smuggle --url http://localhost:8080/ --timeout 4 --json
"""
from __future__ import annotations

import argparse
import json
import secrets
import socket
import ssl
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

MARKER_BODY = b"GRAVYARD-SMUGGLED-OK"


def smuggled_get_probe(host: str, path: str, marker_path: str) -> bytes:
    """POST with CL framing + a TE header + leftover body bytes.

    Content-Length covers only the chunk terminator ("0\\r\\n\\r\\n"), so a
    CL-honoring parser treats the trailing GET as the next pipelined
    request; a TE-honoring parser dechunks an empty body. Whatever the
    server does with the leftover bytes reveals its parsing choice.
    Pure builder — testable.
    """
    smuggled = (f"GET {marker_path} HTTP/1.1\r\n"
                f"Host: {host}\r\n"
                f"Connection: close\r\n"
                f"\r\n")
    terminator = b"0\r\n\r\n"
    request = (f"POST {path} HTTP/1.1\r\n"
               f"Host: {host}\r\n"
               f"Content-Length: {len(terminator)}\r\n"
               f"Transfer-Encoding: chunked\r\n"
               f"\r\n")
    return request.encode("latin-1") + terminator + smuggled.encode("latin-1")


def duplicate_cl_probe(host: str, path: str) -> bytes:
    body = b"Z" * 5
    request = (f"POST {path} HTTP/1.1\r\n"
               f"Host: {host}\r\n"
               f"Content-Length: 5\r\n"
               f"Content-Length: 6\r\n"
               f"Connection: close\r\n"
               f"\r\n").encode("latin-1") + body
    return request


def te_obfuscated_probe(host: str, path: str) -> bytes:
    body = b"Z" * 5
    request = (f"POST {path} HTTP/1.1\r\n"
               f"Host: {host}\r\n"
               f"Content-Length: 5\r\n"
               f"Transfer-Encoding : chunked\r\n"
               f"Connection: close\r\n"
               f"\r\n").encode("latin-1") + body
    return request


def send_and_read_all(host: str, port: int, payload: bytes, timeout: float,
                      secure: bool) -> list[str]:
    """Send raw bytes; return every response body read before close/timeout."""
    sock = socket.create_connection((host, port), timeout=timeout)
    try:
        if secure:
            context = ssl.create_default_context()
            context.check_hostname = False
            context.verify_mode = ssl.CERT_NONE
            sock = context.wrap_socket(sock, server_hostname=host)
        sock.settimeout(timeout)
        sock.sendall(payload)
        buffer = b""
        try:
            while True:
                chunk = sock.recv(4096)
                if not chunk:
                    break
                buffer += chunk
        except (socket.timeout, TimeoutError, OSError):
            pass
    finally:
        sock.close()
    # split raw stream into response bodies on HTTP/1.1 status lines
    bodies = []
    for response in buffer.split(b"HTTP/1.1 ")[1:]:
        _, _, body = response.partition(b"\r\n\r\n")
        bodies.append(body.decode("utf-8", errors="replace").strip())
    return bodies


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="target base URL (http/https)")
    parser.add_argument("--timeout", type=float, default=4.0, help="socket read timeout per probe")
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification (wss)")


def run(args: argparse.Namespace) -> int:
    split = urlsplit(args.url)
    host, port = split.hostname, split.port or (443 if split.scheme == "https" else 80)
    if not host:
        fail(f"cannot parse --url: {args.url!r}")
    path = split.path or "/"
    secure = split.scheme == "https"
    token = secrets.token_hex(4)
    marker_path = f"/gravyard-smuggled-{token}"

    probes = (
        ("smuggled-get", smuggled_get_probe(host, path, marker_path)),
        ("duplicate-cl", duplicate_cl_probe(host, path)),
        ("te-obfuscated", te_obfuscated_probe(host, path)),
    )
    rows: list[dict] = []
    confirmed = False
    for name, payload in probes:
        try:
            bodies = send_and_read_all(host, port, payload, args.timeout, secure)
        except (ConnectionError, OSError, ssl.SSLError) as exc:
            fail(f"{host}:{port}: {exc}")
        verdict, severity, detail = "no discrepancy", "info", f"{len(bodies)} response(s)"
        if name == "smuggled-get":
            if any(MARKER_BODY.decode() in body for body in bodies):
                verdict = "smuggled request EXECUTED"
                severity = "high"
                detail = "the hidden GET was processed as its own request"
                confirmed = True
            elif not bodies:
                verdict = "no response (server hung on the framing)"
                severity = "low"
                detail = "timeout — parser discrepancy possible, verify manually"
        elif name == "duplicate-cl":
            if bodies and bodies[0] and "400" not in bodies[0][:40]:
                verdict = "duplicate Content-Length tolerated"
                severity = "low"
                detail = "ambiguous framing accepted — worth manual review"
        elif name == "te-obfuscated":
            if bodies:
                verdict = "obfuscated TE accepted"
                severity = "low"
                detail = "nonstandard Transfer-Encoding spelling processed"
        rows.append({"probe": name, "verdict": verdict, "severity": severity,
                     "detail": detail, "responses": len(bodies)})

    summary = {"url": f"{split.scheme}://{host}:{port}{path}", "probes": len(probes),
               "confirmed": confirmed,
               "note": "self-contained probes only — no connection poisoning attempted"}
    if args.json:
        print(json.dumps({**summary, "results": rows}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows(rows, columns=["probe", "verdict", "severity", "detail"]))
    if confirmed:
        warn("request smuggling CONFIRMED — the front/back-end parsers disagree")
        return 1
    success("no smuggling behavior observed (probes behaved consistently)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "smuggle",
        parents=[common_flags()],
        help="HTTP request-smuggling probes: CL/TE parsing discrepancies",
        description="Request-smuggling analyzer — self-contained raw-socket probes, "
        "no connection poisoning.",
        epilog="Run once against YOUR lab: smuggling probes can destabilize sloppy servers.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="smuggle",
        description="Request-smuggling analyzer — self-contained raw-socket probes, "
        "no connection poisoning.",
        epilog="Run once against YOUR lab: smuggling probes can destabilize sloppy servers.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
