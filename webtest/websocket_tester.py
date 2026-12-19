#!/usr/bin/env python3
"""WebSocket security tester: origin checks and pre-auth message handling.

Speaks just enough RFC 6455 (handshake + one masked text frame) to answer
three questions about a WS endpoint:

1. does the handshake accept an ATTACKER Origin?  (cross-site WebSocket
   hijacking — the browser sends cookies along, so the app can't tell the
   request apart from its own page's socket)
2. does it accept messages BEFORE any authentication?
3. is the transport cleartext (ws://) or TLS (wss://)?

Only a few connections are opened, each carrying a harmless probe message.

AUTHORIZED USE: lab apps you run, or targets in your written scope.

Examples:
    gravyard webtest ws --url ws://localhost:8080/ws
    gravyard webtest ws --url ws://localhost:8080/ws --message '{"action":"whoami"}'
    gravyard webtest ws --url wss://in-scope.example/ws --insecure
"""
from __future__ import annotations

import argparse
import base64
import hashlib
import json
import secrets
import socket
import ssl
import sys
from pathlib import Path
from urllib.parse import urlsplit

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, success, warn

WS_GUID = "258EAFA5-E914-47DA-95CA-C5AB0DC85B11"
TEXT_FRAME = 0x1
CLOSE_FRAME = 0x8


def ws_connect(host: str, port: int, path: str, origin: str | None,
               secure: bool, timeout: float) -> tuple[socket.socket, int]:
    """Perform the upgrade handshake; return (socket, http status)."""
    sock = socket.create_connection((host, port), timeout=timeout)
    if secure:
        context = ssl.create_default_context()
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        sock = context.wrap_socket(sock, server_hostname=host)
    key = base64.b64encode(secrets.token_bytes(16)).decode()
    request = (f"GET {path} HTTP/1.1\r\n"
               f"Host: {host}:{port}\r\n"
               f"Upgrade: websocket\r\n"
               f"Connection: Upgrade\r\n"
               f"Sec-WebSocket-Key: {key}\r\n"
               f"Sec-WebSocket-Version: 13\r\n")
    if origin:
        request += f"Origin: {origin}\r\n"
    request += "\r\n"
    sock.sendall(request.encode("latin-1"))
    data = b""
    while b"\r\n\r\n" not in data:
        chunk = sock.recv(1024)
        if not chunk:
            raise ConnectionError("connection closed during handshake")
        data += chunk
    status = int(data.decode("latin-1", errors="replace").split(" ")[1])
    if status != 101:
        sock.close()
        return sock, status
    expected = base64.b64encode(hashlib.sha1((key + WS_GUID).encode()).digest()).decode()
    if expected not in data.decode("latin-1", errors="replace"):
        sock.close()
        raise ConnectionError("handshake Sec-WebSocket-Accept mismatch — not a WS endpoint")
    return sock, status


def ws_send_text(sock: socket.socket, text: str) -> None:
    payload = text.encode("utf-8")
    mask = secrets.token_bytes(4)
    header = bytearray([0x80 | TEXT_FRAME])
    length = len(payload)
    if length < 126:
        header.append(0x80 | length)
    elif length < 65536:
        header.append(0x80 | 126)
        header += length.to_bytes(2, "big")
    else:
        header.append(0x80 | 127)
        header += length.to_bytes(8, "big")
    header += mask
    masked = bytes(b ^ mask[i % 4] for i, b in enumerate(payload))
    sock.sendall(bytes(header) + masked)


def ws_read_frame(sock: socket.socket, timeout: float = 5.0) -> tuple[int, str]:
    sock.settimeout(timeout)
    header = sock.recv(2)
    if len(header) < 2:
        raise ConnectionError("no frame received")
    opcode = header[0] & 0x0F
    length = header[1] & 0x7F
    if length == 126:
        length = int.from_bytes(sock.recv(2), "big")
    elif length == 127:
        length = int.from_bytes(sock.recv(8), "big")
    payload = b""
    while len(payload) < length:
        chunk = sock.recv(length - len(payload))
        if not chunk:
            break
        payload += chunk
    return opcode, payload.decode("utf-8", errors="replace")


def probe(url: str, origin: str | None, message: str, secure: bool,
          timeout: float) -> dict:
    """One full probe: handshake, optional message echo. — testable via lab."""
    split = urlsplit(url)
    host, port = split.hostname, split.port or (443 if split.scheme == "wss" else 80)
    result: dict = {"origin": origin or "(none)", "handshake": None, "echo": None}
    try:
        sock, status = ws_connect(host, port, split.path or "/", origin, secure, timeout)
    except (ConnectionError, OSError, ssl.SSLError) as exc:
        result["handshake"] = f"rejected ({exc})"
        return result
    result["handshake"] = f"accepted (HTTP {status})" if status == 101 \
        else f"rejected (HTTP {status})"
    if status != 101:
        return result
    try:
        ws_send_text(sock, message)
        opcode, payload = ws_read_frame(sock, timeout)
        result["echo"] = payload[:80] if opcode == TEXT_FRAME else f"frame opcode {opcode}"
        ws_send_text(sock, "")  # empty text as close-ish signal
    except (ConnectionError, OSError, socket.timeout) as exc:
        result["echo"] = f"no echo ({exc})"
    finally:
        try:
            sock.close()
        except OSError:
            pass
    return result


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True, help="ws:// or wss:// URL of the endpoint")
    parser.add_argument("--message", default='{"action": "whoami"}',
                        help="probe message sent after the handshake")
    parser.add_argument("--evil-origin", default="https://evil.example",
                        help="attacker origin used for the CSWSH probe")
    parser.add_argument("--insecure", action="store_true", help="skip TLS verification for wss://")
    parser.add_argument("--timeout", type=float, default=5.0)


def run(args: argparse.Namespace) -> int:
    split = urlsplit(args.url)
    if split.scheme not in ("ws", "wss"):
        fail(f"--url must use ws:// or wss:// (got {split.scheme!r})")
    rows: list[dict] = []
    findings: list[dict] = []

    if split.scheme == "ws":
        findings.append({"check": "cleartext transport", "severity": "medium",
                         "evidence": "ws:// frames are unencrypted on the wire"})

    for origin in (args.evil_origin, None):
        result = probe(args.url, origin, args.message, args.insecure, args.timeout)
        rows.append(result)
        accepted = result["handshake"] and result["handshake"].startswith("accepted")
        if accepted and origin == args.evil_origin:
            findings.append({"check": "arbitrary Origin accepted (CSWSH)", "severity": "high",
                             "evidence": f"handshake succeeded with Origin {origin!r} — "
                                         "any website can open this socket with victim cookies"})
        if accepted and result["echo"] and "no echo" not in result["echo"]:
            findings.append({"check": "messages processed pre-authentication",
                             "severity": "medium",
                             "evidence": f"server answered {result['echo']!r} with no auth step"})
        if accepted and origin is None:
            findings.append({"check": "no-Origin handshake accepted", "severity": "info",
                             "evidence": "server accepts handshakes without any Origin header"})

    summary = {"url": args.url, "probes": len(rows), "findings": len(findings)}
    if args.json:
        print(json.dumps({**summary, "probes": rows, "findings": findings}, indent=2))
    else:
        print(render_record(summary))
        print()
        print(render_rows([{"origin": r["origin"], "handshake": r["handshake"],
                            "echo": r["echo"] or "-"} for r in rows]))
        if findings:
            print()
            print(render_rows(findings, columns=["severity", "check", "evidence"]))
    if any(f["severity"] == "high" for f in findings):
        warn("high-severity WebSocket finding(s) — add Origin validation / auth")
        return 1
    success("no high-severity WebSocket findings")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "ws",
        parents=[common_flags()],
        help="WebSocket tester: origin checks (CSWSH) and pre-auth messages",
        description="WebSocket security tester — minimal RFC 6455 client probing Origin "
        "validation and pre-authentication message handling.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="ws",
        description="WebSocket security tester — minimal RFC 6455 client probing Origin "
        "validation and pre-authentication message handling.",
        epilog="AUTHORIZED USE: lab apps you run, or written-permission targets.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
