#!/usr/bin/env python3
"""TLS/certificate inspector: cert details, protocol support, expiry.

Run against servers you own or are authorized to assess (that includes
public sites you're merely connecting to as a client — this tool performs
ordinary TLS handshakes, nothing more).

- inspect    fetch and decode the live certificate: subject, issuer, SANs,
             validity window with an expiry countdown, key type/size, and
             the negotiated TLS version + cipher
- protocols  probe which TLS versions the server accepts and what cipher
             each negotiates, flagging TLS 1.0/1.1 as weak

Certificate parsing uses the `cryptography` package (connections use the
stdlib ssl module).

Examples:
    gravyard crypto tlsinfo inspect --host example.com
    gravyard crypto tlsinfo inspect --host 192.168.1.10 --insecure   # lab box, self-signed
    gravyard crypto tlsinfo protocols --host example.com
"""
from __future__ import annotations

import argparse
import datetime
import json
import socket
import ssl
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows, warn

TLS_VERSIONS = (
    ("TLSv1", ssl.TLSVersion.TLSv1, "weak — TLS 1.0 was deprecated in 2020"),
    ("TLSv1.1", ssl.TLSVersion.TLSv1_1, "weak — TLS 1.1 was deprecated in 2020"),
    ("TLSv1.2", ssl.TLSVersion.TLSv1_2, "acceptable — enable 1.3 alongside"),
    ("TLSv1.3", ssl.TLSVersion.TLSv1_3, "recommended"),
)
EXPIRY_WARN_DAYS = 15


def _describe_certificate(der: bytes, negotiated: dict) -> dict:
    """Decode a DER certificate — pure function, unit-testable."""
    from cryptography import x509
    from cryptography.hazmat.primitives.asymmetric import ec, rsa

    try:
        cert = x509.load_der_x509_certificate(der)
    except ValueError as exc:
        return {"error": f"cannot parse certificate: {exc}"}

    def _utc(dt: datetime.datetime) -> str:
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        return dt.strftime("%Y-%m-%d %H:%M:%S UTC")

    not_before = getattr(cert, "not_valid_before_utc", None) or cert.not_valid_before
    not_after = getattr(cert, "not_valid_after_utc", None) or cert.not_valid_after
    days_left = (not_after - datetime.datetime.now(datetime.timezone.utc)).total_seconds() / 86400

    sans: list[str] = []
    try:
        extension = cert.extensions.get_extension_for_class(x509.SubjectAlternativeName)
        sans = extension.value.get_values_for_type(x509.DNSName)
    except x509.ExtensionNotFound:
        pass

    pub = cert.public_key()
    if isinstance(pub, rsa.RSAPublicKey):
        key_info = f"RSA {pub.key_size}-bit"
    elif isinstance(pub, ec.EllipticCurvePublicKey):
        key_info = f"EC {pub.curve.name}"
    else:
        key_info = type(pub).__name__

    flags = []
    if days_left < 0:
        flags.append(f"EXPIRED {-days_left:.0f} days ago")
    elif days_left < EXPIRY_WARN_DAYS:
        flags.append(f"expires in {days_left:.0f} days — renew now")
    if cert.subject == cert.issuer:
        flags.append("self-signed (subject == issuer) — fine for labs, not for production")
    if not sans:
        flags.append("no SubjectAlternativeName — modern browsers reject this certificate")

    return {
        "subject": cert.subject.rfc4514_string(),
        "issuer": cert.issuer.rfc4514_string(),
        "serial": format(cert.serial_number, "x"),
        "signature_hash": cert.signature_hash_algorithm.name if cert.signature_hash_algorithm else "?",
        "key": key_info,
        "valid_from": _utc(not_before),
        "valid_until": _utc(not_after),
        "expires_in_days": round(days_left, 1),
        "sans": sans,
        "flags": flags,
        **negotiated,
    }


def _connect(args) -> tuple[bytes, dict]:
    if args.insecure:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
    else:
        context = ssl.create_default_context()
    try:
        with socket.create_connection((args.host, args.port), timeout=args.timeout) as sock:
            with context.wrap_socket(sock, server_hostname=args.host) as tls:
                der = tls.getpeercert(binary_form=True)
                negotiated = {"tls_version": tls.version(), "cipher": tls.cipher()[0]}
    except ssl.SSLCertVerificationError as exc:
        fail(f"certificate verification failed: {exc.verify_message} (use --insecure for lab servers)")
    except (socket.gaierror, socket.timeout, ConnectionRefusedError, OSError) as exc:
        fail(f"cannot reach {args.host}:{args.port} — {exc}")
    return der, negotiated


def _probe_versions(args) -> list[dict]:
    rows = []
    for name, version, note in TLS_VERSIONS:
        context = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
        context.check_hostname = False
        context.verify_mode = ssl.CERT_NONE
        try:
            context.minimum_version = version
            context.maximum_version = version
            context.set_ciphers("ALL:@SECLEVEL=0")
        except (ssl.SSLError, ValueError):
            rows.append({"version": name, "supported": False, "cipher": "", "note": "not available in this OpenSSL"})
            continue
        try:
            with socket.create_connection((args.host, args.port), timeout=args.timeout) as sock:
                with context.wrap_socket(sock, server_hostname=args.host) as tls:
                    rows.append({"version": name, "supported": True,
                                 "cipher": tls.cipher()[0], "note": note})
        except (ssl.SSLError, socket.timeout, ConnectionRefusedError, OSError):
            rows.append({"version": name, "supported": False, "cipher": "",
                         "note": "rejected by the server"})
    return rows


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("inspect", "protocols"))
    parser.add_argument("--host", required=True)
    parser.add_argument("--port", type=int, default=443)
    parser.add_argument("--insecure", action="store_true", help="skip certificate verification (lab servers)")
    parser.add_argument("--timeout", type=float, default=5.0, help="connect/handshake timeout in seconds")


def run(args: argparse.Namespace) -> int:
    try:
        from cryptography import x509  # noqa: F401 — capability check
    except ModuleNotFoundError:
        fail("parsing certificates needs the 'cryptography' package: pip install 'gravyard[crypto]'")
    if args.insecure:
        warn("certificate verification DISABLED — results describe the wire, not trust")
    fmt = "json" if args.json else "table"

    if args.action == "inspect":
        der, negotiated = _connect(args)
        record = {"host": f"{args.host}:{args.port}", **_describe_certificate(der, negotiated)}
        print(json.dumps(record, indent=2) if args.json else render_record(record))
        return 0

    rows = _probe_versions(args)
    weak = [r for r in rows if r["supported"] and "weak" in r["note"]]
    if args.json:
        print(json.dumps(rows, indent=2))
    else:
        print(render_rows(rows, columns=["version", "supported", "cipher", "note"]))
    for row in weak:
        warn(f"{row['host'] if 'host' in row else args.host} accepts {row['version']} — plan to disable it")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "tlsinfo",
        parents=[common_flags()],
        help="TLS/certificate inspector: cert details, expiry, protocol support",
        description="TLS certificate details and protocol-version probing for servers you're authorized to assess.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="tlsinfo",
        description="TLS certificate details and protocol-version probing for servers you're authorized to assess.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
