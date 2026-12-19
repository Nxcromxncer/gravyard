#!/usr/bin/env python3
"""DNS intelligence collector — records for a domain, zero dependencies.

Speaks DNS directly over UDP (with TCP retry for truncated responses) so
the toolkit needs no dnspython. Collects A/AAAA, MX, NS, TXT, SOA, CAA and
reverse (PTR) records — the standard recon picture of a domain's
infrastructure.

Passive: queries public resolvers for public records.

Examples:
    gravyard crawler dns example.org
    gravyard crawler dns example.org --type MX --json
    python crawler/domain/dns_intel.py example.org --type TXT
"""
from __future__ import annotations

import argparse
import json
import random
import socket
import struct
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.storage import ResultStore

RTYPES = {"A": 1, "NS": 2, "CNAME": 5, "SOA": 6, "PTR": 12, "MX": 15,
          "TXT": 16, "AAAA": 28, "CAA": 257}
RTYPE_NAMES = {v: k for k, v in RTYPES.items()}
FALLBACK_RESOLVERS = ["1.1.1.1", "8.8.8.8"]


# -- wire protocol ----------------------------------------------------------

def _encode_query(name: str, qtype: int) -> bytes:
    labels = [label.encode("idna") for label in name.rstrip(".").split(".") if label]
    for label in labels:
        if not 0 < len(label) <= 63:
            raise ValueError(f"bad DNS label length in {name!r}")
    qname = b"".join(bytes([len(label)]) + label for label in labels) + b"\x00"
    header = struct.pack(">HHHHHH", random.randrange(65536), 0x0100, 1, 0, 0, 0)
    return header + qname + struct.pack(">HH", qtype, 1)


def _read_name(msg: bytes, offset: int) -> tuple[str, int]:
    """Decode a (possibly compressed) domain name; return (name, next_offset)."""
    labels: list[str] = []
    end: int | None = None
    jumps = 0
    while True:
        if offset >= len(msg):
            raise ValueError("truncated name")
        length = msg[offset]
        if length & 0xC0 == 0xC0:  # compression pointer
            if offset + 1 >= len(msg):
                raise ValueError("truncated pointer")
            if end is None:
                end = offset + 2
            offset = ((length & 0x3F) << 8) | msg[offset + 1]
            jumps += 1
            if jumps > 32:
                raise ValueError("pointer loop")
            continue
        offset += 1
        if length == 0:
            break
        labels.append(msg[offset:offset + length].decode("utf-8", "replace"))
        offset += length
    return ".".join(labels), (end if end is not None else offset)


def _parse_rdata(rtype: int, msg: bytes, start: int, rdlen: int):
    if rtype == 1 and rdlen == 4:
        return socket.inet_ntoa(msg[start:start + 4])
    if rtype == 28 and rdlen == 16:
        return socket.inet_ntop(socket.AF_INET6, msg[start:start + 16])
    if rtype in (2, 5, 12):
        name, _ = _read_name(msg, start)
        return name
    if rtype == 15 and rdlen >= 3:
        pref = struct.unpack(">H", msg[start:start + 2])[0]
        name, _ = _read_name(msg, start + 2)
        return f"{pref} {name}"
    if rtype == 16:
        chunks, i = [], 0
        data = msg[start:start + rdlen]
        while i < len(data):
            length = data[i]
            chunks.append(data[i + 1:i + 1 + length].decode("utf-8", "replace"))
            i += 1 + length
        return "".join(chunks)
    if rtype == 6 and rdlen >= 20:
        mname, offset = _read_name(msg, start)
        rname, offset = _read_name(msg, offset)
        serial, refresh, retry, expire, minimum = struct.unpack(
            ">IIIII", msg[offset:offset + 20])
        return (f"{mname} {rname} serial={serial} refresh={refresh} "
                f"retry={retry} expire={expire} minimum={minimum}")
    if rtype == 257 and rdlen >= 2:
        flags = msg[start]
        tag_len = msg[start + 1]
        tag = msg[start + 2:start + 2 + tag_len].decode("ascii", "replace")
        value = msg[start + 2 + tag_len:start + rdlen].decode("utf-8", "replace")
        return f"{flags} {tag} \"{value}\""
    return msg[start:start + rdlen].hex()


def parse_response(msg: bytes) -> list[dict]:
    """Parse a DNS response into record dicts (answer+authority, no OPT)."""
    if len(msg) < 12:
        raise ValueError("short DNS message")
    _qid, flags, qd, an, ns, ar = struct.unpack(">HHHHHH", msg[:12])
    offset = 12
    for _ in range(qd):
        _, offset = _read_name(msg, offset)
        offset += 4
    records: list[dict] = []
    for count in (an, ns):
        for _ in range(count):
            name, offset = _read_name(msg, offset)
            if offset + 10 > len(msg):
                raise ValueError("truncated RR")
            rtype, rclass, ttl, rdlen = struct.unpack(">HHIH", msg[offset:offset + 10])
            offset += 10
            if offset + rdlen > len(msg):
                raise ValueError("truncated RDATA")
            if rtype != 41 and rclass == 1:  # 41 = EDNS OPT pseudo-record
                records.append({
                    "name": name.rstrip("."),
                    "type": RTYPE_NAMES.get(rtype, str(rtype)),
                    "ttl": ttl,
                    "value": _parse_rdata(rtype, msg, offset, rdlen),
                })
            offset += rdlen
    return records


def _resolvers() -> list[str]:
    servers: list[str] = []
    try:
        for line in Path("/etc/resolv.conf").read_text().splitlines():
            parts = line.split()
            if len(parts) >= 2 and parts[0] == "nameserver":
                servers.append(parts[1])
    except OSError:
        pass
    return servers + [s for s in FALLBACK_RESOLVERS if s not in servers]


def _udp_query(packet: bytes, server: str, timeout: float) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(timeout)
        sock.sendto(packet, (server, 53))
        data, _ = sock.recvfrom(65535)
        return data


def _tcp_query(packet: bytes, server: str, timeout: float) -> bytes:
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.settimeout(timeout)
        sock.connect((server, 53))
        sock.sendall(struct.pack(">H", len(packet)) + packet)
        length = struct.unpack(">H", sock.recv(2))[0]
        data = b""
        while len(data) < length:
            chunk = sock.recv(length - len(data))
            if not chunk:
                break
            data += chunk
        return data


def query(name: str, rtype: str = "A", timeout: float = 3.0) -> list[dict]:
    """Query public resolvers for one record type; raises ValueError on failure."""
    qtype = RTYPES.get(rtype.upper())
    if qtype is None:
        raise ValueError(f"unsupported record type: {rtype}")
    packet = _encode_query(name, qtype)
    expected_id = struct.unpack(">H", packet[:2])[0]
    last_error: Exception | None = None
    for server in _resolvers()[:3]:
        for transport in (_udp_query, _tcp_query):
            try:
                response = transport(packet, server, timeout)
                if len(response) >= 2 and struct.unpack(">H", response[:2])[0] != expected_id:
                    raise ValueError("mismatched DNS transaction id")
                flags = struct.unpack(">H", response[2:4])[0]
                if flags & 0x000F == 3:  # NXDOMAIN
                    return []
                if flags & 0x000F:
                    raise ValueError(f"DNS error code {flags & 0x000F}")
                records = parse_response(response)
                unique: list[dict] = []
                for record in records:
                    if record not in unique:
                        unique.append(record)
                if unique or transport is _tcp_query:
                    return [r for r in unique if r["type"] == rtype.upper()] or unique
                return unique
            except (OSError, ValueError, struct.error) as exc:
                last_error = exc
                continue
    raise ValueError(f"DNS query failed for {name} {rtype}: {last_error}")


def resolve_host(host: str) -> list[str]:
    """A/AAAA via the system resolver (getaddrinfo)."""
    try:
        infos = socket.getaddrinfo(host.rstrip("."), None)
    except OSError as exc:
        raise ValueError(f"cannot resolve {host}: {exc}") from exc
    seen = []
    for info in infos:
        address = info[4][0]
        if address not in seen:
            seen.append(address)
    return seen


def reverse_dns(ip: str, timeout: float = 3.0) -> str | None:
    try:
        if ":" in ip:
            labels = socket.inet_pton(socket.AF_INET6, ip).hex()
            name = ".".join(reversed(labels)) + ".ip6.arpa"
        else:
            name = ".".join(reversed(ip.split("."))) + ".in-addr.arpa"
        for record in query(name, "PTR", timeout):
            return record["value"]
    except (OSError, ValueError):
        return None
    return None


# -- domain report ----------------------------------------------------------

SECTIONS = ("A", "AAAA", "MX", "NS", "TXT", "SOA", "CAA")


def lookup_domain(domain: str, timeout: float = 3.0) -> dict:
    domain = domain.lower().rstrip(".")
    sections: dict[str, dict] = {}
    for rtype in SECTIONS:
        try:
            records = query(domain, rtype, timeout)
            sections[rtype] = {"records": records} if records else {"empty": True}
        except ValueError as exc:
            sections[rtype] = {"error": str(exc)}
    a_values = [r["value"] for r in sections.get("A", {}).get("records", [])
                if r["type"] == "A"]
    if a_values:
        try:
            www = query(f"www.{domain}", "A", timeout)
            if www:
                sections["www.A"] = {"records": www}
        except ValueError:
            pass
        ptrs = []
        for address in a_values[:5]:
            name = reverse_dns(address, timeout)
            ptrs.append({"ip": address, "ptr": name})
        sections["PTR"] = {"records": ptrs}
    nameservers = sorted({r["value"] for r in sections.get("NS", {}).get("records", [])
                          if r["type"] == "NS"})
    return {"domain": domain, "sections": sections, "nameservers": nameservers,
            "addresses": a_values}


# -- CLI --------------------------------------------------------------------

def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("domain", help="domain to inspect")
    parser.add_argument("--type", choices=list(RTYPES), default=None,
                        help="single record type (default: full report)")
    parser.add_argument("--timeout", type=float, default=3.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    domain = args.domain.lower().rstrip(".")
    if args.type:
        try:
            records = query(domain, args.type, args.timeout)
        except ValueError as exc:
            fail(str(exc))
        results = {"domain": domain, "type": args.type, "records": records}
        if args.json:
            print(json.dumps(results, indent=2, default=str))
        else:
            print(render_rows(records) if records else f"(no {args.type} records)")
        path = ResultStore(args.out_dir, enabled=not args.no_save).save(
            "dns", domain, results)
        if path:
            success(f"saved {path}")
        return 0
    results = lookup_domain(domain, args.timeout)
    errors = [s for s, v in results["sections"].items() if v.get("error")]
    if all(v.get("error") for v in results["sections"].values()):
        fail(f"all DNS queries failed for {domain} — check connectivity")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        rows = []
        for section, value in results["sections"].items():
            for record in value.get("records", []) or []:
                if isinstance(record, dict) and "value" in record:
                    rows.append({"type": record["type"], "name": record["name"],
                                 "ttl": record["ttl"], "value": record["value"]})
                elif isinstance(record, dict):  # PTR rows
                    rows.append({"type": "PTR", "name": record["ip"], "ttl": "",
                                 "value": record.get("ptr") or "(none)"})
        print(render_record({"domain": domain,
                             "nameservers": results["nameservers"],
                             "addresses": results["addresses"]}))
        if rows:
            print()
            print(render_rows(rows))
        for section in errors:
            warn(f"{section}: {results['sections'][section]['error']}")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "dns", domain, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "dns",
        parents=[common_flags()],
        help="DNS records: A/AAAA/MX/NS/TXT/SOA/CAA/PTR (no dependencies)",
        description="DNS intelligence collector — the domain's record picture "
                    "via direct resolver queries.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="dns", parents=[common_flags()],
        description="DNS intelligence collector (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
