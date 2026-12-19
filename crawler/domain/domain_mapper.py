#!/usr/bin/env python3
"""Domain relationship mapper — domains → subdomains → IPs → owners, as a graph.

Assembles the passive picture of a target's footprint:
- registrar (RDAP whois)
- subdomains (Certificate Transparency, --no-ct to skip)
- A records for the apex, www and discovered subdomains (bounded)
- per-IP organization/ASN (ip-api)
- reverse DNS names

Output is a nodes/edges JSON graph (directly loadable into tooling); with
--graphml and NetworkX installed, also writes a GraphML file for yEd/Gephi.

Passive: public registry, CT log and DNS queries only.

Examples:
    gravyard crawler domain-map example.org
    gravyard crawler domain-map example.org --graphml map.graphml --json
"""
from __future__ import annotations

import argparse
import json
import sys
from collections import Counter
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.storage import ResultStore
from crawler.domain import ct_explorer, dns_intel, ip_intel, whois_lookup

MAX_SUBDOMAINS = 40
MAX_IP_LOOKUPS = 10


def map_domain(domain: str, *, include_ct: bool = True,
               timeout: float = 30.0) -> dict:
    domain = domain.lower().rstrip(".")
    nodes: dict[str, dict] = {}
    edges: list[dict] = []
    errors: list[str] = []

    def node(node_id: str, ntype: str, **labels) -> None:
        entry = {"id": node_id, "type": ntype, **labels}
        existing = nodes.get(node_id)
        if existing:
            existing.update({k: v for k, v in entry.items() if v not in (None, "")})
        else:
            nodes[node_id] = entry

    def edge(source: str, target: str, relation: str) -> None:
        if source != target and not any(
                e["source"] == source and e["target"] == target
                and e["relation"] == relation for e in edges):
            edges.append({"source": source, "target": target, "relation": relation})

    node(f"domain:{domain}", "domain", label=domain)

    # registrar
    try:
        whois = whois_lookup.lookup(domain, timeout)
        if whois.get("registrar"):
            registrar = whois["registrar"]
            node(f"registrar:{registrar}", "registrar", label=registrar)
            edge(f"domain:{domain}", f"registrar:{registrar}", "registered_with")
    except ValueError as exc:
        errors.append(f"whois: {exc}")

    # subdomains via CT
    subdomains: list[str] = []
    if include_ct:
        try:
            ct = ct_explorer.lookup(domain, timeout)
            subdomains = ct["subdomains"][:MAX_SUBDOMAINS]
            for sub in subdomains:
                node(f"domain:{sub}", "subdomain", label=sub)
                edge(f"domain:{domain}", f"domain:{sub}", "subdomain")
        except ValueError as exc:
            errors.append(f"ct: {exc}")

    # resolve apex + www + subdomains
    targets = [domain, f"www.{domain}", *subdomains]
    ip_map: dict[str, list[str]] = {}
    for target in targets:
        try:
            addresses = dns_intel.query(target, "A", timeout=5.0)
            values = [r["value"] for r in addresses if r.get("type") == "A"]
        except ValueError:
            values = []
        if values:
            ip_map[target] = values
            for address in values:
                node(f"ip:{address}", "ip", label=address)
                edge(f"domain:{target}", f"ip:{address}", "resolves_to")

    # who owns the IPs
    unique_ips = sorted({ip for values in ip_map.values() for ip in values})
    for ip in unique_ips[:MAX_IP_LOOKUPS]:
        try:
            intel = ip_intel.ipapi_lookup(ip)
        except ValueError as exc:
            errors.append(f"ip-api {ip}: {exc}")
            continue
        org = intel.get("org") or intel.get("isp")
        asn = intel.get("as")
        if asn:
            node(f"asn:{asn}", "asn", label=asn)
            edge(f"ip:{ip}", f"asn:{asn}", "announced_by")
        if org and asn and org != asn:
            node(f"org:{org}", "org", label=org)
            edge(f"asn:{asn}", f"org:{org}", "operated_by")
        elif org:
            node(f"org:{org}", "org", label=org)
            edge(f"ip:{ip}", f"org:{org}", "operated_by")

    degrees = Counter()
    for e in edges:
        degrees[e["source"]] += 1
        degrees[e["target"]] += 1

    return {
        "domain": domain,
        "subdomains_checked": len(targets) - 2,
        "ips_found": len(unique_ips),
        "node_count": len(nodes),
        "edge_count": len(edges),
        "nodes": list(nodes.values()),
        "edges": edges,
        "degrees": dict(degrees.most_common(15)),
        "errors": errors,
        "limits": {"subdomains": MAX_SUBDOMAINS, "ip_lookups": MAX_IP_LOOKUPS},
    }


def write_graphml(results: dict, path: Path) -> bool:
    try:
        import networkx  # optional extra
    except ModuleNotFoundError:
        return False
    graph = networkx.DiGraph()
    for node in results["nodes"]:
        graph.add_node(node["id"], **{k: str(v) for k, v in node.items() if k != "id"})
    for edge in results["edges"]:
        graph.add_edge(edge["source"], edge["target"], relation=edge["relation"])
    networkx.write_graphml(graph, path)
    return True


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("domain", help="domain to map")
    parser.add_argument("--no-ct", action="store_true",
                        help="skip certificate-transparency subdomain discovery")
    parser.add_argument("--graphml", metavar="FILE",
                        help="also write GraphML (requires networkx)")
    parser.add_argument("--timeout", type=float, default=30.0)
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    domain = args.domain.lower().rstrip(".")
    results = map_domain(domain, include_ct=not args.no_ct, timeout=args.timeout)
    graphml_written = False
    if args.graphml:
        graphml_written = write_graphml(results, Path(args.graphml))
        if not graphml_written:
            warn("--graphml needs networkx (pip install networkx)")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        by_type: Counter = Counter(n["type"] for n in results["nodes"])
        print(render_record({
            "domain": domain,
            "nodes": results["node_count"],
            "edges": results["edge_count"],
            "node_types": dict(by_type),
            "ips_found": results["ips_found"],
            "subdomains": results["subdomains_checked"],
        }))
        rows = [{"relation": e["relation"], "source": e["source"],
                 "target": e["target"]} for e in results["edges"]]
        print()
        print(render_rows(rows[:60]))
        if len(rows) > 60:
            note(f"... {len(rows) - 60} more edges — use --json")
        if graphml_written:
            success(f"graphml written to {args.graphml}")
        for error in results["errors"]:
            warn(error)
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "domain-map", domain, results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "domain-map",
        parents=[common_flags()],
        help="map domains → subdomains → IPs → owners as a graph",
        description="Domain relationship mapper — passive CT/DNS/RDAP/ip-api "
                    "footprint assembled into a nodes/edges graph.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="domain-map", parents=[common_flags()],
        description="Domain relationship mapper (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
