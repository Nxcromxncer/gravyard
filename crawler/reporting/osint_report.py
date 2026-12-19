#!/usr/bin/env python3
"""OSINT report generator — turn stored tool results into a structured report.

Reads every tool JSON the result store has for a target
(gravyard-crawler/<target>/*.json, written automatically by the crawler
tools) and composes a markdown report — one section per tool with summary
tables — plus, with --html, a standalone HTML version.

Run the tools you want first (or `gravyard crawler recon` for the passive
battery), then:

    gravyard crawler report --target example.org
    gravyard crawler report --target example.org --html report.html
"""
from __future__ import annotations

import argparse
import html as html_mod
import json
import re
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, success, warn

from crawler.core.storage import ResultStore

SECTION_TITLES = {
    "crawl": "Site crawl",
    "emails": "Email addresses",
    "social": "Social profiles",
    "urls": "URL inventory",
    "endpoints": "API endpoints",
    "js": "JavaScript analysis",
    "docs": "Documents",
    "doc-text": "Document text",
    "metadata": "Document/image metadata",
    "sitemap": "Sitemap",
    "dns": "DNS",
    "whois": "WHOIS / RDAP",
    "ct": "Certificate transparency",
    "ip": "IP intelligence",
    "domain-map": "Domain relationship map",
    "breach": "Breach exposure",
    "shodan": "Shodan",
    "censys": "Censys",
    "wayback": "Wayback Machine",
    "wayback-diff": "Wayback diff",
    "dork": "Search dorks",
    "social-osint": "Social OSINT",
    "github": "GitHub",
    "rss": "RSS / news",
    "tech": "Technologies",
    "params": "URL parameters",
    "resources": "External resources",
    "change-monitor": "Change monitoring",
}

BANNER = (
    "Authorized-use notice: this report covers a target under the operator's "
    "authorization (see SCOPE.md). Public-source data only was collected; "
    "no passwords were retrieved."
)


def _table(headers: list[str], rows: list[list]) -> str:
    if not rows:
        return ""
    head = "| " + " | ".join(headers) + " |"
    divider = "|" + "|".join("---" for _ in headers) + "|"
    body = "\n".join("| " + " | ".join(str(c) for c in row) + " |" for row in rows)
    return "\n".join((head, divider, body))


def _fmt_value(value) -> str:
    if value is None:
        return ""
    if isinstance(value, bool):
        return "yes" if value else "no"
    if isinstance(value, (dict, list)):
        return json.dumps(value, default=str)[:120]
    text = str(value).replace("|", "\\|")
    return text[:200]


def section_for(tool: str, data: dict) -> str:
    """Markdown section for one tool's stored data (dict under 'data')."""
    lines = [f"## {SECTION_TITLES.get(tool, tool)}", ""]
    if tool == "crawl":
        stats = data.get("stats") or {}
        lines.append(f"Crawled `{data.get('seed')}` "
                     f"({data.get('mode')}, depth ≤ {data.get('max_depth')}): "
                     f"{stats.get('requested', 0)} requests, "
                     f"{stats.get('succeeded', 0)} ok, "
                     f"{stats.get('skipped', 0)} skipped.")
        if data.get("emails"):
            lines.append("")
            lines.append(_table(["email", "source"],
                                [[e["email"], e["source"]] for e in data["emails"][:30]]))
        if data.get("social_handles"):
            lines.append("")
            lines.append(_table(["platform", "handle", "url"],
                                [[s["platform"], s["handle"], s["url"]]
                                 for s in data["social_handles"][:30]]))
    elif tool == "emails":
        lines.append(f"{data.get('count', 0)} address(es) across "
                     f"{data.get('pages_fetched', 0)} page(s).")
        if data.get("emails"):
            lines.append("")
            lines.append(_table(["email", "source"],
                                [[e["email"], e["source"]] for e in data["emails"][:50]]))
    elif tool == "dns":
        lines.append(f"Nameservers: {', '.join(data.get('nameservers') or []) or '(none)'}.")
        rows = []
        for section, value in (data.get("sections") or {}).items():
            for record in value.get("records", []) or []:
                if isinstance(record, dict) and "value" in record:
                    rows.append([record.get("type"), record.get("name"),
                                 _fmt_value(record.get("value"))])
        lines.append("")
        lines.append(_table(["type", "name", "value"], rows[:40]))
    elif tool == "whois":
        for key in ("domain", "registrar", "registration", "expiration",
                    "nameservers", "status", "abuse_contact", "source"):
            if data.get(key):
                lines.append(f"- **{key}**: {_fmt_value(data[key])}")
    elif tool == "ct":
        lines.append(f"{data.get('cert_count', 0)} certificate(s); "
                     f"{data.get('subdomain_count', 0)} subdomains.")
        if data.get("subdomains"):
            lines.append("")
            lines.append(_table(["subdomain"], [[s] for s in data["subdomains"][:60]]))
    elif tool == "ip":
        geo = data.get("geo_ip") or {}
        lines.append(_table(["field", "value"], [
            ["ip", data.get("ip")],
            ["org", geo.get("org")],
            ["ASN", geo.get("as")],
            ["location", ", ".join(filter(None, (geo.get("city"),
                                                 geo.get("country"))))],
            ["reverse DNS", data.get("reverse_dns")],
        ]))
    elif tool == "tech":
        rows = [[t.get("category"), t.get("technology"), t.get("version", "")]
                for t in data.get("technologies") or []]
        lines.append(_table(["category", "technology", "version"], rows) or
                     "No technologies identified.")
    elif tool == "params":
        lines.append(f"{data.get('param_count', 0)} parameter(s), "
                     f"{data.get('interesting_count', 0)} flagged interesting.")
        rows = [[p.get("parameter"), "yes" if p.get("interesting") else "no",
                 p.get("occurrences")]
                for p in data.get("parameters") or []]
        lines.append("")
        lines.append(_table(["parameter", "interesting", "occurrences"], rows[:30]))
    elif tool == "wayback":
        lines.append(f"{data.get('snapshot_count', 0)} snapshot(s); "
                     f"first: {_fmt_value(data.get('first'))}; "
                     f"last: {_fmt_value(data.get('last'))}")
    elif tool == "js":
        summary = data.get("summary") or {}
        lines.append(_table(["field", "value"], [
            ["files analyzed", summary.get("files_analyzed")],
            ["unique urls", summary.get("unique_urls")],
            ["unique routes", summary.get("unique_routes")],
            ["potential secrets flagged", summary.get("potential_secrets_flagged")],
            ["source maps", summary.get("source_maps")],
        ]))
    elif tool == "endpoints":
        lines.append(f"{len(data.get('endpoints') or [])} endpoint(s).")
        rows = [[e.get("kind"), e.get("endpoint"), e.get("count")]
                for e in (data.get("endpoints") or [])[:40]]
        lines.append("")
        lines.append(_table(["kind", "endpoint", "hits"], rows))
    elif tool == "domain-map":
        lines.append(f"{data.get('node_count')} nodes / "
                     f"{data.get('edge_count')} edges "
                     f"(subdomains checked: {data.get('subdomains_checked')}, "
                     f"IPs: {data.get('ips_found')}).")
    elif tool == "social-osint":
        rows = [[p.get("platform"), p.get("exists"), p.get("url")]
                for p in data.get("profiles") or []]
        lines.append(_table(["platform", "exists", "url"], rows) or "No data.")
    else:
        # generic fallback: top-level scalars
        generic = [(k, v) for k, v in data.items()
                   if not isinstance(v, (list, dict))]
        if generic:
            lines.append(_table(["field", "value"], [[k, _fmt_value(v)]
                                                     for k, v in generic[:15]]))
        lists = [(k, v) for k, v in data.items()
                 if isinstance(v, list) and v and isinstance(v[0], (str, int))]
        for key, values in lists[:2]:
            lines.append("")
            lines.append(_table([key], [[_fmt_value(v)] for v in values[:20]]))
    return "\n".join(lines)


def build_markdown(target: str, stored: dict[str, dict]) -> str:
    parts = [
        f"# OSINT report — {target}",
        "",
        f"_Generated from {len(stored)} stored tool result(s)._",
        "",
        f"> {BANNER}",
        "",
    ]
    for tool, payload in stored.items():
        data = payload.get("data", payload) if isinstance(payload, dict) else {}
        meta = payload.get("_meta", {}) if isinstance(payload, dict) else {}
        section = section_for(tool, data if isinstance(data, dict) else {})
        parts.append(section)
        parts.append("")
        generated = meta.get("generated_at") if isinstance(meta, dict) else None
        parts.append(f"_source: `{tool}.json`"
                     + (f", generated {generated}" if generated else "") + "_")
        parts.append("")
    return "\n".join(parts).rstrip() + "\n"


def markdown_to_html(md: str) -> str:
    """Tiny renderer for the markdown subset this module emits."""
    out = ["<!doctype html><html><head><meta charset='utf-8'>",
           "<title>OSINT report</title><style>",
           "body{font-family:system-ui,sans-serif;margin:2rem auto;max-width:60rem;"
           "line-height:1.5;color:#222}",
           "table{border-collapse:collapse}td,th{border:1px solid #ccc;"
           "padding:4px 10px;font-size:.92rem}",
           "th{background:#f4f4f4;text-align:left}code{background:#f4f4f4;"
           "padding:1px 4px}",
           "blockquote{border-left:4px solid #d97706;background:#fffbeb;"
           "margin:0;padding:.5rem 1rem}",
           "</style></head><body>"]
    in_table = False
    for line in md.splitlines():
        if line.startswith("|"):
            cells = [c.strip() for c in line.strip("|").split("|")]
            if all(re.fullmatch(r"-{3,}", c) for c in cells):
                continue
            tag = "th" if not in_table else "td"
            if not in_table:
                out.append("<table>")
                in_table = True
            out.append("<tr>" + "".join(
                f"<{tag}>{html_mod.escape(c)}</{tag}>" for c in cells) + "</tr>")
            continue
        if in_table:
            out.append("</table>")
            in_table = False
        if line.startswith("### "):
            out.append(f"<h3>{html_mod.escape(line[4:])}</h3>")
        elif line.startswith("## "):
            out.append(f"<h2>{html_mod.escape(line[3:])}</h2>")
        elif line.startswith("# "):
            out.append(f"<h1>{html_mod.escape(line[2:])}</h1>")
        elif line.startswith("> "):
            out.append(f"<blockquote>{html_mod.escape(line[2:])}</blockquote>")
        elif line.startswith("- "):
            out.append(f"<li>{html_mod.escape(line[2:])}</li>")
        elif line.startswith("_") and line.endswith("_") and len(line) > 2:
            out.append(f"<p><em>{html_mod.escape(line[1:-1])}</em></p>")
        elif line.strip():
            out.append(f"<p>{html_mod.escape(line)}</p>")
    if in_table:
        out.append("</table>")
    out.append("</body></html>")
    return "\n".join(out)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--target", required=True,
                        help="target the stored results belong to (domain)")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--out", help="markdown file (default: <out-dir>/report.md)")
    parser.add_argument("--html", metavar="FILE", help="also write an HTML report")
    parser.add_argument("--stdout", action="store_true",
                        help="print the markdown instead of only writing it")


def run(args: argparse.Namespace) -> int:
    store = ResultStore(args.out_dir)
    stored = store.load_all(args.target)
    if not stored:
        fail(f"no stored results for {args.target} in {store.dir_for(args.target)} "
             f"— run crawler tools first (or `gravyard crawler recon`)")
    markdown = build_markdown(args.target, stored)
    out_path = Path(args.out) if args.out else \
        store.dir_for(args.target) / "report.md"
    out_path.parent.mkdir(parents=True, exist_ok=True)
    out_path.write_text(markdown, encoding="utf-8")
    if args.html:
        Path(args.html).write_text(markdown_to_html(markdown), encoding="utf-8")
        success(f"html report: {args.html}")
    if args.stdout or args.json:
        print(markdown)
    note(f"sections: {', '.join(sorted(SECTION_TITLES.get(t, t) for t in stored))}")
    success(f"report: {out_path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "report",
        parents=[common_flags()],
        help="aggregate stored tool results into a markdown/HTML OSINT report",
        description="OSINT report generator — reads gravyard-crawler/<target>/ "
                    "and composes a structured markdown (+optional HTML) report.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="report", parents=[common_flags()],
        description="OSINT report generator (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
