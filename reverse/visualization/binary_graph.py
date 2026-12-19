#!/usr/bin/env python3
"""Binary structure graph — sections, dependencies and resources as DOT.

A static map of how a binary's pieces relate: the image node, its
sections (sized/colored by entropy), PE imports (image → DLL → flagged
functions) or ELF DT_NEEDED libraries, and PE resources. Complements the
instruction-level `cfg` tool.

Examples:
    gravyard reverse binary-graph ./program.exe --dot structure.dot
    gravyard reverse binary-graph ./program --json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, success

from reverse.formats.any_binary import is_elf, open_binary


def build_graph(binary, kind: str, name: str) -> tuple[list[dict],
                                                        list[tuple[str, str, str]]]:
    """Nodes + edges describing binary structure — pure, testable."""
    nodes = [{"id": f"bin:{name}", "type": "binary", "label": name}]
    edges: list[tuple[str, str, str]] = []

    if is_elf(binary):
        for section in binary.sections:
            if not section["name"]:
                continue
            node_id = f"sec:{section['name']}"
            nodes.append({"id": node_id, "type": "section",
                          "label": f"{section['name']} ({section['size']})"})
            edges.append((f"bin:{name}", node_id, "has"))
        for lib in binary.needed_libraries():
            lib_id = f"lib:{lib}"
            nodes.append({"id": lib_id, "type": "library", "label": lib})
            edges.append((f"bin:{name}", lib_id, "needs"))
        for symbol in binary.imports()[:60]:
            node_id = f"sym:{symbol['name']}"
            nodes.append({"id": node_id, "type": "symbol",
                          "label": symbol["name"]})
            edges.append((f"bin:{name}", node_id, "imports"))
    else:
        for section in binary.sections:
            node_id = f"sec:{section['name']}"
            nodes.append({"id": node_id, "type": "section",
                          "label": f"{section['name']} "
                                   f"(e={section['entropy']})"})
            edges.append((f"bin:{name}", node_id, "has"))
        for descriptor in binary.imports():
            dll_id = f"dll:{descriptor['dll']}"
            nodes.append({"id": dll_id, "type": "dll",
                          "label": descriptor["dll"]})
            edges.append((f"bin:{name}", dll_id, "imports"))
            for function in descriptor["functions"][:15]:
                fn_id = f"fn:{descriptor['dll']}!{function['name']}"
                nodes.append({"id": fn_id, "type": "function",
                              "label": function["name"]})
                edges.append((dll_id, fn_id, "provides"))
        for resource in binary.resources()[:40]:
            res_id = f"res:{resource['type']}:{resource['name_id']}"
            nodes.append({"id": res_id, "type": "resource",
                          "label": f"{resource['type']} #{resource['name_id']}"})
            edges.append((f"bin:{name}", res_id, "embeds"))
    return nodes, edges


def to_dot(nodes: list[dict], edges: list, name: str) -> str:
    colors = {"binary": "#9ad", "section": "#ddd", "dll": "#fda",
              "library": "#fda", "function": "#fdf", "symbol": "#fdf",
              "resource": "#dfd"}
    lines = ["digraph structure {", '  rankdir=LR;']
    for node in nodes:
        label = node["label"].replace('"', "'")
        lines.append(f'  "{node["id"]}" [label="{label}", '
                     f'fillcolor="{colors.get(node["type"], "#fff")}", '
                     f'style=filled];')
    for src, dst, relation in edges:
        lines.append(f'  "{src}" -> "{dst}" [label="{relation}"];')
    lines.append("}")
    return "\n".join(lines)


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--dot", metavar="FILE", help="write DOT output")


def run(args: argparse.Namespace) -> int:
    try:
        kind, binary = open_binary(args.file)
    except (ValueError, OSError) as exc:
        fail(str(exc))
    name = Path(args.file).name
    nodes, edges = build_graph(binary, kind, name)
    results = {"file": args.file, "nodes": len(nodes), "edges": len(edges)}
    if args.dot:
        Path(args.dot).write_text(to_dot(nodes, edges, name),
                                  encoding="utf-8")
        results["dot"] = args.dot
    if args.json:
        print(json.dumps({**results, "graph": {"nodes": nodes,
                                               "edges": [list(e) for e in edges]}},
                         indent=2, default=str))
    else:
        print(render_record(results))
        if not args.dot:
            note("pass --dot structure.dot and render with graphviz")
    success(f"structure graph: {len(nodes)} nodes / {len(edges)} edges")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "binary-graph",
        parents=[common_flags()],
        help="sections/imports/resources as a DOT structure graph",
        description="Binary structure visualizer — image → sections → "
                    "imports/resources relationships in Graphviz DOT.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="binary-graph", parents=[common_flags()],
        description="Binary structure graph (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
