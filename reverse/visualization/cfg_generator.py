#!/usr/bin/env python3
"""Control-flow graph generator — basic blocks and edges to DOT/GraphML.

Splits a code region (or a single function at --start) into basic blocks
(terminated by branches/ret), connects them (jcc: conditional edge +
fallthrough; jmp: direct; call: external node), and emits Graphviz DOT
always, GraphML too when networkx is installed.

Capstone supplies instructions; block/edge construction here is pure and
unit-tested with synthetic instruction lists.

Examples:
    gravyard reverse cfg ./crackme
    gravyard reverse cfg ./crackme --start 0x401960 --length 400 \
        --dot cfg.dot --graphml cfg.graphml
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
from core.output import fail, note, render_record, success

from reverse.disassembly.capstone_wrapper import (
    arch_mode, disassemble_region, require_capstone, resolve_target,
)

TERMINATORS = ("jmp", "ret", "jmpfar")
CONDITIONAL = ("je", "jne", "jz", "jnz", "jg", "jl", "jge", "jle", "ja",
               "jb", "jae", "jbe", "js", "jns", "jc", "jnc", "jo", "jno",
               "jp", "jnp", "jcxz", "jecxz", "jrcxz", "loop", "loope",
               "loopne")
CALLS = ("call", "callfar")


def _target(text: str) -> int | None:
    match = re.match(r"(?:jmp|call|j\w+|loop\w*)\s+(0x[0-9a-f]+)", text)
    return int(match.group(1), 16) if match else None


def build_blocks(instructions: list[dict]) -> tuple[dict[int, list[dict]],
                                                    list[int]]:
    """Group instructions into basic blocks — pure, unit-testable."""
    if not instructions:
        return {}, []
    addresses = [int(ins["addr"], 16) for ins in instructions]
    index_of = {addr: i for i, addr in enumerate(addresses)}
    leaders: set[int] = {addresses[0]}
    for i, ins in enumerate(instructions):
        text = f"{ins['mnemonic']} {ins['operands']}"
        target = _target(text)
        if target and target in index_of and \
                ins["mnemonic"] not in CALLS:
            leaders.add(target)
        if i + 1 < len(instructions) and (
                ins["mnemonic"] in TERMINATORS or
                ins["mnemonic"] in CONDITIONAL or
                target is not None):
            leaders.add(addresses[i + 1])
    blocks: dict[int, list[dict]] = {}
    order: list[int] = []
    current_key = None
    for i, ins in enumerate(instructions):
        addr = addresses[i]
        if addr in leaders:
            current_key = addr
            blocks[current_key] = []
            order.append(current_key)
        if current_key is not None:
            blocks[current_key].append(ins)
    return blocks, order


def build_edges(instructions: list[dict], blocks: dict[int, list[dict]],
                order: list[int]) -> list[tuple[int, int, str]]:
    """(from, to, kind) edges: cond / jump / fall / call — pure."""
    if not order:
        return []
    block_end: dict[int, int] = {}
    for key in order:
        last = blocks[key][-1]
        block_end[key] = int(last["addr"], 16)
    position_in_block = {addr: key for key in order
                         for addr in [int(ins["addr"], 16)
                                      for ins in blocks[key]]}
    edges: list[tuple[int, int, str]] = []
    for i, key in enumerate(order):
        last = blocks[key][-1]
        text = f"{last['mnemonic']} {last['operands']}"
        target = _target(text)
        target_block = None
        if target is not None and target in position_in_block:
            target_block = position_in_block[target]
        if last["mnemonic"] in CALLS:
            if target_block is not None:
                edges.append((key, target_block, "call"))
            if i + 1 < len(order):
                edges.append((key, order[i + 1], "fall"))
        elif last["mnemonic"] in TERMINATORS:
            if last["mnemonic"] == "jmp" and target_block is not None:
                edges.append((key, target_block, "jump"))
            # ret / far jumps: no successors
        elif last["mnemonic"] in CONDITIONAL:
            if target_block is not None:
                edges.append((key, target_block, "cond"))
            if i + 1 < len(order):
                edges.append((key, order[i + 1], "fall"))
        else:
            if i + 1 < len(order):
                edges.append((key, order[i + 1], "fall"))
    return edges


def to_dot(blocks: dict, edges: list, label_max: int = 4) -> str:
    """Graphviz DOT text — pure, unit-testable."""
    lines = ["digraph cfg {", '  rankdir=TB; node [shape=box, fontname="monospace"];']
    for key in sorted(blocks):
        insns = blocks[key]
        label = "\\l".join(f"{i['mnemonic']} {i['operands']}"[:40]
                           for i in insns[:label_max])
        suffix = "\\l..." if len(insns) > label_max else "\\l"
        attrs = ' style=filled fillcolor="#fdd"' if insns[-1][
            "mnemonic"].startswith("ret") else ""
        lines.append(f'  b{key:x} [label="{label}{suffix}"{attrs}];')
    for src, dst, kind in edges:
        style = {"cond": ' [color=orange, label="T"]',
                 "call": ' [color=gray, style=dashed, label="call"]',
                 "jump": "", "fall": ' [label="F"]'}[kind]
        lines.append(f"  b{src:x} -> b{dst:x}{style};")
    lines.append("}")
    return "\n".join(lines)


def to_graphml(blocks: dict, edges: list, path: Path) -> bool:
    try:
        import networkx  # optional extra
    except ModuleNotFoundError:
        return False
    graph = networkx.DiGraph()
    for key, insns in blocks.items():
        graph.add_node(f"b{key:x}", instructions=len(insns),
                       terminator=insns[-1]["mnemonic"])
    for src, dst, kind in edges:
        graph.add_edge(f"b{src:x}", f"b{dst:x}", kind=kind)
    networkx.write_graphml(graph, path)
    return True


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE or ELF file")
    parser.add_argument("--start", help="function address (0x..) — default: entry/.text")
    parser.add_argument("--length", type=int, default=2048,
                        help="bytes to analyze (default 2048)")
    parser.add_argument("--dot", metavar="FILE", help="write DOT output")
    parser.add_argument("--graphml", metavar="FILE",
                        help="write GraphML (needs networkx)")


def run(args: argparse.Namespace) -> int:
    require_capstone()
    data, offset, size, base, kind, binary = resolve_target(
        args.file, args.start, args.length)
    arch, mode, label = arch_mode(binary, kind, None)
    instructions = disassemble_region(data, offset, size, base, arch, mode)
    blocks, order = build_blocks(instructions)
    edges = build_edges(instructions, blocks, order)
    results = {"file": args.file, "arch": label,
               "instructions": len(instructions),
               "blocks": len(blocks), "edges": len(edges)}
    if args.dot:
        Path(args.dot).write_text(to_dot(blocks, edges), encoding="utf-8")
        results["dot"] = args.dot
    if args.graphml:
        if to_graphml(blocks, edges, Path(args.graphml)):
            results["graphml"] = args.graphml
        else:
            note("--graphml needs networkx; DOT still written" if args.dot
                 else "--graphml needs networkx (pip install networkx)")
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record(results))
        if not args.dot and not args.graphml:
            note("no output file given — pass --dot cfg.dot and open in "
                 "Graphviz/xdot")
    success(f"cfg: {len(blocks)} blocks / {len(edges)} edges")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "cfg",
        parents=[common_flags()],
        help="control-flow graph of a code region (DOT/GraphML)",
        description="CFG generator — basic blocks + branch edges from "
                    "capstone disassembly; Graphviz DOT output.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="cfg", parents=[common_flags()],
        description="Control-flow graph generator (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
