#!/usr/bin/env python3
"""Function-level diffing used by patch analysis (`diff --patch`).

Compares named regions (ELF symtab functions / PE export-sized chunks)
between two versions of a binary: same-name functions whose bytes changed,
added and removed functions. Sizes normalize minor build-noise via the
n-gram similarity from reverse.diffing.similarity.
"""
from __future__ import annotations

from reverse.diffing.similarity import ngram_similarity


def functions_of(binary, kind: str) -> dict[str, tuple[int, bytes]]:
    """{name: (size, bytes)} from symtab (ELF) or exports+sections (PE)."""
    out: dict[str, tuple[int, bytes]] = {}
    if kind == "elf":
        for symbol in binary.symbols():
            if symbol["type"] != "FUNC" or not symbol["name"] or not symbol["size"]:
                continue
            section = None
            for candidate in binary.sections:
                if candidate["addr"] and candidate["addr"] <= symbol["value"] < \
                        candidate["addr"] + candidate["size"]:
                    section = candidate
                    break
            if not section or section["type"] == "NOBITS":
                continue
            offset = section["offset"] + (symbol["value"] - section["addr"])
            blob = binary.data[offset:offset + symbol["size"]]
            out[symbol["name"]] = (symbol["size"], blob)
    else:
        exports = binary.exports()
        if not exports:
            return out
        text = next((s for s in binary.sections
                     if s["name"].lower() in (".text", "code")), None)
        if not text:
            return out
        blob = binary.data[text["raw_ptr"]:text["raw_ptr"] + text["raw_size"]]
        per = max(64, len(blob) // max(1, len(exports["names"])))
        for index, entry in enumerate(exports["names"]):
            chunk = blob[index * per:(index + 1) * per]
            out[entry["name"]] = (len(chunk), chunk)
    return out


def diff_functions(old: dict[str, tuple[int, bytes]],
                   new: dict[str, tuple[int, bytes]]) -> dict:
    """Same-name byte changes + added/removed names — pure, testable."""
    common = sorted(set(old) & set(new))
    changed, unchanged = [], []
    for name in common:
        old_size, old_bytes = old[name]
        new_size, new_bytes = new[name]
        if old_bytes == new_bytes:
            unchanged.append(name)
            continue
        similarity = ngram_similarity(old_bytes, new_bytes, n=8)
        changed.append({
            "name": name,
            "old_size": old_size,
            "new_size": new_size,
            "similarity": similarity,
            "delta_bytes": new_size - old_size,
        })
    changed.sort(key=lambda c: c["similarity"])
    return {
        "changed": changed,
        "unchanged": len(unchanged),
        "added": sorted(set(new) - set(old)),
        "removed": sorted(set(old) - set(new)),
        "compared": len(common),
    }
