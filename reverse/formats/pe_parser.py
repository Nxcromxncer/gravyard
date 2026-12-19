#!/usr/bin/env python3
"""PE parser for gravyard reverse — headers, sections, imports, exports,
resources, debug directory and the Rich header, in pure stdlib.

Everything is exposed as pure functions over bytes so tests can feed
crafted buffers; the CLI tools (pe, imports, resources, ...) layer on top.

Format notes kept internal:
- RVAs are mapped to file offsets via the section table
- imports walk the import descriptors + thunks (PE32 4-byte / PE32+ 8-byte)
- resources walk the 3-level directory tree (type/name/language)
- the Rich header (MSVC) is XOR-decoded with the key stored after "Rich"
"""
from __future__ import annotations

import argparse
import json
import struct
import sys
import time
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success, warn

MACHINES = {0x14C: "i386", 0x8664: "x86-64", 0xAA64: "ARM64", 0x1C0: "ARM",
            0x1C4: "ARM Thumb-2", 0x200: "IA64", 0x5032: "RISC-V 32",
            0x5064: "RISC-V 64"}
SUBSYSTEMS = {1: "native", 2: "Windows GUI", 3: "Windows console",
              5: "OS/2", 7: "POSIX", 9: "Windows CE", 10: "EFI application",
              11: "EFI boot driver", 12: "EFI runtime driver",
              13: "EFI ROM", 14: "Xbox", 16: "Windows boot application"}
DIRECTORY_NAMES = ("export", "import", "resource", "exception", "security",
                   "base-relocation", "debug", "architecture", "global-ptr",
                   "tls", "load-config", "bound-import", "IAT", "delay-import",
                   "CLR (.NET)", "reserved")

SECTION_FLAGS = ((0x20, "code"), (0x40, "initialized-data"),
                 (0x80, "uninitialized-data"), (0x02000000, "discardable"),
                 (0x20000000, "execute"), (0x40000000, "read"),
                 (0x80000000, "write"))

RESOURCE_TYPES = {1: "CURSOR", 2: "BITMAP", 3: "ICON", 4: "MENU", 5: "DIALOG",
                  6: "STRING", 7: "FONTDIR", 8: "FONT", 9: "ACCELERATOR",
                  10: "RCDATA", 11: "MESSAGETABLE", 12: "GROUP_CURSOR",
                  14: "GROUP_ICON", 16: "VERSION", 23: "HTML", 24: "MANIFEST"}


class PEFormatError(ValueError):
    pass


def shannon(data: bytes) -> float:
    if not data:
        return 0.0
    from collections import Counter
    from math import log2
    counts = Counter(data)
    total = len(data)
    return -sum((c / total) * log2(c / total) for c in counts.values())


class PE:
    """Parsed PE32/PE32+ image over raw bytes."""

    def __init__(self, data: bytes):
        self.data = data
        if data[:2] != b"MZ":
            raise PEFormatError("missing MZ signature")
        try:
            self.lfanew = struct.unpack_from("<I", data, 0x3C)[0]
        except struct.error as exc:
            raise PEFormatError(f"truncated DOS header: {exc}") from exc
        if data[self.lfanew:self.lfanew + 4] != b"PE\x00\x00":
            raise PEFormatError("missing PE\\0\\0 signature")
        (self.machine, self.num_sections, self.timestamp,
         self.coff_sym_ptr, self.coff_sym_count, self.size_of_opt,
         self.characteristics) = \
            struct.unpack_from("<HHIIIHH", data, self.lfanew + 4)
        opt = self.lfanew + 24
        opt_magic = struct.unpack_from("<H", data, opt)[0]
        if opt_magic == 0x20B:
            self.bits = 64
            dd_off, num_dd_off = opt + 112, opt + 108
        elif opt_magic == 0x10B:
            self.bits = 32
            dd_off, num_dd_off = opt + 96, opt + 92
        else:
            raise PEFormatError(f"unknown optional-header magic 0x{opt_magic:x}")
        # field offsets are identical through entry point; base width differs
        self.linker_major, self.linker_minor = data[opt + 2], data[opt + 3]
        self.size_of_code = struct.unpack_from("<I", data, opt + 4)[0]
        self.entry_rva = struct.unpack_from("<I", data, opt + 16)[0]
        self.image_base = struct.unpack_from(
            "<Q" if self.bits == 64 else "<I", data, opt + 24)[0]
        self.subsystem = struct.unpack_from("<H", data, opt + 68)[0]
        num_dirs = struct.unpack_from("<I", data, num_dd_off)[0]
        self.directories: list[dict] = []
        for index in range(min(num_dirs, 16)):
            rva, size = struct.unpack_from("<II", data, dd_off + index * 8)
            self.directories.append({"name": DIRECTORY_NAMES[index],
                                     "rva": rva, "size": size})
        self.sections: list[dict] = []
        sh_off = opt + self.size_of_opt
        for index in range(self.num_sections):
            (raw_name, vsize, vaddr, rawsize, rawptr,
             _relocs, _lineno, _nrelocs, _nlines, flags) = struct.unpack_from(
                "<8sIIIIIIHHI", data, sh_off + index * 40)
            name = raw_name.rstrip(b"\x00").decode("ascii", "replace")
            raw = self.data[rawptr:rawptr + rawsize]
            self.sections.append({
                "name": name, "virtual_size": vsize, "virtual_address": vaddr,
                "raw_size": rawsize, "raw_ptr": rawptr, "flags": flags,
                "traits": [label for bit, label in SECTION_FLAGS if flags & bit],
                "entropy": round(shannon(raw), 3) if rawsize else 0.0,
                "writable_exec": bool(flags & 0x20000000 and flags & 0x80000000),
            })

    # -- helpers -----------------------------------------------------------

    def rva_to_offset(self, rva: int) -> int | None:
        for section in self.sections:
            span = max(section["virtual_size"], section["raw_size"])
            if section["virtual_address"] <= rva < section["virtual_address"] + span:
                delta = rva - section["virtual_address"]
                offset = section["raw_ptr"] + delta
                if offset < len(self.data):
                    return offset
        return None

    def cstring(self, offset: int, limit: int = 512) -> str:
        end = self.data.find(b"\x00", offset, offset + limit)
        return self.data[offset:end if end != -1 else offset + limit].decode(
            "utf-8", "replace")

    def dir_rva(self, name: str) -> int | None:
        for directory in self.directories:
            if directory["name"] == name and directory["rva"]:
                return directory["rva"]
        return None

    # -- structure parsers ---------------------------------------------------

    def imports(self) -> list[dict]:
        """[{dll, functions: [{name, ordinal, hint}], thunk_rva}]"""
        base = self.dir_rva("import")
        if base is None:
            return []
        offset = self.rva_to_offset(base)
        if offset is None:
            return []
        thunk_size = 8 if self.bits == 64 else 4
        ordinal_flag = 0x8000000000000000 if self.bits == 64 else 0x80000000
        result = []
        for index in range(64):  # hard cap: descriptors are 20 bytes each
            entry = offset + index * 20
            (original_thunk, _ts, _fwd, name_rva, first_thunk) = \
                struct.unpack_from("<IIIII", self.data, entry)
            if not (original_thunk or name_rva or first_thunk):
                break
            name_off = self.rva_to_offset(name_rva)
            dll = self.cstring(name_off) if name_off else f"rva:{name_rva:#x}"
            functions = []
            walk = self.rva_to_offset(original_thunk or first_thunk)
            if walk is not None:
                for thunk_index in range(4096):
                    thunk = walk + thunk_index * thunk_size
                    if thunk + thunk_size > len(self.data):
                        break
                    if self.bits == 64:
                        value = struct.unpack_from("<Q", self.data, thunk)[0]
                    else:
                        value = struct.unpack_from("<I", self.data, thunk)[0]
                    if value == 0:
                        break
                    if value & ordinal_flag:
                        functions.append({"name": f"#{value & 0xFFFF}",
                                          "ordinal": value & 0xFFFF, "hint": None})
                    else:
                        name_off = self.rva_to_offset(value & 0x7FFFFFFF)
                        if name_off is None:
                            functions.append({"name": "?", "ordinal": None,
                                              "hint": None})
                        else:
                            hint = struct.unpack_from("<H", self.data, name_off)[0]
                            functions.append({
                                "name": self.cstring(name_off + 2),
                                "ordinal": None, "hint": hint})
            result.append({"dll": dll, "functions": functions,
                           "thunk_rva": first_thunk})
        return result

    def exports(self) -> dict | None:
        base = self.dir_rva("export")
        if base is None:
            return None
        offset = self.rva_to_offset(base)
        if offset is None:
            return None
        (_chars, _ts, _maj, _min, name_rva, ordinal_base, n_functions,
         n_names, addr_functions, addr_names, addr_ordinals) = \
            struct.unpack_from("<IIHHIIIIIII", self.data, offset)
        dll_name_off = self.rva_to_offset(name_rva)
        names = []
        names_off = self.rva_to_offset(addr_names)
        ords_off = self.rva_to_offset(addr_ordinals)
        funcs_off = self.rva_to_offset(addr_functions)
        if names_off and ords_off and funcs_off:
            for index in range(min(n_names, 65535)):
                name_ptr = struct.unpack_from("<I", self.data,
                                              names_off + index * 4)[0]
                name_off = self.rva_to_offset(name_ptr)
                ordinal_index = struct.unpack_from(
                    "<H", self.data, ords_off + index * 2)[0]
                function_rva = struct.unpack_from(
                    "<I", self.data, funcs_off + ordinal_index * 4)[0]
                names.append({
                    "name": self.cstring(name_off) if name_off else "?",
                    "ordinal": ordinal_base + ordinal_index,
                    "rva": function_rva,
                })
        return {"dll_name": self.cstring(dll_name_off) if dll_name_off else "",
                "ordinal_base": ordinal_base, "functions": n_functions,
                "names": names[:500]}

    def resources(self) -> list[dict]:
        """Flattened resource tree: [{type, name, language, rva, size}]."""
        base = self.dir_rva("resource")
        if base is None:
            return []
        root = self.rva_to_offset(base)
        if root is None:
            return []
        out: list[dict] = []

        def walk(offset: int, level: int, path: list) -> None:
            if level > 3 or offset + 16 > len(self.data):
                return
            _chars, _ts, _maj, _min, n_named, n_ids = struct.unpack_from(
                "<IIHHHH", self.data, offset)
            for index in range(min(n_named + n_ids, 4096)):
                entry = offset + 16 + index * 8
                name_id, value = struct.unpack_from("<II", self.data, entry)
                if value & 0x80000000:  # subdirectory
                    walk(root + (value & 0x7FFFFFFF), level + 1, path + [name_id])
                    continue
                # data entry: dataRVA, size, codepage, reserved
                if entry + 16 > len(self.data):
                    continue
                data_rva, size, _cp, _res = struct.unpack_from(
                    "<IIII", self.data, entry)
                out.append({"path": tuple(path + [name_id]), "rva": data_rva,
                            "size": size})

        walk(root, 0, [])
        result = []
        for entry in out:
            path = list(entry["path"])
            rtype = path[0] if path else 0
            type_name = RESOURCE_TYPES.get(rtype, f"type:{rtype:#x}"
                            if rtype & 0x80000000 is False or rtype < 0x80000000
                            else "named")
            name = path[1] if len(path) > 1 else 0
            result.append({
                "type": type_name, "name_id": name,
                "language": path[2] if len(path) > 2 else None,
                "rva": entry["rva"], "size": entry["size"],
                "offset": self.rva_to_offset(entry["rva"]),
            })
        return result

    def debug_entries(self) -> list[dict]:
        base = self.dir_rva("debug")
        if base is None:
            return []
        offset = self.rva_to_offset(base)
        if offset is None:
            return []
        DEBUG_TYPES = {1: "COFF", 2: "CODEVIEW", 12: "POGO", 13: "ILTCG",
                       16: "REPRO", 20: "EXDLLCHARACTERISTICS"}
        entries = []
        for index in range(64):
            entry = offset + index * 28
            if entry + 28 > len(self.data):
                break
            (_chars, _ts, _maj, _min, dtype, size,
             _addr, ptr) = struct.unpack_from("<IIHHIIII", self.data, entry)
            if not (dtype or size):
                break
            record = {"type": DEBUG_TYPES.get(dtype, str(dtype)),
                      "size": size, "file_offset": ptr}
            if dtype == 2 and ptr + 24 <= len(self.data):
                magic = self.data[ptr:ptr + 4]
                if magic == b"RSDS":
                    guid = self.data[ptr + 4:ptr + 20].hex().upper()
                    age = struct.unpack_from("<I", self.data, ptr + 20)[0]
                    record["pdb"] = self.cstring(ptr + 24)
                    record["guid"] = f"{{{guid[:8]}-{guid[8:12]}-{guid[12:16]}-{guid[16:]}}}"
                    record["age"] = age
                elif magic == b"NB10":
                    record["pdb"] = self.cstring(ptr + 16)
            entries.append(record)
        return entries

    def rich_header(self) -> dict | None:
        """Decode the MSVC Rich header (compiler/tool versions)."""
        rich_at = self.data.find(b"Rich", 0x40, self.lfanew)
        if rich_at == -1:
            return None
        key = struct.unpack_from("<I", self.data, rich_at + 4)[0]
        if not key:
            return None
        prodids: dict[str, int] = {}
        valid = False
        for pos in range(0x40, rich_at - 4, 4):
            value = struct.unpack_from("<I", self.data, pos)[0] ^ key
            if value == 0x536E6144:  # "DanS"
                valid = True
                continue
            if not valid or value == 0:
                continue
            prodid, count = value >> 16, value & 0xFFFF
            if prodid:
                prodids[f"0x{prodid:04x}"] = prodids.get(f"0x{prodid:04x}", 0) + count
        if not valid:
            return None
        return {"key": f"0x{key:08x}", "tool_ids": prodids}

    def overlay(self) -> dict:
        end = 0
        for section in self.sections:
            if section["raw_size"]:
                end = max(end, section["raw_ptr"] + section["raw_size"])
        return {"offset": end, "size": max(0, len(self.data) - end)}

    def summary(self) -> dict:
        rich = self.rich_header()
        imports = self.imports()
        return {
            "bits": self.bits,
            "machine": MACHINES.get(self.machine, f"0x{self.machine:04x}"),
            "subsystem": SUBSYSTEMS.get(self.subsystem, str(self.subsystem)),
            "entry_rva": f"0x{self.entry_rva:x}",
            "image_base": f"0x{self.image_base:x}",
            "linker": f"{self.linker_major}.{self.linker_minor}",
            "timestamp": self.timestamp,
            "dll": bool(self.characteristics & 0x2000),
            "sections": [{k: s[k] for k in ("name", "virtual_size", "raw_size",
                                            "entropy", "traits", "writable_exec")}
                         for s in self.sections],
            "directories": [d for d in self.directories if d["rva"]],
            "import_dlls": len(imports),
            "import_functions": sum(len(d["functions"]) for d in imports),
            "rich_header": rich,
            "net_assembly": bool(self.dir_rva("CLR (.NET)")),
            "overlay": self.overlay(),
        }


def load(path) -> PE:
    return PE(Path(path).read_bytes())


# -- CLI -------------------------------------------------------------------

def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="PE file (.exe/.dll/.sys)")
    parser.add_argument("--sections", action="store_true",
                        help="print the section table below the summary")


def run(args: argparse.Namespace) -> int:
    try:
        binary = PE(Path(args.file).read_bytes())
    except (ValueError, OSError) as exc:
        fail(f"cannot parse PE: {exc}")
    record = binary.summary()
    record["file"] = args.file
    if binary.timestamp:
        record["compiled_at"] = time.strftime(
            "%Y-%m-%d %H:%M:%S UTC", time.gmtime(binary.timestamp))
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        display = {k: record[k] for k in (
            "file", "bits", "machine", "subsystem", "entry_rva", "image_base",
            "linker", "compiled_at", "dll", "net_assembly",
            "import_dlls", "import_functions", "overlay", "rich_header")}
        print(render_record(display))
        if binary.dir_rva("CLR (.NET)"):
            note(".NET assembly detected — inspect with dnSpy/ILSpy for IL")
        if args.sections and binary.sections:
            print()
            print(render_rows(record["sections"]))
        suspicious = [s for s in binary.sections
                      if s["writable_exec"] or (s["entropy"] > 7.2 and s["raw_size"] > 0
                                                and s["name"] not in (".rsrc",))]
        if suspicious:
            warn(f"{len(suspicious)} section(s) with writable+executable or "
                 f"high-entropy content: "
                 f"{', '.join(s['name'] for s in suspicious)} — run "
                 f"`gravyard reverse packer`")
    success(f"{record['machine']} PE{record['bits']} "
            f"({len(binary.sections)} sections)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "pe",
        parents=[common_flags()],
        help="parse PE headers, sections, directories, Rich header",
        description="PE header parser — full header/section/directory view of "
                    "a Windows executable (static parse, never executed).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="pe", parents=[common_flags()],
        description="PE header parser (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
