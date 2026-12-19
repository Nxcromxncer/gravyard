
from __future__ import annotations

import argparse
import json
import struct
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, note, render_record, render_rows, success


MACHINES = {2: "SPARC", 3: "x86", 8: "MIPS", 20: "PowerPC", 21: "PowerPC64",
            40: "ARM", 42: "SuperH", 50: "IA-64", 62: "x86-64",
            183: "AArch64", 243: "RISC-V"}
TYPES = {0: "NONE", 1: "REL (relocatable)", 2: "EXEC (executable)",
         3: "DYN (shared object / PIE)", 4: "CORE"}
PT_TYPES = {1: "LOAD", 2: "DYNAMIC", 3: "INTERP", 4: "NOTE", 6: "PHDR",
            7: "TLS", 0x6474e550: "GNU_EH_FRAME", 0x6474e551: "GNU_STACK",
            0x6474e552: "GNU_RELRO", 0x6474e553: "GNU_PROPERTY"}
SECTION_TYPES = {0: "NULL", 1: "PROGBITS", 2: "SYMTAB", 3: "STRTAB",
                 4: "RELA", 5: "HASH", 6: "DYNAMIC", 7: "NOTE", 8: "NOBITS",
                 9: "REL", 11: "DYNSYM", 14: "INIT_ARRAY", 15: "FINI_ARRAY",
                 0x6ffffff6: "GNU_HASH", 0x6ffffffe: "VERNEED",
                 0x6fffffff: "VERSYM", 0x6ffffffd: "VERDEF"}
BINDINGS = {0: "LOCAL", 1: "GLOBAL", 2: "WEAK"}
SYMBOL_TYPES = {0: "NOTYPE", 1: "OBJECT", 2: "FUNC", 3: "SECTION", 4: "FILE"}


class ELFFormatError(ValueError):
    pass


class ELF:
    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != b"\x7fELF":
            raise ELFFormatError("missing ELF magic")
        ei_class, ei_data = data[4], data[5]
        if ei_class == 1:
            self.bits, self.prefix = 32, "<"
        elif ei_class == 2:
            self.bits, self.prefix = 64, "<"
        else:
            raise ELFFormatError(f"unknown EI_CLASS {ei_class}")
        if ei_data == 2:
            self.prefix = ">"
        elif ei_data != 1:
            raise ELFFormatError(f"unknown EI_DATA {ei_data}")
        self.endian = "big" if self.prefix == ">" else "little"
        (self.e_type, self.e_machine, self.e_version, self.e_entry,
         self.e_phoff, self.e_shoff, self.e_flags, self.e_ehsize,
         self.e_phentsize, self.e_phnum, self.e_shentsize, self.e_shnum,
         self.e_shstrndx) = struct.unpack_from(
            self.prefix + ("HHIIIIIHHHHHH" if self.bits == 32
                           else "HHIQQQIHHHHHH"), data, 16)
        self.sections: list[dict] = []
        self._program_headers: list[dict] = []
        self._read_sections()
        self._read_program_headers()

    # -- structure ---------------------------------------------------------

    def _read_sections(self) -> None:
        if not self.e_shoff or not self.e_shnum:
            return
        fmt = self.prefix + ("IIIIIIIIII" if self.bits == 32 else "IIQQQQIIQQ")
        raw = []
        for index in range(self.e_shnum):
            offset = self.e_shoff + index * self.e_shentsize
            raw.append(struct.unpack_from(fmt, self.data, offset))
        shstr = b""
        if self.e_shstrndx < len(raw):
            entry = raw[self.e_shstrndx]
            str_off = entry[4] if self.bits == 32 else entry[4]
            str_size = entry[5]
            shstr = self.data[str_off:str_off + str_size]
        for index, entry in enumerate(raw):
            if self.bits == 32:
                name, stype, flags, addr, off, size, link, info, _align, entsize = entry
            else:
                name, stype, flags, addr, off, size, link, info, _align, entsize = entry
            section = {
                "index": index,
                "name": self._string_at(shstr, name),
                "type": SECTION_TYPES.get(stype, f"0x{stype:x}"),
                "flags": flags,
                "addr": addr, "offset": off, "size": size,
                "link": link, "info": info, "entsize": entsize,
            }
            self.sections.append(section)

    def _read_program_headers(self) -> None:
        if not self.e_phoff or not self.e_phnum:
            return
        fmt = self.prefix + ("IIIIIIII" if self.bits == 32 else "IIQQQQQQ")
        for index in range(self.e_phnum):
            offset = self.e_phoff + index * self.e_phentsize
            fields = struct.unpack_from(fmt, self.data, offset)
            if self.bits == 32:
                ptype, poff, vaddr, _paddr, filesz, memsz, flags, _align = fields
            else:
                ptype, flags, poff, vaddr, _paddr, filesz, memsz, _align = fields
            self._program_headers.append({
                "type": PT_TYPES.get(ptype, f"0x{ptype:x}"), "flags": flags,
                "offset": poff, "vaddr": vaddr, "filesz": filesz, "memsz": memsz,
            })

    @staticmethod
    def _string_at(blob: bytes, offset: int) -> str:
        end = blob.find(b"\x00", offset)
        return blob[offset:end if end != -1 else offset].decode("utf-8", "replace")

    # -- lookups -------------------------------------------------------------

    def section_by_name(self, name: str) -> dict | None:
        return next((s for s in self.sections if s["name"] == name), None)

    def section_data(self, section: dict) -> bytes:
        if section["type"] == "NOBITS":
            return b""
        return self.data[section["offset"]:section["offset"] + section["size"]]

    def string_table(self, section: dict) -> bytes:
        linked = self.sections[section["link"]] if section.get("link") else None
        return self.section_data(linked) if linked else b""

    # -- dynamic -------------------------------------------------------------

    def dynamic_entries(self) -> list[tuple[int, int]]:
        fmt = self.prefix + ("iI" if self.bits == 32 else "qQ")
        section = self.section_by_name(".dynamic")
        if section:
            data = self.section_data(section)
        else:
            dyn = next((p for p in self._program_headers
                        if p["type"] == "DYNAMIC"), None)
            data = (self.data[dyn["offset"]:dyn["offset"] + dyn["filesz"]]
                    if dyn else b"")
        entries = []
        for pos in range(0, len(data) - 7, 8 if self.bits == 64 else 8):
            tag, value = struct.unpack_from(fmt, data, pos)
            if tag == 0:
                break
            entries.append((tag, value))
        return entries

    DT = {"NEEDED": 1, "SONAME": 14, "RPATH": 15, "RUNPATH": 29}

    def dynamic_strings(self, tag: int, strtab: bytes) -> list[str]:
        return [self._string_at(strtab, value)
                for t, value in self.dynamic_entries() if t == tag]

    def needed_libraries(self) -> list[str]:
        strtab_section = self.section_by_name(".dynstr")
        strtab = self.section_data(strtab_section) if strtab_section else \
            self._dynstr_from_segment()
        return self.dynamic_strings(self.DT["NEEDED"], strtab)

    def _dynstr_from_segment(self) -> bytes:
        strvaddr = next((v for t, v in self.dynamic_entries() if t == 5), 0)
        for program in self._program_headers:
            if program["type"] == "LOAD" and program["vaddr"] <= strvaddr < \
                    program["vaddr"] + program["filesz"]:
                delta = strvaddr - program["vaddr"]
                return self.data[program["offset"] + delta:]
        return b""

    def runpath(self) -> str | None:
        strtab_section = self.section_by_name(".dynstr")
        strtab = self.section_data(strtab_section) if strtab_section else \
            self._dynstr_from_segment()
        for tag, name in ((self.DT["RUNPATH"], "RUNPATH"), (self.DT["RPATH"], "RPATH")):
            values = self.dynamic_strings(tag, strtab)
            if values:
                return values[0]
        return None

    # -- symbols ---------------------------------------------------------------

    def _parse_symbols(self, symtab_section: dict) -> list[dict]:
        data = self.section_data(symtab_section)
        strtab = self.string_table(symtab_section)
        symbols = []
        if self.bits == 64:
            fmt, size = self.prefix + "IBBHQQ", 24
        else:
            fmt, size = self.prefix + "IIIBBH", 16
        for pos in range(0, len(data) - size + 1, max(size, symtab_section["entsize"] or size)):
            if self.bits == 64:
                st_name, info, _other, _shndx, value, sym_size = \
                    struct.unpack_from(fmt, data, pos)
            else:
                st_name, value, sym_size, info, _other, _shndx = \
                    struct.unpack_from(fmt, data, pos)
            binding, stype = info >> 4, info & 0xF
            symbols.append({
                "name": self._string_at(strtab, st_name),
                "binding": BINDINGS.get(binding, str(binding)),
                "type": SYMBOL_TYPES.get(stype, str(stype)),
                "value": value, "size": sym_size,
                "section_index": _shndx,
            })
        return symbols

    def symbols(self, dynamic: bool = False) -> list[dict]:
        want = ".dynsym" if dynamic else ".symtab"
        section = self.section_by_name(want)
        return self._parse_symbols(section) if section else []

    def imports(self) -> list[dict]:
        """Undefined GLOBAL/WEAK symbols from .dynsym = dynamic imports."""
        return [s for s in self.symbols(dynamic=True)
                if s["name"] and s["type"] not in ("SECTION", "FILE")
                and self._is_undefined(s)]

    def _is_undefined(self, symbol: dict) -> bool:
        # UNDEF symbols have section index 0 and value 0
        return symbol["section_index"] == 0 and symbol["value"] == 0

    def exports(self) -> list[dict]:
        """Defined GLOBAL/WEAK symbols from .dynsym = dynamic exports."""
        return [s for s in self.symbols(dynamic=True)
                if s["name"] and s["section_index"] != 0
                and s["binding"] in ("GLOBAL", "WEAK")]

    def build_id(self) -> str | None:
        for section in self.sections:
            if section["type"] != "NOTE":
                continue
            data = self.section_data(section)
            pos = 0
            while pos + 12 <= len(data):
                namesz, descsz, ntype = struct.unpack_from(
                    self.prefix + "III", data, pos)
                name = data[pos + 12:pos + 12 + namesz].rstrip(b"\x00")
                desc_off = pos + 12 + ((namesz + 3) & ~3)
                desc = data[desc_off:desc_off + descsz]
                if name == b"GNU" and ntype == 3:
                    return desc.hex()
                pos = desc_off + ((descsz + 3) & ~3)
        return None

    def compiler_comment(self) -> str | None:
        section = self.section_by_name(".comment")
        if not section:
            return None
        raw = self.section_data(section)
        parts = [p.decode("utf-8", "replace") for p in raw.split(b"\x00") if p]
        return " | ".join(parts) if parts else None

    def debug_sections(self) -> list[str]:
        return [s["name"] for s in self.sections if s["name"].startswith(".debug")
                or s["name"] in (".symtab", ".stab", ".line", ".gnu_debuglink")]

    def section_of_address(self, address: int) -> str | None:
        for section in self.sections:
            if section["addr"] and section["addr"] <= address < \
                    section["addr"] + section["size"] and section["type"] != "NOBITS":
                return section["name"]
        return None

    def summary(self) -> dict:
        imports = self.imports()
        return {
            "bits": self.bits, "endian": self.endian,
            "type": TYPES.get(self.e_type, str(self.e_type)),
            "machine": MACHINES.get(self.e_machine, f"0x{self.e_machine:x}"),
            "entry": f"0x{self.e_entry:x}",
            "pie": self.e_type == 3,
            "stripped": self.section_by_name(".symtab") is None,
            "needed": self.needed_libraries(),
            "runpath": self.runpath(),
            "sections": [{"name": s["name"], "type": s["type"],
                          "size": s["size"], "addr": f"0x{s['addr']:x}"}
                         for s in self.sections if s["name"]],
            "imports": [s["name"] for s in imports][:200],
            "build_id": self.build_id(),
            "compiler_comment": self.compiler_comment(),
            "debug_sections": self.debug_sections(),
            "program_headers": [{"type": p["type"], "flags": p["flags"],
                                 "filesz": p["filesz"]}
                                for p in self._program_headers],
        }


def load(path) -> ELF:
    return ELF(Path(path).read_bytes())


# -- CLI -------------------------------------------------------------------

def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("file", help="ELF file (executable/shared object)")
    parser.add_argument("--sections", action="store_true",
                        help="print the section table below the summary")


def run(args: argparse.Namespace) -> int:
    try:
        binary = ELF(Path(args.file).read_bytes())
    except (ValueError, OSError) as exc:
        fail(f"cannot parse ELF: {exc}")
    record = binary.summary()
    record["file"] = args.file
    if args.json:
        print(json.dumps(record, indent=2, default=str))
    else:
        display = {k: record[k] for k in (
            "file", "bits", "endian", "type", "machine", "entry", "pie",
            "stripped", "needed", "runpath", "build_id",
            "compiler_comment", "debug_sections")}
        print(render_record(display))
        if args.sections:
            print()
            print(render_rows(record["sections"]))
        if record["stripped"]:
            note("binary is stripped (no .symtab) — function tools rely on "
                 "disassembly heuristics")
        if record["debug_sections"]:
            note(f"debug info present: {', '.join(record['debug_sections'])}")
    success(f"{record['machine']} ELF{record['bits']} "
            f"({len([s for s in binary.sections if s['name']])} named sections)")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "elf",
        parents=[common_flags()],
        help="parse ELF headers, sections, program headers, dynamic deps",
        description="ELF header parser — type/machine/entry, sections, "
                    "program headers, DT_NEEDED, build-id, .comment.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="elf", parents=[common_flags()],
        description="ELF header parser (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
