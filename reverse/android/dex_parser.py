#!/usr/bin/env python3
"""Android DEX parser — pure stdlib.

Reads the Dalvik Executable tables triage needs: string ids (MUTF-8),
type ids, proto ids, field ids, method ids and class defs with their
class_data (ULEB128-encoded field/method lists). Class/method/field names
resolve to full Java-style names (Lcom/example/Main; → com.example.Main).
"""
from __future__ import annotations

import struct

DEX_MAGIC = b"dex\n"


class DEXFormatError(ValueError):
    pass


def uleb128(data: bytes, pos: int) -> tuple[int, int]:
    result = 0
    shift = 0
    while True:
        byte = data[pos]
        pos += 1
        result |= (byte & 0x7F) << shift
        if not byte & 0x80:
            return result, pos
        shift += 7


def _read_mutf8(data: bytes, pos: int) -> tuple[str, int]:
    length, pos = uleb128(data, pos)
    end = data.find(b"\x00", pos, pos + length + 1)
    raw = data[pos:(end if end != -1 else pos + length)]
    return raw.decode("utf-8", "replace"), (end + 1 if end != -1 else pos + length)


def java_type(type_str: str) -> str:
    """Lcom/a/B; → com.a.B ; [I → int[] ; V → void."""
    depth = 0
    while type_str.startswith("["):
        depth += 1
        type_str = type_str[1:]
    if type_str.startswith("L") and type_str.endswith(";"):
        type_str = type_str[1:-1].replace("/", ".")
    primitives = {"V": "void", "Z": "boolean", "B": "byte", "S": "short",
                  "C": "char", "I": "int", "J": "long", "F": "float",
                  "D": "double"}
    type_str = primitives.get(type_str, type_str)
    return type_str + "[]" * depth


class DEX:
    def __init__(self, data: bytes):
        self.data = data
        if data[:4] != DEX_MAGIC:
            raise DEXFormatError("missing dex magic")
        (self.version, _checksum, _sha1, self.file_size, self.header_size,
         _endian, _link_size, _link_off, _map_off,
         self.string_ids_size, self.string_ids_off,
         self.type_ids_size, self.type_ids_off,
         self.proto_ids_size, self.proto_ids_off,
         self.field_ids_size, self.field_ids_off,
         self.method_ids_size, self.method_ids_off,
         self.class_defs_size, self.class_defs_off,
         _data_size, _data_off) = struct.unpack_from(
            "<4sI20sIIIIIIIIIIIIIIIIII", data, 0)

    # -- tables ---------------------------------------------------------

    def strings(self) -> list[str]:
        out = []
        for index in range(self.string_ids_size):
            item_off = struct.unpack_from(
                "<I", self.data, self.string_ids_off + index * 4)[0]
            value, _ = _read_mutf8(self.data, item_off)
            out.append(value)
        return out

    def _type_name(self, strings: list[str], type_idx: int) -> str:
        if type_idx >= self.type_ids_size:
            return "?"
        string_idx = struct.unpack_from(
            "<I", self.data, self.type_ids_off + type_idx * 4)[0]
        return java_type(strings[string_idx]) if string_idx < len(strings) else "?"

    def method_refs(self) -> list[dict]:
        strings = self.strings()
        refs = []
        for index in range(self.method_ids_size):
            class_idx, proto_idx, name_idx = struct.unpack_from(
                "<HHI", self.data, self.method_ids_off + index * 8)
            refs.append({
                "class": self._type_name(strings, class_idx),
                "name": strings[name_idx] if name_idx < len(strings) else "?",
                "proto_idx": proto_idx,
            })
        return refs

    def field_refs(self) -> list[dict]:
        strings = self.strings()
        refs = []
        for index in range(self.field_ids_size):
            class_idx, type_idx, name_idx = struct.unpack_from(
                "<HHI", self.data, self.field_ids_off + index * 8)
            refs.append({
                "class": self._type_name(strings, class_idx),
                "type": self._type_name(strings, type_idx),
                "name": strings[name_idx] if name_idx < len(strings) else "?",
            })
        return refs

    def classes(self) -> list[dict]:
        strings = self.strings()
        method_refs = self.method_refs()
        field_refs = self.field_refs()
        classes = []
        for index in range(self.class_defs_size):
            (class_idx, access_flags, _super_idx, _interfaces_off,
             _source_idx, _annotations_off, class_data_off,
             _static_values_off) = struct.unpack_from(
                "<IIIIIIII", self.data, self.class_defs_off + index * 32)
            entry = {
                "name": java_type(self._type_name(strings, class_idx)
                                  .replace(".", "/")).replace(".", "/"),
                "access_flags": f"0x{access_flags:x}",
                "methods": [],
                "fields": [],
            }
            entry["name"] = self._type_name(strings, class_idx)
            if class_data_off and class_data_off < len(self.data):
                pos = class_data_off
                static_n, pos = uleb128(self.data, pos)
                instance_n, pos = uleb128(self.data, pos)
                direct_n, pos = uleb128(self.data, pos)
                virtual_n, pos = uleb128(self.data, pos)
                for _ in range(static_n + instance_n):
                    _diff, pos = uleb128(self.data, pos)
                    _flags, pos = uleb128(self.data, pos)
                for kind, count in (("direct", direct_n),
                                    ("virtual", virtual_n)):
                    method_idx = 0
                    for _ in range(count):
                        diff, pos = uleb128(self.data, pos)
                        flags, pos = uleb128(self.data, pos)
                        _code_off, pos = uleb128(self.data, pos)
                        method_idx += diff
                        ref = method_refs[method_idx] \
                            if method_idx < len(method_refs) else {}
                        entry["methods"].append({
                            "kind": kind,
                            "name": ref.get("name", "?"),
                            "class": ref.get("class", "?"),
                            "flags": f"0x{flags:x}",
                        })
            classes.append(entry)
        return classes

    def summary(self) -> dict:
        strings = self.strings()
        packages: dict[str, int] = {}
        for entry in self.classes():
            package = entry["name"].rsplit(".", 1)[0] \
                if "." in entry["name"] else "(default)"
            packages[package] = packages.get(package, 0) + 1
        return {
            "version": self.version.decode("ascii", "replace").rstrip("\x00"),
            "file_size": self.file_size,
            "strings": self.string_ids_size,
            "types": self.type_ids_size,
            "protos": self.proto_ids_size,
            "fields": self.field_ids_size,
            "methods": self.method_ids_size,
            "classes": self.class_defs_size,
            "packages": dict(sorted(packages.items(),
                                    key=lambda kv: -kv[1])[:20]),
        }
