#!/usr/bin/env python3
"""Android binary XML (AXML) parser — pure stdlib.

Decodes the compiled AndroidManifest.xml / layout XML format aapt emits:
chunk framing, the string pool (UTF-16 and UTF-8 variants), start/end
element chunks and typed attribute values (string, boolean, int, hex,
reference). Produces a plain element tree that renders back to readable
XML text — no androguard needed for triage work.
"""
from __future__ import annotations

import struct

RES_XML_TYPE = 0x0003
RES_STRING_POOL_TYPE = 0x0001
RES_XML_START_ELEMENT = 0x0102
RES_XML_END_ELEMENT = 0x0103
RES_XML_START_NAMESPACE = 0x0100
RES_XML_END_NAMESPACE = 0x0101
RES_XML_CDATA = 0x0104
RES_XML_RESOURCE_MAP = 0x0180

VALUE_STRING = 0x03
VALUE_REFERENCE = 0x01
VALUE_INT_DEC = 0x10
VALUE_INT_HEX = 0x11
VALUE_INT_BOOLEAN = 0x12
VALUE_FLOAT = 0x04


class AXMLFormatError(ValueError):
    pass


def _parse_string_pool(data: bytes, offset: int) -> tuple[list[str], int]:
    (chunk_type, _header_size, chunk_size, string_count, _style_count,
     flags, strings_start, _styles_start) = struct.unpack_from(
        "<HHIIIIII", data, offset)
    if chunk_type != RES_STRING_POOL_TYPE:
        raise AXMLFormatError(f"expected string pool, got 0x{chunk_type:04x}")
    is_utf8 = bool(flags & 0x100)
    strings: list[str] = []
    for index in range(string_count):
        str_offset = struct.unpack_from("<I", data, offset + 28 +
                                        index * 4)[0]
        pos = offset + strings_start + str_offset
        if is_utf8:
            pos = _skip_u8_length(data, pos)      # char count
            byte_len = _read_u8_length(data, pos)  # byte count
            pos_next = pos + (2 if byte_len & 0x80 else 1)
            byte_len = byte_len & 0x7F if not byte_len & 0x80 else \
                ((byte_len & 0x7F) << 8) | data[pos + 1]
            strings.append(data[pos_next:pos_next + byte_len]
                           .decode("utf-8", "replace"))
        else:
            length = struct.unpack_from("<H", data, pos)[0]
            pos += 2
            if length & 0x8000:  # high word follows for >32767 strings
                length = ((length & 0x7FFF) << 16) | \
                    struct.unpack_from("<H", data, pos)[0]
                pos += 2
            strings.append(data[pos:pos + length * 2]
                           .decode("utf-16-le", "replace"))
    return strings, offset + chunk_size


def _read_u8_length(data: bytes, pos: int) -> int:
    return data[pos]


def _skip_u8_length(data: bytes, pos: int) -> int:
    length = data[pos]
    return pos + (2 if length & 0x80 else 1)


def _decode_value(data: bytes, pos: int, strings: list[str]) -> str:
    _size, _res0, data_type, value = struct.unpack_from("<HBBI", data, pos)
    if data_type == VALUE_STRING:
        return strings[value] if value < len(strings) else f"@string/{value}"
    if data_type == VALUE_INT_BOOLEAN:
        return "true" if value else "false"
    if data_type == VALUE_INT_HEX:
        return f"0x{value:x}"
    if data_type == VALUE_REFERENCE:
        return f"@ref/0x{value:08x}"
    if data_type == VALUE_FLOAT:
        return str(struct.unpack("<f", struct.pack("<I", value))[0])
    return str(value)  # INT_DEC and anything else numeric


def parse_axml(data: bytes) -> dict:
    """Element tree {name, attrs, children} from binary XML bytes."""
    if len(data) < 8 or struct.unpack_from("<H", data, 0)[0] != RES_XML_TYPE:
        raise AXMLFormatError("not a binary XML chunk (type 0x0003)")
    strings: list[str] = []
    pos = 8  # skip file header
    root: dict = {"name": "#document", "attrs": {}, "children": []}
    stack: list[dict] = [root]
    while pos + 8 <= len(data):
        chunk_type, _header, chunk_size = struct.unpack_from("<HHI", data, pos)
        if chunk_size <= 0 or pos + chunk_size > len(data):
            break
        if chunk_type == RES_STRING_POOL_TYPE:
            strings, pos = _parse_string_pool(data, pos)
            continue
        if chunk_type == RES_XML_START_ELEMENT:
            (_line, _comment, _ns, name_idx, _attr_start, _attr_size,
             attr_count, _id_idx, _class_idx, _style_idx) = struct.unpack_from(
                "<IIIHHHHHH", data, pos + 8)
            element = {"name": strings[name_idx] if name_idx < len(strings)
                       else f"@{name_idx}", "attrs": {}, "children": []}
            for index in range(attr_count):
                # attributes live at attrExt start (pos+16) + attributeStart(20)
                attr_pos = pos + 36 + index * 20
                _attr_ns, attr_name_idx, raw_idx = struct.unpack_from(
                    "<III", data, attr_pos)
                attr_name = strings[attr_name_idx] \
                    if attr_name_idx < len(strings) else f"@{attr_name_idx}"
                if raw_idx != 0xFFFFFFFF and raw_idx < len(strings):
                    value = strings[raw_idx]
                else:
                    value = _decode_value(data, attr_pos + 12, strings)
                element["attrs"][attr_name] = value
            stack[-1]["children"].append(element)
            stack.append(element)
        elif chunk_type == RES_XML_END_ELEMENT:
            if len(stack) > 1:
                stack.pop()
        elif chunk_type == RES_XML_CDATA:
            pass
        pos += chunk_size
    return root


def render_xml(tree: dict, indent: int = 0) -> str:
    """Readable XML text from the element tree."""
    lines = []
    for element in tree.get("children", []):
        pad = "  " * indent
        attrs = "".join(f' {key}="{value}"'
                        for key, value in element["attrs"].items())
        if element["children"]:
            lines.append(f"{pad}<{element['name']}{attrs}>")
            lines.append(render_xml(element, indent + 1))
            lines.append(f"{pad}</{element['name']}>")
        else:
            lines.append(f"{pad}<{element['name']}{attrs}/>")
    return "\n".join(lines)


def find_elements(tree: dict, name: str) -> list[dict]:
    """All descendant elements with a tag name (e.g. 'uses-permission')."""
    found = []
    for element in tree.get("children", []):
        if element["name"] == name:
            found.append(element)
        found.extend(find_elements(element, name))
    return found


def manifest_from_apk(apk_path) -> bytes:
    import zipfile
    with zipfile.ZipFile(apk_path) as bundle:
        return bundle.read("AndroidManifest.xml")
