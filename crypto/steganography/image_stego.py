#!/usr/bin/env python3
"""Image steganography: hide and extract messages in PNG/BMP LSBs.

Three workflows when you have a message to hide:
1. message -> image    just pass --msg: a random-noise cover image is
                       generated, sized to fit, and the message is embedded
2. hide in your image  --msg "..." --image cover.png hides it inside YOUR
                       picture (capacity checked up front)
3. interactive         pass neither --image nor --generate and the tool asks
                       for a cover path (blank answer generates one)

Payload format: magic "GRYS" + 4-byte big-endian length + message. An
optional --passphrase XOR-scrambles the whole payload with a SHA-256
keystream — extraction without the right passphrase fails cleanly on the
magic. The message lives in the least-significant bit of every RGB channel
byte, so use LOSSLESS formats only (JPEG re-compression destroys LSBs).

Detection (`analyze`) is a heuristic: per-bit-plane balance plus the entropy
of the LSB plane. LSB stego raises LSB-plane entropy toward 8 bits/byte
while higher planes keep the image's structure — genuine noise is high
everywhere, clean photos low in the LSB plane.

Requires the `Pillow` package (pip install "gravyard[crypto]").

Examples:
    gravyard crypto stego hide --msg "meet at dawn"                # msg -> image
    gravyard crypto stego hide --msg "secret" --image pic.png      # hide in pic
    gravyard crypto stego hide --msg "secret" --passphrase pepper
    gravyard crypto stego extract --image pic-stego.png
    gravyard crypto stego analyze --image suspicious.png
"""
from __future__ import annotations

import argparse
import hashlib
import json
import math
import secrets
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success, warn

MAGIC = b"GRYS"
HEADER_LEN = len(MAGIC) + 4  # magic + 32-bit payload length
LOSSLESS = {"PNG", "BMP"}


def _require_pillow():
    try:
        from PIL import Image  # noqa: F401
    except ModuleNotFoundError:
        fail("stego needs the 'Pillow' package: pip install 'gravyard[crypto]' or pip install Pillow")


def _keystream(passphrase: str, length: int) -> bytes:
    """SHA-256 counter-mode keystream from a passphrase."""
    out = bytearray()
    counter = 0
    while len(out) < length:
        out.extend(hashlib.sha256(f"{passphrase}:{counter}".encode()).digest())
        counter += 1
    return bytes(out[:length])


def _scramble(payload: bytes, passphrase: str | None) -> bytes:
    if not passphrase:
        return payload
    stream = _keystream(passphrase, len(payload))
    return bytes(a ^ b for a, b in zip(payload, stream))


def _build_payload(message: bytes, passphrase: str | None) -> bytes:
    payload = MAGIC + len(message).to_bytes(4, "big") + message
    return _scramble(payload, passphrase)


def _generate_cover(payload_len: int) -> "PIL.Image.Image":
    """Random-noise RGB cover sized to fit the payload (noise hides LSBs well)."""
    from PIL import Image

    pixels_needed = math.ceil(payload_len * 8 / 3)
    side = math.ceil(math.sqrt(pixels_needed))
    raw = secrets.token_bytes(side * side * 3)
    return Image.frombytes("RGB", (side, side), raw)


def _load_cover(path: Path):
    from PIL import Image

    if not path.is_file():
        fail(f"no such image: {path}")
    image = Image.open(path)
    if image.format == "JPEG":
        fail("JPEG is lossy — LSB data would be destroyed on save; use PNG or BMP")
    if image.mode != "RGB":
        if image.mode == "RGBA":
            warn("alpha channel dropped (flattened to RGB)")
        image = image.convert("RGB")
    return image


def _embed(image, payload: bytes):
    raw = bytearray(image.tobytes())
    if len(payload) * 8 > len(raw):
        needed_px = math.ceil(len(payload) * 8 / 3)
        side = math.ceil(math.sqrt(needed_px))
        fail(f"cover too small: capacity {len(raw) // 8} bytes, payload {len(payload)} bytes "
             f"(need ~{side}x{side} px or a shorter message)")
    for i, byte in enumerate(payload):
        for bit in range(8):
            offset = i * 8 + bit
            raw[offset] = (raw[offset] & 0xFE) | ((byte >> (7 - bit)) & 1)
    from PIL import Image

    return Image.frombytes("RGB", image.size, bytes(raw))


def _lsb_stream(raw: bytes) -> bytes:
    """Pack the LSB of every byte into a dense byte stream.

    Extraction reads the whole stream (the payload length is itself
    scrambled when a passphrase was used), so this touches every channel
    byte — large images take a few seconds.
    """
    out = bytearray(len(raw) // 8)
    for i in range(len(out)):
        base = i * 8
        out[i] = ((raw[base] & 1) << 7) | ((raw[base + 1] & 1) << 6) | \
                 ((raw[base + 2] & 1) << 5) | ((raw[base + 3] & 1) << 4) | \
                 ((raw[base + 4] & 1) << 3) | ((raw[base + 5] & 1) << 2) | \
                 ((raw[base + 6] & 1) << 1) | (raw[base + 7] & 1)
    return bytes(out)


def _pack_lsb_plane(raw: bytes) -> bytes:
    """Pack every 8 consecutive LSBs into one byte (for entropy analysis)."""
    out = bytearray(len(raw) // 8)
    acc, nbits = 0, 0
    index = 0
    for byte in raw:
        acc = (acc << 1) | (byte & 1)
        nbits += 1
        if nbits == 8:
            out[index] = acc
            index += 1
            acc, nbits = 0, 0
    return bytes(out[:index])


def _shannon(counts: dict, total: int) -> float:
    if total <= 0:
        return 0.0
    return -sum((c / total) * math.log2(c / total) for c in counts.values())


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("action", choices=("hide", "extract", "analyze"))
    parser.add_argument("--msg", help="the message to hide")
    parser.add_argument("--msg-file", type=Path, help="hide: read the message from a file")
    parser.add_argument("--image", type=Path, help="hide: cover image (PNG/BMP); extract/analyze: the image")
    parser.add_argument("-o", "--out", type=Path, help="hide: output path (default: <cover|-stego>.png)")
    parser.add_argument("--generate", action="store_true", help="hide: always generate a noise cover")
    parser.add_argument("--passphrase", help="optional scrambling passphrase")
    parser.add_argument("--show-msg", action="store_true", help="extract: hide the message from stdout, print only stats")


def _message_bytes(args) -> bytes:
    if args.msg is not None:
        return args.msg.encode("utf-8")
    if args.msg_file:
        if not args.msg_file.is_file():
            fail(f"no such file: {args.msg_file}")
        return args.msg_file.read_bytes()
    fail("hide needs --msg TEXT or --msg-file FILE")


def _resolve_cover(args):
    """The three workflows: --image given, --generate forced, or ask."""
    if args.image:
        return _load_cover(args.image)
    if args.generate:
        return None
    # the prompt goes to stderr — stdout carries results (and --json)
    sys.stderr.write("Cover image path (blank = generate a noise cover for me): ")
    sys.stderr.flush()
    try:
        answer = input().strip()
    except EOFError:
        answer = ""
    if not answer:
        return None
    return _load_cover(Path(answer))


def run(args: argparse.Namespace) -> int:
    _require_pillow()
    from PIL import Image

    fmt = "json" if args.json else "table"

    if args.action == "hide":
        message = _message_bytes(args)
        payload = _build_payload(message, args.passphrase)
        cover = _resolve_cover(args)
        if cover is None:
            cover = _generate_cover(len(payload))
            origin = "generated noise cover"
        else:
            origin = "provided cover"
        stego_image = _embed(cover, payload)
        if args.out:
            out = args.out
        elif args.image:
            out = Path(str(args.image).rsplit(".", 1)[0] + "-stego.png")
        else:
            out = Path("stego-output.png")
        stego_image.save(out, format="PNG")
        success(f"message hidden ({len(message)} bytes) into {out} [{origin}]")
        print(render_record({
            "output": str(out), "cover": origin, "cover_size": f"{cover.size[0]}x{cover.size[1]}",
            "message_bytes": len(message), "passphrase_protected": bool(args.passphrase),
            "format": "PNG (lossless)",
        }, fmt))
        return 0

    if not args.image or not args.image.is_file():
        fail(f"{args.action} needs --image FILE")
    image = _load_cover(args.image)

    if args.action == "extract":
        raw = image.tobytes()
        payload = _scramble(_lsb_stream(raw), args.passphrase)
        if payload[: len(MAGIC)] != MAGIC:
            fail("not a gravyard stego image, or wrong --passphrase")
        message_len = int.from_bytes(payload[len(MAGIC): len(MAGIC) + 4], "big")
        if len(MAGIC) + 4 + message_len > len(payload):
            fail("corrupt header: message longer than the image can hold")
        message = payload[len(MAGIC) + 4: len(MAGIC) + 4 + message_len]
        text = message.decode("utf-8", errors="replace")
        if args.json:
            print(json.dumps({"message": text, "bytes": len(message)}, indent=2))
        elif args.show_msg:
            success(f"extracted {len(message)} bytes (suppressed from stdout)")
        else:
            print(text)
        return 0

    # analyze
    raw = image.tobytes()
    total = len(raw)
    counts = _counts(raw)
    planes = []
    for k in range(8):
        ones = 0
        for value, count in counts.items():
            ones += count * ((value >> k) & 1)
        ratio = ones / total
        h = -ratio * math.log2(ratio) - (1 - ratio) * math.log2(1 - ratio) if 0 < ratio < 1 else 0.0
        planes.append({"plane": k, "ones_pct": round(ratio * 100, 2), "entropy_bits": round(h, 4)})
    lsb_bytes = _pack_lsb_plane(raw)
    lsb_entropy = _shannon(_counts(lsb_bytes), len(lsb_bytes))

    if lsb_entropy >= 7.5 and planes[7]["entropy_bits"] < 7.0:
        verdict = "likely contains hidden LSB data (LSB plane is random, upper planes structured)"
    elif all(p["entropy_bits"] > 7.9 for p in planes):
        verdict = "effectively random noise — either a generated cover or strong stego"
    elif lsb_entropy < 6.5:
        verdict = "no obvious LSB payload (LSB plane follows the image structure)"
    else:
        verdict = "inconclusive — LSB plane is unusually random for a photo; inspect further"
    record = {
        "image": str(args.image), "size": f"{image.size[0]}x{image.size[1]}",
        "channel_bytes": total,
        "lsb_plane_entropy": round(lsb_entropy, 4),
        "lsb_plane_max": 8.0,
        "bitplanes": planes,
        "verdict": verdict,
    }
    print(json.dumps(record, indent=2) if args.json else render_record(record))
    return 0


def _counts(data: bytes) -> dict:
    from collections import Counter

    return Counter(data)


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "stego",
        parents=[common_flags()],
        help="LSB steganography: hide/extract messages in images, plus detection",
        description="Image LSB steganography — message-to-image, hide-in-image, or interactive; "
        "with a heuristic detector.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="stego",
        description="Image LSB steganography — message-to-image, hide-in-image, or interactive; "
        "with a heuristic detector.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
