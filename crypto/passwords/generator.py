#!/usr/bin/env python3
"""Generate cryptographically secure passwords and passphrases.

Randomness comes from the `secrets` module (the OS CSPRNG) — never from
`random`. Entropy is computed and reported honestly:

- password: length x log2(pool size)
- passphrase: words x log2(wordlist size) (+ extra choices like a digit)

The built-in passphrase wordlist is ~600 common short words (~9.2 bits per
word); pass `--wordlist FILE` with an EFF-diceware-style list (one word per
line) for higher entropy per word.

Examples:
    gravyard crypto passgen password --length 24
    gravyard crypto passgen password --count 5 --no-symbols
    gravyard crypto passgen passphrase --words 6 --capitalize --number
    gravyard crypto passgen passphrase --wordlist eff_large.txt
"""
from __future__ import annotations

import argparse
import json
import math
import secrets
import string
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, render_rows

AMBIGUOUS = set("Il1O0")
SYMBOLS = "!@#$%^&*()-_=+[]{};:,.?"

# 256 common short words — 8 bits of entropy per word. Sorted, unique.
WORDLIST = """\
acorn anchor amber apple armor arrow bacon baker bamboo banana banner basket battery beach bear
binary bird black blazer blue boat bolt bone book boots bottle bridge bronze brush bubble bucket
burger button cabin cable cactus camel candle captain car cardinal cargo cedar castle chair cheese
cherry chili chimney cider circle city clay clock clover cloud cobalt coffee comet copper coral
cosmic cotton cougar coyote crater crew crimson crystal cup cyber cypress daisy dance dawn deck
deer delta desert diamond dolphin domino donut dragon dream drift drum dune eagle earth eclipse
elbow elder electric elf ember engine engineer envelope equal ether evening falcon farm feather
fence fern ferry fever figure fire fish flag flame flint float flower flute foam forest fossil
fox frame frost gadget galaxy garden garlic gate gecko gem ginger glacier glass globe gloves gold
granite grape graph grass gravel green grill grove guitar hammer harbor harvest hazel heart hedge
helmet herbal hickory honey hood hook horn horse hotel house ice icicle igloo indigo iris island
ivory jade jaguar jasmine jetty jewel jigsaw joker joule jungle juniper kangaroo kayak kernel kettle
keyboard kilo king kitchen kite kiwi koala lace ladder lantern laser lava lemon lens leopard lettuce
letter liberty lighthouse lilac linen lion lizard lobster lock lotus lumber lynx magic magnet mahogany
mango maple marble marina market marsh mascot matrix melon mercury meteor midnight mimic mineral mint
mirror mist mobile molecule monsoon moon morning mosaic moss motor mountain mouse muffin music nebula
needle neon nest nettle nickel night noble noodle north notebook nova nugget nutmeg oak oasis ocean
octagon olive onion orbit orange orchard orchid otter owl oyster paddle palace pancake paper park parsley
pasta peach peanut pearl pebble peacock pepper phone piano picnic pilot pine pizza planet plasma plaza
plum pocket polar pollen pond poplar portal potato powder prairie pretzel prism prize puffin pumpkin
puzzle pyramid quail quantum quarry quasar queen quill quilt quiver rabbit raccoon radar rainbow raisin
ranch ranger raven razor reef relay remote rhyme ribbon ridge rifle ring river robin rocket rodeo rooster
root rose rotary round router rubble ruby rudder rugby ruler rumble runway rustic saddle safari salad
salmon salon sand sapphire sardine satellite sauna savory scallop scarlet school scoop scout scratch
screen sculpt seal season sequoia serpent shadow shallow shark sheep shelf shell sheriff shield shine
shore shovel shrimp shuttle side signal silk silver siren sketch skillet sky slate slope smoke snail
snake snow socket solar sonar sonic south soybean spark spatula spear spice spider spike spinach spiral
spirit splash sponge spoon spore spring spruce squash squid stable stadium stamp star station steam
steel stem stone storm stove stream street sturgeon sugar summit sunset supply surf surplus sushi swamp
swan sweater swift swing sword syrup table tackle taco tailor talon tandem tangelo tanker tapenade
tavern taxi teak temple tender tennis terra thesis thicket thistle thunder tiger timber tint tiny
titan toast tofu tomato topaz torch tornado tortoise tower town track tractor trail train tram trap
trawler treasure tree trek triangle trout truck trumpet trunk tulip tundra tunnel turbo turtle tutor
tuxedo tweed twig twilight two ultra umpire uncle unicorn uniform union unison upland urban urgent
utensil valley vanilla vapor vault velvet vendor verde vertebrate vessel veteran vibrant video village
vine vinyl violet violin visa vista vocal volcano vowel voyage waffle wagon walnut walrus wander warehouse
wasp watch water wave weasel web wedel weekend well west whale wharf wheat wheel whisk white wicker
willow wind window winter wisdom wolf wonder wood wool world wreck wren yacht yarn yellow yeti yoga
yogurt yonder yucca zebra zenith zephyr zero zigzag zinc zipper zodiac""".split()


def build_pool(lower: bool, upper: bool, digits: bool, symbols: bool, no_ambiguous: bool, symbol_set: str):
    groups: list[str] = []
    if lower:
        groups.append(string.ascii_lowercase)
    if upper:
        groups.append(string.ascii_uppercase)
    if digits:
        groups.append(string.digits)
    if symbols:
        groups.append(symbol_set)
    if no_ambiguous:
        groups = ["".join(c for c in g if c not in AMBIGUOUS) for g in groups]
    groups = [g for g in groups if g]
    if not groups:
        fail("all character classes disabled — nothing to generate from")
    combined = "".join(groups)
    return groups, combined


def make_password(groups: list[str], combined: str, length: int) -> str:
    if length < len(groups):
        fail(f"--length {length} is shorter than the {len(groups)} required character classes")
    rng = secrets.SystemRandom()
    chars = [rng.choice(g) for g in groups]  # >= 1 from each selected class
    chars += [secrets.choice(combined) for _ in range(length - len(groups))]
    rng.shuffle(chars)
    return "".join(chars)


def make_passphrase(words: int, wordlist: list[str], sep: str, capitalize: bool, add_number: bool) -> str:
    if words < 1:
        fail("--words must be >= 1")
    picks = [secrets.choice(wordlist) for _ in range(words)]
    if capitalize:
        picks = [w.capitalize() for w in picks]
    phrase = sep.join(picks)
    if add_number:
        phrase += sep + f"{secrets.randbelow(100):02d}"
    return phrase


def _load_wordlist(path: Path | None) -> list[str]:
    if path is None:
        return WORDLIST
    if not path.is_file():
        fail(f"no such wordlist: {path}")
    words = [w.strip() for w in path.read_text(encoding="utf-8").splitlines() if w.strip()]
    if len(words) < 16:
        fail("wordlist too small (need at least 16 words)")
    return words


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("kind", nargs="?", choices=("password", "passphrase"), default="password")
    parser.add_argument("--count", type=int, default=1, help="how many to generate")
    parser.add_argument("--length", type=int, default=20, help="password length (default 20)")
    parser.add_argument("--no-lower", action="store_true")
    parser.add_argument("--no-upper", action="store_true")
    parser.add_argument("--no-digits", action="store_true")
    parser.add_argument("--no-symbols", action="store_true")
    parser.add_argument("--symbols-set", default=SYMBOLS, help="symbol characters to use")
    parser.add_argument("--no-ambiguous", action="store_true", help="exclude I l 1 O 0")
    parser.add_argument("--words", type=int, default=5, help="passphrase word count (default 5)")
    parser.add_argument("--sep", default="-", help="passphrase separator")
    parser.add_argument("--capitalize", action="store_true")
    parser.add_argument("--number", action="store_true", help="append a 2-digit number to passphrases")
    parser.add_argument("--wordlist", type=Path, help="custom passphrase wordlist (one word per line)")


def run(args: argparse.Namespace) -> int:
    if args.count < 1:
        fail("--count must be >= 1")
    fmt = "json" if args.json else "table"
    rows = []
    if args.kind == "password":
        groups, combined = build_pool(
            not args.no_lower, not args.no_upper, not args.no_digits,
            not args.no_symbols, args.no_ambiguous, args.symbols_set,
        )
        entropy = args.length * math.log2(len(combined))
        for _ in range(args.count):
            rows.append({
                "password": make_password(groups, combined, args.length),
                "kind": "password", "length": args.length,
                "pool_size": len(combined), "entropy_bits": round(entropy, 1),
            })
    else:
        wordlist = _load_wordlist(args.wordlist)
        entropy = args.words * math.log2(len(wordlist)) + (math.log2(100) if args.number else 0.0)
        for _ in range(args.count):
            rows.append({
                "passphrase": make_passphrase(args.words, wordlist, args.sep, args.capitalize, args.number),
                "kind": "passphrase", "words": args.words,
                "wordlist_size": len(wordlist), "entropy_bits": round(entropy, 1),
            })
    if args.json:
        print(json.dumps(rows, indent=2))
    elif len(rows) == 1:
        item = rows[0]
        secret = item.get("password") or item.get("passphrase")
        print(secret)  # plain result on stdout — pipe it
        from core.output import note
        note(f"~{item['entropy_bits']} bits of entropy")
    else:
        print(render_rows(rows))
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "passgen",
        parents=[common_flags()],
        help="secure random passwords / diceware-style passphrases",
        description="Cryptographically secure password and passphrase generation (secrets CSPRNG).",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="passgen",
        description="Cryptographically secure password and passphrase generation.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
