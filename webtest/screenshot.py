#!/usr/bin/env python3
"""Screenshot capture: render a page for your engagement evidence folder.

Browser strategy, evaluated in order:
1. Playwright (Python package) — if installed, chromium headless
2. a Chromium-family binary on PATH (chromium, chromium-browser, google-chrome)
3. Firefox on PATH (--headless --screenshot with a throwaway profile)

If none is available the tool fails with exact install instructions — no
hidden browser downloads.

AUTHORIZED USE: one page load, against targets in your scope.

Examples:
    gravyard webtest screenshot --url http://localhost:8080 --out page.png
    gravyard webtest screenshot --url https://in-scope.example --width 1920
"""
from __future__ import annotations

import argparse
import json
import shutil
import subprocess
import sys
import tempfile
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.output import fail, render_record, success

CHROMIUM_BINARIES = ("chromium", "chromium-browser", "google-chrome", "chrome", "msedge")
FIREFOX_BINARIES = ("firefox",)

INSTALL_HINT = (
    "no browser available for screenshots — install one of:\n"
    "  pip install playwright && playwright install chromium\n"
    "  or a system chromium/firefox binary on PATH"
)


def find_browser() -> tuple[str, str] | None:
    """(kind, command) for the best available browser — testable."""
    try:
        import playwright  # noqa: F401

        return "playwright", "playwright"
    except ModuleNotFoundError:
        pass
    for binary in CHROMIUM_BINARIES:
        path = shutil.which(binary)
        if path:
            return "chromium", path
    for binary in FIREFOX_BINARIES:
        path = shutil.which(binary)
        if path:
            return "firefox", path
    return None


def capture_playwright(url: str, out: Path, width: int, height: int, timeout: float) -> None:
    from playwright.sync_api import sync_playwright

    with sync_playwright() as playwright:
        browser = playwright.chromium.launch()
        page = browser.new_page(viewport={"width": width, "height": height})
        page.goto(url, timeout=timeout * 1000)
        page.screenshot(path=str(out), full_page=False)
        browser.close()


def capture_chromium(binary: str, url: str, out: Path, width: int, height: int,
                     timeout: float) -> None:
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [binary, "--headless", "--no-sandbox", "--disable-gpu",
             f"--window-size={width},{height}",
             f"--screenshot={out}", url],
            timeout=timeout, check=True, capture_output=True,
            env={"HOME": profile, "PATH": "/usr/bin:/bin:/usr/local/bin"})


def capture_firefox(binary: str, url: str, out: Path, width: int, height: int,
                    timeout: float) -> None:
    with tempfile.TemporaryDirectory() as profile:
        subprocess.run(
            [binary, "--headless", "--no-remote", "--profile", profile,
             "--window-size", f"{width},{height}",
             "--screenshot", str(out.resolve()), url],
            timeout=timeout, check=True, capture_output=True,
            env={"HOME": profile, "PATH": "/usr/bin:/bin:/usr/local/bin"})


def capture(url: str, out: Path, width: int, height: int, timeout: float) -> tuple[str, Path]:
    """Dispatch to the best available browser; returns (kind, path)."""
    browser = find_browser()
    if browser is None:
        fail(INSTALL_HINT)
    kind, command = browser
    if kind == "playwright":
        try:
            capture_playwright(url, out, width, height, timeout)
        except Exception as exc:  # playwright raises its own rich errors
            fail(f"playwright screenshot failed: {exc}")
        return kind, out
    subprocess_result = {"chromium": capture_chromium, "firefox": capture_firefox}[kind]
    try:
        subprocess_result(command, url, out, width, height, timeout)
    except subprocess.TimeoutExpired:
        fail(f"{kind} did not finish within {timeout}s")
    except subprocess.CalledProcessError as exc:
        stderr = (exc.stderr or b"").decode(errors="replace")[:200]
        fail(f"{kind} exited {exc.returncode}: {stderr}")
    if not out.is_file():
        fail(f"{kind} ran but produced no file at {out} "
             "(firefox may have written 'Screenshot.png' into the cwd)")
    return kind, out


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--url", required=True)
    parser.add_argument("--out", type=Path, required=True, help="screenshot path (.png)")
    parser.add_argument("--width", type=int, default=1280)
    parser.add_argument("--height", type=int, default=800)
    parser.add_argument("--timeout", type=float, default=30.0)


def run(args: argparse.Namespace) -> int:
    if args.out.suffix.lower() != ".png":
        fail("--out must end in .png")
    kind, path = capture(args.url, args.out, args.width, args.height, args.timeout)
    success(f"screenshot captured via {kind}: {path} "
            f"({args.width}x{args.height})")
    print(render_record({"url": args.url, "output": str(path), "browser": kind,
                         "size": f"{args.width}x{args.height}"},
                        fmt="json" if args.json else "table"))
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "screenshot",
        parents=[common_flags()],
        help="capture a page screenshot (playwright / chromium / firefox)",
        description="Screenshot capture with an honest browser strategy: playwright, "
        "system chromium, or headless firefox — no hidden downloads.",
        epilog="AUTHORIZED USE: targets in your scope. See SCOPE.md.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="screenshot",
        description="Screenshot capture with an honest browser strategy: playwright, "
        "system chromium, or headless firefox.",
        epilog="AUTHORIZED USE: targets in your scope.",
        parents=[common_flags()],
    )
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
