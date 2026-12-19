#!/usr/bin/env python3
"""Public repository intelligence — GitHub code/repo/user search (official API).

Searches public GitHub data for information a target has published: repos,
user/org profiles, and — with a token — code that matches dorks like
"filename:.env org:target". This is the official-API equivalent of browsing
github.com; everything returned is public.

Code search requires authentication (any PAT; no scopes needed). Token:
--token, $GITHUB_TOKEN, or gravyard.toml [crawler] github_token.
https://github.com/settings/tokens

Examples:
    gravyard crawler github octocat --kind user
    gravyard crawler github octocat --kind repos --limit 30
    gravyard crawler github myorg --kind code --preset env-files
    gravyard crawler github myorg --kind code --query "password org:myorg"
"""
from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path

if not __package__:
    sys.path.insert(0, str(Path(__file__).resolve().parents[2]))

from core.cli import common_flags, standalone
from core.config import get_setting
from core.output import fail, note, render_record, render_rows, success, warn

from crawler.core.storage import ResultStore

BASE = "https://api.github.com"

PRESETS = {
    "env-files": "filename:.env {scope}",
    "config-secrets": "(filename:config OR filename:settings) password {scope}",
    "api-keys": '"api_key" OR "apikey" {scope}',
    "private-keys": '"BEGIN RSA PRIVATE KEY" OR "BEGIN PRIVATE KEY" {scope}',
}


def _token(args) -> str | None:
    return args.token or os.environ.get("GITHUB_TOKEN") or \
        get_setting("crawler", "github_token")


def _get(path: str, token: str | None, params: dict | None = None) -> tuple[dict, dict]:
    import requests
    headers = {"Accept": "application/vnd.github+json",
               "User-Agent": "gravyard-crawler"}
    if token:
        headers["Authorization"] = f"Bearer {token}"
    response = requests.get(f"{BASE}{path}", params=params or {}, headers=headers,
                            timeout=30)
    if response.status_code == 403 and response.headers.get("X-RateLimit-Remaining") == "0":
        reset = int(response.headers.get("X-RateLimit-Reset", 0))
        raise RuntimeError("GitHub rate limit exhausted"
                           + (f" — resets at {reset}" if reset else
                              " — set GITHUB_TOKEN for 5000 req/h"))
    if response.status_code == 401:
        raise PermissionError("invalid GitHub token")
    if response.status_code == 422:
        raise RuntimeError("GitHub rejected the query (validation failed)")
    if not response.ok:
        raise RuntimeError(f"github error {response.status_code}: {response.text[:200]}")
    return response.json(), dict(response.headers)


def _scope_for(target: str, kind: str) -> str:
    if kind == "code":
        return f"org:{target}"  # user: also works for user accounts
    return target


def search(target: str, kind: str, query: str, token: str | None,
           limit: int) -> dict:
    endpoints = {"code": "/search/code", "repos": "/search/repositories",
                 "users": "/search/users"}
    params = {"q": query, "per_page": min(max(1, limit), 100)}
    data, headers = _get(endpoints[kind], token, params)
    items = data.get("items") or []
    if kind == "code":
        rows = [{
            "repo": (item.get("repository") or {}).get("full_name"),
            "path": item.get("path"),
            "url": item.get("html_url"),
        } for item in items]
    elif kind == "repos":
        rows = [{
            "full_name": item.get("full_name"),
            "stars": item.get("stargazers_count"),
            "language": item.get("language"),
            "updated": (item.get("updated_at") or "")[:10],
            "url": item.get("html_url"),
            "description": (item.get("description") or "")[:100],
        } for item in items]
    else:
        rows = [{
            "login": item.get("login"),
            "type": item.get("type"),
            "url": item.get("html_url"),
        } for item in items]
    return {
        "kind": kind, "query": query,
        "total_count": data.get("total_count"),
        "returned": len(rows),
        "rate_remaining": headers.get("x-ratelimit-remaining"),
        "results": rows,
    }


def add_arguments(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("target", help="org/user name (scope of the search)")
    parser.add_argument("--kind", default="repos",
                        choices=["repos", "users", "code"])
    parser.add_argument("--query", help="full search query (overrides --preset)")
    parser.add_argument("--preset", choices=sorted(PRESETS), default=None,
                        help="code-search dork preset scoped to the target")
    parser.add_argument("--limit", type=int, default=20)
    parser.add_argument("--token", help="GitHub PAT (or $GITHUB_TOKEN / config)")
    parser.add_argument("--out-dir", help="result storage directory override")
    parser.add_argument("--no-save", action="store_true")


def run(args: argparse.Namespace) -> int:
    token = _token(args)
    if args.kind == "code" and not token:
        warn("code search needs a token — falling back to repo/user search is "
             "not possible; pass --token or $GITHUB_TOKEN")
        fail("GitHub token required for --kind code")
    if args.query:
        query = args.query
    elif args.preset:
        query = PRESETS[args.preset].format(scope=f"org:{args.target}")
    else:
        query = _scope_for(args.target, args.kind)
    try:
        results = search(args.target, args.kind, query, token, args.limit)
    except (PermissionError, RuntimeError) as exc:
        fail(str(exc))
    if args.json:
        print(json.dumps(results, indent=2, default=str))
    else:
        print(render_record({k: results[k] for k in
                             ("kind", "query", "total_count", "returned",
                              "rate_remaining")}))
        if results["results"]:
            print()
            print(render_rows(results["results"]))
        else:
            note("no results")
        if args.kind == "code" and results["returned"]:
            warn("code matches are public data — verify exposure with the "
                 "owner before including in any report")
    path = ResultStore(args.out_dir, enabled=not args.no_save).save(
        "github", f"{args.target}:{args.kind}", results)
    if path:
        success(f"saved {path}")
    return 0


def register(subparsers) -> None:
    parser = subparsers.add_parser(
        "github",
        parents=[common_flags()],
        help="search public GitHub repos/users/code via the official API",
        description="Public repository intelligence — repo/user/code search "
                    "with dork presets (org-scoped), official API only.",
    )
    add_arguments(parser)
    parser.set_defaults(func=run)


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="github", parents=[common_flags()],
        description="Public repository intelligence (authorized use only).")
    add_arguments(parser)
    parser.set_defaults(func=run)
    return standalone(parser, argv)


if __name__ == "__main__":
    raise SystemExit(main())
