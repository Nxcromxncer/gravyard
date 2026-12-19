"""gravyard webtest — web application security testing category.

Authorized use only: run these tools solely against applications you own,
lab apps you run yourself (DVWA, Juice Shop, WebGoat), or targets with
written permission. See SCOPE.md.

Phases 1-2 implemented (recon, HTTP hardening audits). The active/fuzzing
phases (directory brute-force, injection testing, auth/session attacks) are
per docs/ROADMAP.md.
"""

from importlib import import_module

DESCRIPTION = "web application testing: recon, header audits, fuzzing (lab targets only)"

TOOL_MODULES = [
    # Phase 1 — reconnaissance
    "webtest.subdomain_enum",
    "webtest.fingerprint",
    "webtest.security_txt",
    "webtest.robots_analyzer",
    # Phase 2 — HTTP hardening audits
    "webtest.header_auditor",
    "webtest.cookie_analyzer",
    "webtest.cors_tester",
    "webtest.clickjacking_tester",
    "webtest.cache_analyzer",
    "webtest.content_type_analyzer",
    # Phase 3 — discovery (active, lab targets)
    "webtest.dir_bruteforcer",
    "webtest.open_redirect",
    "webtest.path_traversal",
    "webtest.vuln_mapper",
    # Phase 4 — injection & fuzzing (active, lab targets)
    "webtest.form_fuzzer",
    "webtest.sqli_tester",
    "webtest.xss_detector",
    "webtest.api_fuzzer",
    "webtest.smuggling_analyzer",
    # Phase 5 — auth, sessions & abuse (active, lab targets)
    "webtest.auth_tester",
    "webtest.authz_tester",
    "webtest.rate_limit",
    "webtest.websocket_tester",
    # Phase 6 — reporting
    "webtest.site_analyzer",
    "webtest.screenshot",
]


def register(subparsers) -> None:
    for module_path in TOOL_MODULES:
        import_module(module_path).register(subparsers)
