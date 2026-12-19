"""gravyard crypto — cryptography tools category.

Phases 1-2 are implemented (hashing, classical ciphers). The remaining
subpackages (encryption, passwords, authentication, signatures, asymmetric,
blockchain, steganography, tls) are placeholders — see docs/ROADMAP.md for
the phase plan and build order.
"""

from importlib import import_module

DESCRIPTION = "cryptography tools: hashing, ciphers, encryption, keys, signatures"

TOOL_MODULES = [
    # Phase 1 — hashing fundamentals
    "crypto.hashing.hash_generator",
    "crypto.hashing.hash_id",
    "crypto.hashing.hash_cracker",
    "crypto.hashing.hmac_tool",
    # Phase 2 — classical cryptography
    "crypto.ciphers.caesar",
    "crypto.ciphers.vigenere",
    "crypto.ciphers.xor",
    "crypto.ciphers.substitution",
    "crypto.ciphers.frequency",
    # Phase 3 — modern symmetric cryptography
    "crypto.encryption.file_encryptor",
    "crypto.encryption.key_generator",
    "crypto.encryption.password_kdf",
    "crypto.passwords.generator",
    "crypto.passwords.strength_checker",
    "crypto.passwords.vault",
    # Phase 4 — asymmetric cryptography
    "crypto.asymmetric.rsa",
    "crypto.asymmetric.diffie_hellman",
    "crypto.asymmetric.ed25519",
    "crypto.asymmetric.keypair",
    # Phase 5 — authentication and integrity
    "crypto.authentication.jwt_inspector",
    "crypto.authentication.jwt_tester",
    "crypto.signatures.digital_signature",
    "crypto.signatures.signature_verifier",
    "crypto.signatures.integrity",
    # Phase 6 — advanced cryptographic structures
    "crypto.blockchain.merkle_tree",
    "crypto.blockchain.hash_explorer",
    # Phase 7 — security analysis
    "crypto.tls.certificate_inspector",
    "crypto.analysis.entropy_analyzer",
    "crypto.analysis.benchmark",
    "crypto.steganography.image_stego",
]


def register(subparsers) -> None:
    for module_path in TOOL_MODULES:
        import_module(module_path).register(subparsers)
