# gravyard · crypto

Cryptography tools. Scope: learning, personal file integrity, CTF labs, and
apps you run yourself. See [../SCOPE.md](../SCOPE.md) for the authorized-use
policy.

## Tools

| Tool | Command | Status | Deps |
|------|---------|--------|------|
| Hash generator | `gravyard crypto hash-gen` | ✅ | stdlib |
| Hash identifier | `gravyard crypto hash-id` | ✅ | stdlib |
| Hash cracker (CTF labs) | `gravyard crypto hash-crack` | ✅ | stdlib |
| HMAC | `gravyard crypto hmac` | ✅ | stdlib |
| Caesar | `gravyard crypto caesar` | ✅ | stdlib |
| Vigenère | `gravyard crypto vigenere` | ✅ | stdlib |
| XOR | `gravyard crypto xor` | ✅ | stdlib |
| Substitution | `gravyard crypto substitution` | ✅ | stdlib |
| Frequency analysis | `gravyard crypto freq` | ✅ | stdlib |
| File encryptor | `gravyard crypto fileenc` | ✅ | cryptography |
| Key generator | `gravyard crypto keygen` | ✅ | stdlib |
| KDF (PBKDF2/Argon2) | `gravyard crypto kdf` | ✅ | stdlib (+argon2-cffi optional) |
| Password generator | `gravyard crypto passgen` | ✅ | stdlib |
| Password strength | `gravyard crypto passcheck` | ✅ | stdlib (HIBP via urllib) |
| Password vault | `gravyard crypto vault` | ✅ | cryptography |
| RSA playground | `gravyard crypto rsa` | ✅ | stdlib |
| Diffie-Hellman | `gravyard crypto dh` | ✅ | stdlib |
| Ed25519 / X25519 | `gravyard crypto ed25519` | ✅ | cryptography |
| Key pair generator | `gravyard crypto keypair` | ✅ | cryptography |
| JWT inspector | `gravyard crypto jwt-inspect` | ✅ | stdlib |
| JWT tester (lab only) | `gravyard crypto jwt-test` | ✅ | stdlib (+cryptography) |
| RSA-PSS signatures | `gravyard crypto sig` | ✅ | cryptography |
| Signature verifier | `gravyard crypto verify-sig` | ✅ | cryptography |
| File integrity monitor | `gravyard crypto integrity` | ✅ | stdlib |
| Merkle tree | `gravyard crypto merkle` | ✅ | stdlib |
| Blockchain explorer | `gravyard crypto chain` | ✅ | stdlib |
| TLS/cert inspector | `gravyard crypto tlsinfo` | ✅ | cryptography |
| Entropy analyzer | `gravyard crypto entropy` | ✅ | stdlib |
| Crypto benchmark | `gravyard crypto cryptobench` | ✅ | stdlib (+cryptography) |
| Steganography (LSB) | `gravyard crypto stego` | ✅ | Pillow |
| Audio stego | — | stretch goal | — |

## Examples

```sh
# hashing
gravyard crypto hash-gen --file image.iso --algo sha256 --check <expected>
gravyard crypto hash-id '$2b$12$C6UzMDM.H6dfI/f/IKcEeO7ZbK...'
gravyard crypto hash-crack 5d41402abc4b2a76b9719d911017c592 \
    --wordlist /usr/share/wordlists/rockyou.txt     # CTF hashes only!
gravyard crypto hmac generate --text "msg" --ask-key

# classical ciphers
gravyard crypto caesar encode --shift 3 --text "Hello, World!"
gravyard crypto caesar brute --text "Khoor, Zruog!"
gravyard crypto vigenere decode --key LEMON --text "LXFOPV EF RNHR"
gravyard crypto xor brute --text 1b37373331363f78...
gravyard crypto substitution genkey
gravyard crypto freq analyze --text "..." 
gravyard crypto freq solve-caesar --text "khoor zruog"
gravyard crypto freq solve-substitution --text "..." --restarts 20

# modern symmetric crypto
gravyard crypto fileenc encrypt notes.txt --cipher chacha20
gravyard crypto fileenc decrypt notes.txt.enc
gravyard crypto keygen --bits 256 --out key.bin
gravyard crypto kdf benchmark
gravyard crypto passgen passphrase --words 6 --capitalize --number
gravyard crypto passcheck --hibp
gravyard crypto vault init
gravyard crypto vault add --name github --username me@example.com --generate

# asymmetric cryptography
gravyard crypto rsa keygen --bits 128
gravyard crypto rsa factor --n 3233
gravyard crypto dh demo --bits 32 --seed 7
gravyard crypto dh attack --p 2147483647 --g 2 --pub 123456789
gravyard crypto keypair --algo ed25519 --out-prefix signing
gravyard crypto ed25519 sign --key signing.priv.pem --text "release v1.2"
gravyard crypto ed25519 verify --pub signing.pub.pem --sig <hex> --text "release v1.2"
gravyard crypto ed25519 x25519
```

## Notes

- **hash-crack** is deliberately slow (single-threaded pure Python) — it
  exists to teach dictionary/brute-force mechanics on CTF hashes, not to
  compete with hashcat. NTLM needs `--algo ntlm` explicitly.
- Optional config via `gravyard.toml` (see `core/config.py`), e.g.:
  `[crypto] default_wordlist = "/usr/share/wordlists/rockyou.txt"`.
- The JWT tester (phase 5) will be built for **your own sample app only** —
  the point is understanding alg:none / key-confusion so you can defend
  against them.
