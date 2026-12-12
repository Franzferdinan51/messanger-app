# QuackSecure C client (client-c)

C99 implementation of the QUACK WireSpec v1 primitives and session framing.
No external dependencies, no dynamic allocation, freestanding-friendly
(fixed-size buffers, explicit lengths).

## Layout

- `include/quack_client.h` — public API (primitives, framing, key schedule)
- `src/quack_sha256.c` — SHA-256 (streaming + one-shot)
- `src/quack_hmac_sha256.c` — HMAC-SHA256
- `src/quack_hkdf_sha256.c` — HKDF-SHA256 (RFC 5869)
- `src/quack_chacha20_poly1305.c` — ChaCha20, Poly1305, AEAD (RFC 7539)
- `src/quack_x25519.c` — X25519 (RFC 7748), portable C99 field math
- `src/quack_client.c` — envelope framing + v1 key schedule
- `test/test_vectors.c` — known-answer tests hard-coded from `spec/vectors.json`

## Build & test

```sh
make test
```

Compiles with `cc -std=c99 -Wall -Wextra -Werror` and runs
`bin/test_vectors`, which prints `ALL C TESTS PASSED` on success.

## Important: header size discrepancy (81 vs 71)

`spec/PROTOCOL.md` section 2 calls the envelope header "81 bytes" and the AAD
"the first 81 bytes". That is inconsistent with the spec's own field table
(ver 1 + suite 1 + typ 1 + ik_s 32 + ik_r 32 + len 4 = **71 bytes**), with
`scripts/gen-vectors.mjs` (which seals with AAD = the 67-byte
ver||suite||typ||ik_s||ik_r header, no len field, no reserved bytes), and with
the Rust core `crates/quack-core/src/envelope.rs` (`AAD_LEN = 67`,
`HEADER_LEN = 71`).

Since PROTOCOL.md states that *every implementation MUST pass every vector in
vectors.json*, this library follows the vectors/generator:

- wire header = **71 bytes** (ver, suite, typ, ik_s, ik_r, u32 BE len)
- AEAD AAD = **67 bytes** (header minus the len field)

## X25519 provenance

`src/quack_x25519.c` is a from-scratch C99 implementation of the algorithm
published by D. J. Bernstein ("Curve25519 and Montgomery multiplication",
2006) and standardized in RFC 7748 — not a copy of any specific upstream
file. It is verified against the RFC 7748 / spec vectors in the test suite.
To link a hardened upstream implementation instead, provide
`quack_x25519(out, scalar, point)` and adapt the build (see the header
comment).

## Key schedule (exactly per PROTOCOL.md, verified against vectors)

- salts: `SHA256("QUACK-V1-INIT-SALT")`, `SHA256("QUACK-V1-REKEY-SALT")`
- root = HKDF(ikm, init_salt, SHA256(ik_a||ik_b), 32)
- chains: HKDF(root, root, "QUACK-V1-CHAIN-A2B"/"...B2A", 32) — raw label bytes
- msg key i: HKDF(chain, chain, "QUACK-V1-MSG"||BE64(i), 32)
- chain step i: HKDF(chain, chain, "QUACK-V1-CHAIN"||BE64(i), 32)
- nonce i: BE64(i) || 00 00 00 00; counters start at 0
