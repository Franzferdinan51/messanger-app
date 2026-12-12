# QuackSecure WireSpec v1

Status: **v1 (implementation contract)** — every implementation (Rust, C, TypeScript, J2ME)
MUST pass every vector in [vectors.json](vectors.json). Regenerate vectors with
`node scripts/gen-vectors.mjs` (OpenSSL-backed; all RFC known-answer checks are asserted).

Notation: all integers big-endian unless noted. `||` = byte concatenation.
`BE64(x)` = 8-byte big-endian unsigned 64-bit. Hex strings are lowercase.

## 1. Identities and cipher suites

An identity is a long-lived key pair. No phone numbers, no email, no server account:
the public identity key ("ik") IS the account. Identities are verified
trust-on-first-use with a printable safety number (see 6.4).

| Suite | KEM (key agreement) | KDF | AEAD | ik size |
|-------|--------------------|-----|------|---------|
| 0x01  | X25519 (RFC 7748)  | HKDF-SHA256 | ChaCha20-Poly1305 (RFC 7539) | 32 bytes |
| 0x02  | P-256 ECDH         | HKDF-SHA256 | AES-256-GCM | 32 bytes (x coordinate) |

Suite 0x01 is used by native clients (Rust, C). Suite 0x02 is used by web clients
(WebCrypto has no ChaCha20; P-256 + AES-GCM are universally available).
The relay server is suite-agnostic: it only moves opaque envelope bytes.

**Safety number**: SHA-256(ik_sender || ik_recv), displayed as 8 groups of 4 hex chars
(verified out-of-band, e.g. scanned QR or read aloud).

## 2. Envelope framing

Every wire message is one envelope:

| Field   | Size  | Notes |
|---------|-------|-------|
| ver     | 1     | = 0x01 |
| suite   | 1     | 0x01 or 0x02 |
| typ     | 1     | message type, below |
| ik_s    | 32    | sender identity public key |
| ik_r    | 32    | recipient identity public key |
| len     | 4     | u32 BE, payload byte count |
| payload | len   | see below |

The first 67 bytes (ver||suite||typ||ik_s||ik_r) are the **AAD** for all AEAD types;
the full pre-payload header including the 4-byte length field is 71 bytes.

| typ | Name  | Payload |
|-----|-------|---------|
| 0x01 | INIT  | plaintext 32-byte sender ephemeral public key |
| 0x02 | REKEY | AEAD-encrypted 32-byte sender ephemeral public key |
| 0x03 | APP   | AEAD-encrypted UTF-8 JSON message (section 5) |
| 0x04 | ACK   | AEAD-encrypted BE64 highest-delivered relay sequence |

Maximum envelope size: 128 KiB (relay rejects larger).

## 3. Session establishment (INIT)

Alice (initiator) generates an ephemeral X25519 (or P-256) key pair and sends
`INIT{epub_a}` to Bob. Both sides then compute:

    ikm  = KEM(my_private, peer_public_from_exchange)
         // Alice: KEM(eph_a_priv, ik_b)   ==   Bob: KEM(ik_b_priv, epub_a)
    root = HKDF(ikm, salt = SHA256("QUACK-V1-INIT-SALT"),
                   info = SHA256(ik_a || ik_b), L = 32)

INIT is plaintext: first-contact MITM is possible and is mitigated by the safety
number (section 6.4), not by the envelope.

## 4. Ratchet: per-direction KDF chains

Each session keeps **two independent chains** (one per direction) to avoid
key/nonce reuse across directions:

    chain_a2b = HKDF(root, root, "QUACK-V1-CHAIN-A2B", 32)   // A -> B
    chain_b2a = HKDF(root, root, "QUACK-V1-CHAIN-B2A", 32)   // B -> A

Message i on a direction's chain (i starts at 0, incremented per sent message):

    msg_key_i = HKDF(chain_i, chain_i, "QUACK-V1-MSG"    || BE64(i), 32)
    nonce_i   = BE64(i) || 00 00 00 00                        // 12 bytes
    chain_{i+1} = HKDF(chain_i, chain_i, "QUACK-V1-CHAIN" || BE64(i), 32)

AEAD seal/open uses (msg_key_i, nonce_i) with AAD = the 67-byte header (ver||suite||typ||ik_s||ik_r).
The nonce is fully determined by the counter; never reuse (chain, i).

**Replay protection**: per (peer, direction) keep a 64-message sliding window of
seen counters; reject counters outside [highest_seen - 63, infinity) and any
duplicate. INIT counters are exempt (plaintext, no chain yet).

## 5. REKEY (forward-secrecy window)

Either side may rotate keys at any time:

1. A generates a fresh ephemeral pair, sends `REKEY{epub_a2}` encrypted with its
   current **send** chain at its current send counter.
2. B receives it (decrypts with its **receive** chain), generates `epub_b2`, and
   replies `REKEY{epub_b2}` on its own send chain.
3. Both sides compute (same value either order):

       ikm_r = KEM(epub_a2_priv, epub_b2_pub)
       root' = HKDF(ikm_r, salt = SHA256("QUACK-V1-REKEY-SALT"), info = root_old, L = 32)
       chain'_a2b = HKDF(root', root', "QUACK-V1-CHAIN-A2B", 32)
       chain'_b2a = HKDF(root', root', "QUACK-V1-CHAIN-B2A", 32)

4. Both directions' counters reset to 0. Messages in flight on the old chains
   remain decryptable until both REKEYs are processed.

v1 gives **forward-secrecy windows**: compromise of the current state does not
decrypt messages sealed before the last completed REKEY. Full Signal-style double
ratchet (per-message DH + post-compromise security) is the v2 roadmap item.

## 6. Application payloads and UX semantics

### 6.1 APP payload JSON

    {
      "id":      "uuid-ish string (dedupe key)",
      "t":       "text body (optional if sticker present)",
      "ts":      1733960000000,          // sender epoch millis
      "sticker": {"pack": "cute", "id": "duck-hello"},   // optional
      "reply":   "message id being replied to (optional)",
      "react":   {"to": "message id", "emoji": "❤️"},     // optional
      "editOf":  "message id (optional; body replaces target)",
      "ttl":     3600,                   // seconds until self-destruct (optional)
      "pin":     true                     // pin marker (optional)
    }

### 6.2 Self-destruct

Sender sets `ttl`. Receiver schedules deletion at `ts + ttl`; both sides delete
locally. Deletion is best-effort on the relay (relay stores ciphertext only and
never learns ttl meaning beyond size).

### 6.3 ACK

`ACK{BE64(seq)}` tells the sender the highest relay sequence delivered/processed
for that peer. Used for delivery indicators and inbox trimming.

### 6.4 Safety numbers

On first contact with an ik, clients store the safety number and show it in the
chat header ("verify this conversation"). A mismatch after first contact is a
hard error (possible MITM): refuse to deliver and flag the chat.

## 7. Relay API (HTTP/JSON)

The relay is a **blind store-and-forward**: envelopes are opaque bytes.

| Endpoint | Method | Body / Query | Response |
|----------|--------|--------------|----------|
| /api/v1/register | POST | {"ik": hex32} | {"ok": true} |
| /api/v1/send     | POST | {"to": hex32, "envelope": b64} | {"seq": n} |
| /api/v1/poll     | GET  | ?ik=hex32&after=n | {"items": [{"seq": n, "envelope": b64}]} |
| /api/v1/ack      | POST | {"ik": hex32, "through": n} | {"ok": true} |
| /health          | GET  | - | {"ok": true, "version": "..."} |

Limits: 60 req/min per IP, 128 KiB per envelope, 10k queued envelopes per inbox
(oldest dropped). No message content inspection, no logging of payloads.

## 8. Test vectors (interop contract)

`spec/vectors.json` sections:

- `sha256`, `hkdf_sha256_rfc5869_tc1`, `chacha20poly1305_rfc7539_2_8_2`, `x25519`
  — primitive-level known answers.
- `quack_session_suite1` — full derivation: ikm_init, root, per-direction chains,
  message keys at counters 0/1/2, nonces, and the REKEY derivation (root2, new chains).
- `envelopes` — byte-exact INIT / APP (counters 0 and 1) / REKEY / ACK envelopes
  with their plaintexts. Decoders must reproduce plaintexts; encoders must
  reproduce the exact bytes.
- `quack_session_suite2` — same structure for P-256 + AES-256-GCM (JWK key material).

Any implementation that fails any vector fails the contract. CI runs vectors
against the Rust core, the C core, and (via node) the TypeScript codec.
