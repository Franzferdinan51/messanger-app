# FridgePad v1

QuackSecure **transport client** for the most constrained endpoint in the
fleet: smart-fridge Linux boxes, kiosks, set-tops, and any POSIX terminal.
One C99 file, no curses, no libraries beyond libc + POSIX sockets.

## Honest security posture (read this first)

FridgePad is a **transport + UI client, not a crypto client**. It moves
opaque QuackSecure envelopes (`spec/PROTOCOL.md`) between you and the
relay. It deliberately implements **no E2EE**:

* end-to-end encryption is enforced by capable clients (native Rust/C core,
  desktop, mobile); FridgePad has no keys, no ciphers, and never pretends
  to have any;
* the relay is a blind store-and-forward and sees ciphertext only;
* consequently FridgePad **cannot create or decrypt chat content**. It
  sends the raw envelopes you give it (hex on the input line) and shows
  received envelope headers decoded, with payloads as hex - because
  APP/REKEY/ACK payloads are AEAD ciphertext this client must not pretend
  to open;
* the relay link is plain HTTP/1.1 (no TLS) in v1: run it against a local
  relay or a TLS-terminating proxy on a trusted network;
* the identity file at `~/.quack-fridge/identity` is a 32-byte secret
  (mode 0600). Anyone who reads it *is* that identity on the relay.

If you need real privacy guarantees, use a capable client and treat
FridgePad as a dumb pipe.

## Build

    make            # cc -std=c99 -Wall -Wextra -Werror -O2
    make test       # builds, runs ./fridgepad --demo, expects "DEMO OK"
    make install    # optional, PREFIX=/usr/local

Tested clean with Apple clang 21 under `-std=c99 -Wall -Wextra -Werror`.
The code is plain C99 + POSIX (`_POSIX_C_SOURCE 200809L`) and should be
equally clean under gcc; CI can add a gcc lane trivially.

## Run

    ./fridgepad                          # interactive (TTY): raw termios UI
    ./fridgepad < cmds.txt               # non-interactive line mode (no TTY)
    ./fridgepad --demo                   # headless deterministic demo
    ./fridgepad --server http://host:80  # pick the relay

Interactive mode: chat-log pane on top, input line at the bottom.
Type an envelope in hex and press Enter to send it. Commands:

| command          | meaning                                          |
|------------------|--------------------------------------------------|
| `/quit`          | exit (Ctrl-C/Ctrl-D also work)                   |
| `/help`          | command help                                     |
| `/keys`          | identity fingerprint, file, peer, server, acked  |
| `/server <url>`  | set relay base URL (`http://host[:port]`), re-register |
| `/peer <hex64>`  | set recipient identity key (64 hex chars)        |
| `/poll`          | fetch queued envelopes now (auto-poll is 2 s)    |
| `<hex envelope>` | send a raw v1 envelope (Enter sends)             |

## Identity

32 random bytes from `/dev/urandom`, persisted to
`~/.quack-fridge/identity` (dir 0700, file 0600, created on first run).
The on-screen fingerprint is the first 16 hex chars of the identity,
grouped: `ab12 cd34 ef56 7890`. Compare fingerprints out-of-band before
trusting a peer (trust-on-first-use, per PROTOCOL.md 6.4).

## Wire behavior

Per PROTOCOL.md section 7 the relay speaks HTTP/JSON:

* `POST /api/v1/register {"ik":hex}` on start (and on `/server`)
* `POST /api/v1/send {"to":hex,"envelope":b64}` - envelopes are opaque
  bytes, base64 in JSON
* `GET /api/v1/poll?ik=hex&after=n` every 2 s (interactive mode)
* `POST /api/v1/ack {"ik":hex,"through":n}` after delivering envelopes

Envelope framing (section 2) is validated on input: `ver=0x01`,
`suite` in {1,2}, and the BE32 `len` field at offset 67 consistent with
the actual byte count. Note the spec prose says the header is "81 bytes"
but the fields sum to 67; `spec/vectors.json` is the byte-exact contract
and FridgePad follows the vectors (verified against the INIT/APP/ACK
vectors). FridgePad checks framing only - it never validates crypto.

## Demo mode

`./fridgepad --demo` is a fully headless, deterministic simulated
session: a fixed demo identity, fake patterned envelopes, and scripted
register/send/poll/ack lines. No network, no TTY, no filesystem writes.
It ends with the exact line `DEMO OK` (that is what `make test` greps
for), so it is safe in CI containers.

## Limitations (v1, by design)

* no TLS (see above), IPv4 only, single relay
* minimal JSON handling for the fixed relay response shapes
* no message persistence: the log is in-memory and lost on exit
* envelope-level only: no INIT/REKEY handling, no safety numbers, no
  ratchet state - that is the capable clients' job
