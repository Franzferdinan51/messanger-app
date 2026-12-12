# QuackBerry v1

QuackSecure **transport client** for BlackBerry OS 4.x era devices
(CLCDC 1.1 / MIDP 2.0, Java 1.3/1.4 syntax only). One MIDlet plus small
helpers; no native code, no libraries beyond CLDC/MIDP.

## Honest security posture (read this first)

QuackBerry is a **transport + UI client, not a crypto client**:

* It moves **opaque QuackSecure envelopes** (spec/PROTOCOL.md) between the
  device and the relay. It implements **no E2EE** and never pretends to:
  end-to-end encryption is enforced by capable clients, and the relay is a
  blind store-and-forward that sees ciphertext only.
* Consequently it **cannot create or decrypt chat content**. The input
  line carries commands or raw envelope hex; received envelopes are shown
  with decoded headers (ver/suite/typ/ik/len) and payload hex only,
  because APP/REKEY/ACK payloads are AEAD ciphertext.
* **The identity is weak by design (v1).** The 32-byte ik comes from
  java.util.Random seeded with System.nanoTime() - a weak, predictable
  PRNG (see the honesty note in src/Identity.java). It is a transport
  demo identity, not E2EE-grade key material.
* **The PIN lock is a local-only convenience gate**, not a security
  boundary: the PIN sits in the RecordStore in cleartext (CLDC 1.1 has no
  crypto to hash it with) and a rooted/jailbroken device can read or
  bypass it (see src/PinLock.java).
* Relay URLs are plain http:// in v1 (CLDC has no built-in TLS for
  arbitrary sockets); use a trusted network or a TLS-terminating proxy.

### Why CLDC has no crypto here, and the v2 roadmap

CLDC 1.1/MIDP 2.0 ships **no cryptographic APIs at all** (no JCE, no
SecureRandom contract with real entropy on many devices), which is why
v1 cannot do honest on-device crypto and does not fake any. The v2
roadmap is **Bouncy Castle Micro (BCMJ)**: a real SecureRandom, X25519/
P-256 key agreement, HKDF and ChaCha20-Poly1305/AES-GCM ports matching
the capable clients' cipher suites, plus the double-ratchet state machine.
Until then, treat QuackBerry as a dumb pipe with a pretty UI.

## Build

### BlackBerry JDE 4.x (real device builds)

1. Install BlackBerry JDE 4.x (or a CLDC 1.1/MIDP 2.0 toolkit).
2. Create a new MIDlet project; add all files in src/ as sources.
3. Compile against CLDC 1.1 / MIDP 2.0 (no generics-era libraries).
   The sources deliberately use Java 1.3/1.4 syntax only: no generics,
   no for-each, no enums, no autoboxing, no varargs, no String.isEmpty()
   (use length() == 0), StringBuffer for accumulation.
4. Note: Identity.java uses System.nanoTime() (J2SE 5+ API) per the v1
   spec. On strict CLDC 1.1 hardware without it, substitute
   new Random().hashCode() for the seed (comment in the file).
5. Sign/deploy per your device policy. No permissions beyond HTTP
   client and record store are required.

### Plain javac typecheck (CI / no JDE)

    make test        # runs build.sh
    ./build.sh       # same thing

build.sh typechecks src/*.java against the minimal CLDC stubs in
test/stubs (javax.microedition.midlet, lcdui, io, rms - only the members
QuackBerry calls). If javac is missing it prints
"javac not found - skipping typecheck" and exits 0 gracefully; nothing
is downloaded. The sources avoid raw java.util.Vector (array-based
holders are used instead), so plain javac typechecks silently - no
unchecked-operation notes on host JDKs.

## Controls

| control             | meaning                                            |
|---------------------|----------------------------------------------------|
| Send softkey        | send the input line (envelope hex, or a command)   |
| Poll softkey        | fetch queued envelopes now (auto-poll is every 2 s)|
| Quit softkey        | exit the MIDlet                                     |
| /help               | command help                                        |
| /keys               | identity fingerprint, peer, server, acked seq       |
| /server <url>       | set relay base URL (http://host[:port]), re-register|
| /peer <hex64>       | set recipient identity key (64 hex chars)           |
| /pin <4-8 digits>   | set the local PIN lock (convenience only)           |
| /poll               | fetch queued envelopes now                          |
| /quit               | exit                                                 |

On start (and on resume from pauseApp) with a PIN set, a lock screen
asks for the PIN before the chat and the poll timer come up. The timer
is stopped in pauseApp and restarted in startApp (PollTimer.java -
MIDP has no java.util.Timer, so it is a tiny thread-based timer).

## Wire behavior

Per PROTOCOL.md section 7 the relay speaks HTTP/JSON:

* POST /api/v1/register {"ik":hex} on start and on /server change
* POST /api/v1/send {"to":hex,"envelope":hex} - envelopes are opaque;
  this client uses hex strings in JSON (the relay accepts hex or base64
  per deployment; the spec vectors use base64)
* GET /api/v1/poll?ik=hex&after=n every 2 s while the app is active
* POST /api/v1/ack {"ik":hex,"through":n} after delivering envelopes

Envelope framing is validated before display: ver=0x01, suite in {1,2},
and the BE32 len field at offset 67 consistent with the byte count.
(The spec prose says the header is "81 bytes" but the fields sum to 67;
spec/vectors.json is the byte-exact contract and both QuackBerry and
FridgePad follow the vectors.) QuackBerry checks framing only - it never
validates crypto.

## Layout

    src/            QuackBerry.java (MIDlet), Identity, Relay, ChatUi,
                    PinLock, PollTimer, Envelope, Hex
    test/stubs/     minimal CLDC stub classes for plain-javac typechecking
    build.sh        typecheck helper (graceful when javac is absent)
    Makefile        make test / make clean
