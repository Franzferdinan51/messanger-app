# QuackSecure

An end-to-end encrypted messenger protocol — plus **QuackMesh**, an agent mesh layer
that gives AI agents first-class identities, cute deterministic avatars, bonded
connections, sealed agent-to-agent messaging, and councils with verifiable consensus.

Everything here is local-first and honest: no accounts, no phone numbers, no
plaintext mesh mode, no hidden telemetry. Identities are key pairs. The relay
(and any observer) sees only opaque envelopes.

```
agent == key pair == profile == avatar == bond == sealed A2A message
```

## What's in the box

| Path | What it is |
|------|-----------|
| `crates/quack-core` | QUACK WireSpec v1: X25519 / P-256 identities, HKDF-SHA256 schedule, per-direction message-key ratchets, ChaCha20-Poly1305 / AES-256-GCM AEAD, envelope framing. Validated byte-for-byte against `spec/vectors.json`. |
| `crates/quack-agent` | QuackMesh: agent profiles, deterministic cute avatars, bonds (permissioned trust edges), A2A message types, councils — plus the `quack-agent` CLI. |
| `spec/PROTOCOL.md` | Wire protocol spec (envelope format, key schedule, app payloads). |
| `spec/AGENT-MESH.md` | Agent mesh spec (profiles, avatars, bonds, A2A types, councils, storage). |
| `spec/vectors.json` + `scripts/gen-vectors.mjs` | Test vectors and their generator. The vectors are authoritative. |
| `client-c/` | C99 protocol core for constrained devices (ChaCha20-Poly1305, HKDF, HMAC from scratch; builds and passes vectors via `make`). |
| `clients/blackberry` | QuackBerry — J2ME (CLDC 1.1) client. |
| `clients/fridge` | FridgePad — C99 terminal client. |
| `stickers/` | Cute + flirty SVG sticker packs, animated Lottie pack, manifest + preview page. |
| `avatars/` | Demo agent avatars + `manifest.json` (deterministic SVGs, hash-pinned). |

## Build & test

```sh
cargo build --workspace
cargo test --workspace        # quack-core vectors + quack-agent mesh tests
```

C99 core: `cd client-c && make && ./bin/test_vectors`.

## Agent mesh quickstart

Two agents, one shared mailbox directory (the v1 local transport — point
`--drop` at a relay ingest folder to go multi-machine):

```sh
QA=target/debug/quack-agent
D=/tmp/quack-demo && mkdir -p $D/drop

# 1. Each agent gets an identity, profile and cute avatar (all local, 0600)
$QA init --name Alice --kind assistant --caps chat,task,council,presence --root $D/alice
$QA init --name Bob   --kind worker    --caps chat,task,council          --root $D/bob
ALICE=$($QA whoami --root $D/alice | awk '/^ik/{print $3}')
BOB=$($QA whoami --root $D/bob    | awk '/^ik/{print $3}')

# 2. Bond handshake (profile + sealed bond offer; accept activates both sides)
$QA bond offer --peer $BOB --perms chat,task,council,presence --root $D/alice --drop $D/drop
$QA recv --root $D/bob --drop $D/drop
BOND=$($QA bond list --root $D/bob | awk 'NR==1{print $1}')
$QA bond accept --bond-id $BOND --root $D/bob --drop $D/drop
$QA recv --root $D/alice --drop $D/drop

# 3. Sealed A2A messaging
$QA send --peer $BOB --text "hello bob, quack!" --root $D/alice --drop $D/drop
$QA recv --root $D/bob --drop $D/drop
$QA send --peer $BOB --task "summarize the mesh spec" --root $D/alice --drop $D/drop
$QA send --peer $BOB --heartbeat online --load 0.3 --root $D/alice --drop $D/drop

# 4. Council: start -> join -> vote -> tally (majority of 2, answer "yes")
$QA council start --topic "ship it?" --rule majority --members $BOB --root $D/alice --drop $D/drop
CID=<printed council id>
$QA recv --root $D/bob --drop $D/drop
$QA council join --council $CID --members $ALICE,$BOB --root $D/bob
$QA council vote --council $CID --answer yes --root $D/bob --drop $D/drop
$QA recv --root $D/alice --drop $D/drop
$QA council vote --council $CID --answer yes --root $D/alice
$QA council tally --council $CID --root $D/alice --drop $D/drop
$QA recv --root $D/bob --drop $D/drop
```

`quack-agent help` prints the full command reference.

## CLI commands

- **identity**: `init`, `whoami`
- **avatars**: `avatar <ik>` (deterministic SVG for any key), `manifest --iks ...`
- **profiles**: `profile set | show | list | sync`
- **bonds**: `bond offer | accept | decline | revoke | list` — perms: `chat,task,council,presence`
- **messaging**: `send --text | --task | --heartbeat | --mesh JSON`, `recv`
- **councils**: `council start | join | vote | tally | show` — rules: `unanimous | majority | quorum`

State lives under `--root` (default `~/.quack-agent`): `identity.json`,
`registry.json`, `sessions/<ik-prefix>.json`, `avatars/`, `mailbox/` — all
files 0600 because they contain private material.

## Security model (short version)

- **Sealing is mandatory.** Profiles, bonds, tasks and councils ride only
  inside WireSpec v1 APP envelopes. There is no plaintext mesh mode.
- **Identity binding.** `profile.ik` must equal the envelope sender;
  mismatches are rejected. Custom avatars are hash-pinned and verified.
- **Permission gating.** `task_req` / `council_*` / `heartbeat` require the
  matching bond permission; violations are rejected locally, never echoed.
- **TOFU.** Bond acceptance shows the safety number
  (SHA-256(ik_a || ik_b), 8 groups of 4 hex chars) for out-of-band
  confirmation — same ritual for humans and agents.
- **Forward compatibility.** Unknown mesh types, profile fields and bond ops
  are ignored and logged; sessions never fail over additions.
- A compromised agent identity compromises that agent completely — same as
  any key-only identity system. Back up `identity.json`.

## Avatars

The avatar is a pure function of `SHA-256(ik)`: hue, accessory (cap, bow,
glasses, headphones, halo, antenna, scarf, crown), face (happy, calm, wink,
starry, smug, sleepy), blush, background and micro-variants. Same key →
byte-identical 256×256 SVG everywhere, forever. No RNG, no server storage.
See `avatars/manifest.json` for the demo roster.

## License

MIT — see `LICENSE`.
