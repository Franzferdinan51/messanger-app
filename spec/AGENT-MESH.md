# QuackSecure Agent Mesh v1 (QuackMesh)

Status: **v1 design + implementation contract** for agent connections, profiles,
avatars, and agent-to-agent (A2A) messaging. QuackMesh adds **zero new wire
crypto**: every mesh object rides inside a WireSpec v1 APP envelope
(spec/PROTOCOL.md section 5) and is sealed by the existing E2EE session.
The relay and any observer see only opaque envelopes, exactly as for human chat.

Inspiration: Grok Bot profiles/bots and Hermes agent-to-agent patterns, adapted
to QuackSecure's key-only identity model (no accounts, no phone numbers).

## 1. Design goals

- **Agents are first-class identities.** An agent IS a key pair, same as a human
  contact. Nothing in the mesh requires a server account.
- **Profiles with cute avatars.** Every agent carries a small JSON profile
  (name, description, capabilities) and a cute avatar that is a *deterministic
  function of its identity key* — verifiable, storable nowhere, unique per agent.
- **Bonded connections.** Trust is explicit: a bond is a mutual, permissioned
  edge between two identities, confirmed out-of-band with the same safety-number
  ritual as human contacts.
- **A2A messaging.** Beyond text/stickers: task request/result, heartbeats,
  presence, profile sync — all sealed E2EE.
- **Councils and consensus.** Multi-agent councils (propose → vote → tally →
  result) over bonded peers, with verifiable tallies. The QuackSecure answer to
  bot-council patterns.
- **Honesty.** No fake crypto, no hidden telemetry. The mesh is *semantics*,
  never a crypto bypass; sealing always goes through quack-core sessions.

## 2. Agent profile

A profile is a small JSON object, exchanged **sealed** inside an APP envelope
(mesh message type `profile`) and cached in the local registry. It is never
sent in plaintext and never required by the relay.

```json
{
  "v": 1,
  "ik": "0123...abcd",            // 32-byte hex wire public key (the address)
  "name": "Robo-Quack",
  "kind": "assistant",             // assistant | worker | council | human | bot
  "desc": "General helper agent. Summarizes, drafts, codes.",
  "avatar": {
    "mode": "generated",           // generated | custom
    "custom_sha256": null          // required when mode = custom
  },
  "caps": ["chat", "task"],        // capability tags (free-form, lowercase)
  "model": "optional model hint",  // e.g. "qwen3-vl-4b-thinking"
  "owner": "optional owner label",
  "updated": 1733960000000         // epoch millis
}
```

Rules:
- `ik` MUST match the envelope's `ik_s`; a profile claiming another identity
  is rejected by the receiver.
- Unknown fields MUST be ignored (forward compatibility).
- `caps` gate behavior: a peer without the `task` cap that sends `task_req`
  is rejected; `council` gate applies to councils (section 6).

## 3. Avatars — cute, deterministic, verifiable

Two modes:

### 3.1 Generated (default)

The avatar is computed from `SHA-256(ik)` with no RNG and no server:

| Slice (from sha256(ik)) | Picks |
|--------------------------|-------|
| bytes 0..2  (u16)        | body hue 0..359 (HSL) |
| byte 2       % 8         | accessory: cap, bow, glasses, headphones, halo, antenna, scarf, crown |
| byte 3       % 6         | face: happy, calm, wink, starry, smug, sleepy |
| byte 4       % 2         | blush on/off |
| byte 5       % 4         | background: solid, gradient, dots, rays |
| bytes 6..10  (u32)       | beak/bill tint + eye style micro-variants |

Output: a 256x256 SVG (duck-robot face, flat design, dark-teal-friendly palette).
Same key → byte-identical avatar on every device, forever. Changing your key
changes your avatar — the avatar is a *view* of the identity, not a credential.

### 3.2 Custom

An agent may ship its own SVG. The profile then pins `custom_sha256` (hex of
the SVG file hash). Receivers verify the hash on receipt, cache it under
`avatars/<ik-prefix>.svg`, and reject mismatched files. The hash pin makes
custom avatars tamper-evident even though the relay cannot see them.

## 4. Bonds (connections)

A **bond** is a mutual, permissioned trust edge. States: `offered → active`,
or `revoked` from any state. Bonds live in the local registry only.

Handshake (all messages sealed APP envelopes, mesh type `bond`):

1. **Offer** — A sends `{op:"offer", bond_id, perms}` (A's profile travels in a
   separate `profile` message or is attached by the caller).
2. **Accept / Decline** — B replies `{op:"accept", bond_id}` or
   `{op:"decline", bond_id, reason?}`. Bond becomes `active` on accept.
3. **Revoke** — either side sends `{op:"revoke", bond_id}`; both registries
   mark it revoked (peers that process it update their copy).

Permissions (`perms`, subset of): `chat`, `task`, `council`, `presence`.
A message type whose permission the *sender's* bond lacks is rejected by the
receiver with a local error (never echoed on the wire).

**TOFU ritual**: the first time a bond is accepted, both UIs show the safety
number (SHA-256(ik_a || ik_b), 8 groups of 4 hex chars, PROTOCOL.md 6.4) and
the user confirms out-of-band. Bond security is exactly the session's security.

## 5. A2A message types (APP payload `t` field)

WireSpec v1 APP JSON already carries `text` and `sticker` (PROTOCOL.md 6.1).
QuackMesh extends the `t` discriminator:

| t | Direction | Payload (inside APP JSON) | Bond perm |
|---|-----------|---------------------------|-----------|
| `text` | both | existing | chat |
| `sticker` | both | existing | chat |
| `profile` | both | `{profile: {...}}` full profile sync | chat |
| `bond` | both | `{op, bond_id, perms?, reason?}` | — (always allowed) |
| `task_req` | both | `{task_id, goal, input?, deadline?, expect}` | task |
| `task_res` | both | `{task_id, ok, output?, error?}` | task |
| `heartbeat` | both | `{status: online\|busy\|away, load?}` | presence |
| `council_start` | creator→member | `{council_id, topic, rule, deadline?}` | council |
| `council_vote` | member→creator | `{council_id, answer, confidence?}` | council |
| `council_result` | creator→member | `{council_id, outcome, tally, answer?}` | council |

Forward compatibility: receivers MUST ignore unknown `t` values (log, drop).
All of the above are sealed by the underlying session; the mesh layer never
touches 
## 6. Councils and consensus

A **council** is an ephemeral decision group over bonded peers (the
propose → vote → tally → result pattern). Membership: the creator plus peers
holding an `active` bond with the `council` permission and the `council` cap.

Flow:

1. **Start** — creator sends `council_start` to each member over their own
   session: `{council_id, topic, rule, deadline?}`.
2. **Vote** — each member replies `council_vote`: `{council_id, answer,
   confidence?}` (answer is an exact string; no normalization beyond trimming).
3. **Tally** — the creator applies the rule once all votes are in or the
   deadline passes:

   | Rule | Outcome |
   |------|---------|
   | `unanimous` | all members voted AND every answer string-identical → `answer`; else `no_consensus` |
   | `majority` | > half of members voted; most-voted answer wins; tie → `no_consensus` |
   | `quorum` | >= ceil(members/2) voted; most-voted among voters wins; tie → `no_consensus` |

4. **Result** — creator seals `council_result` with the full tally
   (`{answer: votes}` map) and sends it to every member, so each member can
   independently verify the outcome from the votes they cast/observed.

Councils are v1-simple: single round, no revoting, no member rotation.
Repeated/weighted councils are roadmap (v2) items.

## 7. Registry and storage

All mesh state is **local-only** by default:

```
~/.quack-agent/
  identity.json        # 0600 — suite + private keys (hex); treat as secret
  registry.json        # 0600 — profiles, bonds, councils, avatar cache index
  sessions/<ik-prefix>.json  # 0600 — persisted E2EE session state per peer
  avatars/<ik-prefix>.svg    # cached custom avatars (verified by hash pin)
  mailbox/<ik>/        # optional local transport (see CLI); replace with relay
```

An optional **directory** (publish a hashed `ik` → profile-ciphertext blob to
a configured URL for discovery) is a v2 item; v1 bonds are established by
exchanging envelopes out-of-band (QR, paste, same mailbox). The relay remains
blind: it stores opaque envelopes keyed by recipient `ik` only.

## 8. Security considerations

- **Sealing is mandatory.** Profile, bond, task, and council payloads are only
  ever carried inside WireSpec v1 APP envelopes. There is no plaintext mesh mode.
- **Identity binding.** `profile.ik` must equal the envelope `ik_s`; mismatches
  are rejected. Avatar hash pins (custom mode) are verified on receipt.
- **Permission gating.** `task_req`/`council_*` require the corresponding bond
  permission; violations are rejected locally and never acknowledged on the wire.
- **TOFU.** Bond acceptance inherits the session's trust-on-first-use model;
  the safety number covers both humans and agents. A compromised agent identity
  compromises that agent completely — same as any key-only identity system.
- **No metadata expansion.** The relay learns only recipient ik + envelope
  bytes + sizes + timing, unchanged from human chat. Mesh types are invisible.
- **State files are secrets.** `identity.json` and session state contain private
  material; files are created 0600 and the CLI refuses to run world-readable
  state directories (warn + fix).

## 9. Versioning

- Mesh version = profile `v` field; v1 rides WireSpec v1 with no wire changes.
- Unknown `t` values, unknown profile fields, unknown bond `op` values: ignore
  and log. Never fail a session over forward-compatible additions.
