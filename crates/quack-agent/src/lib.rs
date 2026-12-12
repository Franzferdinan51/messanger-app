//! QuackMesh — the agent mesh layer over QuackSecure WireSpec v1.
//!
//! Implements spec/AGENT-MESH.md: agent profiles, deterministic cute avatars,
//! bonded connections, A2A message types (profile sync, bonds, tasks,
//! heartbeats, councils) and council consensus. The mesh is semantics only —
//! every payload is sealed by a quack-core session; there is no plaintext
//! mesh mode.
#![deny(unsafe_code)]

pub mod a2a;
pub mod avatar;
pub mod bond;
pub mod council;
pub mod error;
pub mod mesh;
pub mod profile;
pub mod registry;
pub mod store;

pub use error::{MeshError, Result as MeshResult};

pub use a2a::MeshMessage;
pub use bond::{Bond, BondOp, BondState, Perm};
pub use council::{Council, CouncilRule, Tally};
pub use profile::{AgentProfile, AvatarSpec};
pub use registry::Registry;

/// Current epoch millis (0 if the clock is behind the epoch).
pub fn now_millis() -> u64 {
    std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_millis() as u64)
        .unwrap_or(0)
}

/// 32-hex-char uuid-ish dedupe id from the OS RNG.
pub fn random_id<R: rand::CryptoRng + rand::RngCore>(rng: &mut R) -> String {
    let mut b = [0u8; 16];
    rng.fill_bytes(&mut b);
    quack_core::hexmod::encode(&b)
}
