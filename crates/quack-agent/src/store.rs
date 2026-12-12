//! Local state files with 0600 permissions — spec/AGENT-MESH.md sections 7-8.
//!
//! Identity, registry, per-peer session state and the mailbox transport all
//! live under one root directory (default ~/.quack-agent).

use std::fs;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

use quack_core::keys::Identity;
use quack_core::session::SessionState;

use crate::error::{MeshError, Result};
use crate::registry::Registry;

/// Layout root for one agent.
pub struct AgentDir {
    pub root: PathBuf,
}

impl AgentDir {
    pub fn open(root: impl Into<PathBuf>) -> Result<AgentDir> {
        let root = root.into();
        fs::create_dir_all(&root)?;
        fs::create_dir_all(root.join("sessions"))?;
        fs::create_dir_all(root.join("avatars"))?;
        fs::create_dir_all(root.join("mailbox"))?;
        Ok(AgentDir { root })
    }

    pub fn identity_path(&self) -> PathBuf {
        self.root.join("identity.json")
    }
    pub fn registry_path(&self) -> PathBuf {
        self.root.join("registry.json")
    }
    pub fn session_path(&self, peer_ik_hex: &str) -> PathBuf {
        self.root.join("sessions").join(format!("{}.json", prefix(peer_ik_hex)))
    }
    pub fn avatar_path(&self, ik_hex: &str) -> PathBuf {
        self.root.join("avatars").join(format!("{}.svg", prefix(ik_hex)))
    }
    pub fn mailbox_dir(&self, peer_ik_hex: &str) -> PathBuf {
        self.root.join("mailbox").join(prefix(peer_ik_hex))
    }

    pub fn load_registry(&self) -> Result<Registry> {
        let p = self.registry_path();
        if !p.exists() {
            return Ok(Registry::default());
        }
        let bytes = fs::read(&p)?;
        Ok(serde_json::from_slice(&bytes)?)
    }

    pub fn save_registry(&self, r: &Registry) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(r)?;
        self.write_private(&self.registry_path(), &bytes)
    }

    /// Save identity material as JSON: {suite, secret, wire, y?}.
    pub fn save_identity(&self, id: &Identity) -> Result<()> {
        let (suite, secret, wire, y) = match id {
            Identity::X25519(sk, wire) => (
                1u8,
                quack_core::hexmod::encode(&sk.to_bytes()),
                quack_core::hexmod::encode(wire),
                None,
            ),
            Identity::P256(sk, x, y) => {
                let g = sk.to_bytes();
                let mut s = [0u8; 32];
                s.copy_from_slice(&g);
                (
                    2u8,
                    quack_core::hexmod::encode(&s),
                    quack_core::hexmod::encode(x),
                    Some(quack_core::hexmod::encode(y)),
                )
            }
        };
        let json = serde_json::json!({ "suite": suite, "secret": secret, "wire": wire, "y": y });
        self.write_private(&self.identity_path(), &serde_json::to_vec_pretty(&json)?)
    }

    pub fn load_identity(&self) -> Result<Option<Identity>> {
        let p = self.identity_path();
        if !p.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&p)?;
        let v: serde_json::Value = serde_json::from_slice(&bytes)?;
        let suite = v["suite"]
            .as_u64()
            .ok_or_else(|| MeshError::mesh("identity: missing suite"))? as u8;
        let secret = hex32(v["secret"].as_str().unwrap_or(""))?;
        let wire = hex32(v["wire"].as_str().unwrap_or(""))?;
        let y = match v.get("y").and_then(|y| y.as_str()) {
            Some(s) => Some(hex32(s)?),
            None => None,
        };
        Ok(Some(Identity::import(suite, &secret, &wire, y.as_ref())?))
    }

    pub fn save_session(&self, peer_ik_hex: &str, st: &SessionState) -> Result<()> {
        let bytes = serde_json::to_vec_pretty(st)?;
        self.write_private(&self.session_path(peer_ik_hex), &bytes)
    }

    pub fn load_session(&self, peer_ik_hex: &str) -> Result<Option<SessionState>> {
        let p = self.session_path(peer_ik_hex);
        if !p.exists() {
            return Ok(None);
        }
        let bytes = fs::read(&p)?;
        Ok(Some(serde_json::from_slice(&bytes)?))
    }

    fn write_private(&self, path: &Path, bytes: &[u8]) -> Result<()> {
        fs::write(path, bytes)?;
        #[cfg(unix)]
        {
            fs::set_permissions(path, fs::Permissions::from_mode(0o600))?;
        }
        Ok(())
    }
}

fn prefix(ik_hex: &str) -> String {
    ik_hex.chars().take(16).collect()
}

fn hex32(s: &str) -> Result<[u8; 32]> {
    let v = quack_core::hexmod::decode(s).map_err(MeshError::Hex)?;
    if v.len() != 32 {
        return Err(MeshError::Hex("expected 32 bytes".into()));
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Ok(a)
}
