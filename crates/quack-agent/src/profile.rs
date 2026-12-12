//! Agent profiles — spec/AGENT-MESH.md section 2.
//!
//! A profile travels sealed inside an APP envelope (mesh type "profile") and
//! is cached in the local registry. The ik field MUST match the envelope
//! sender; validate() enforces shape rules, mesh.rs enforces the binding.

use serde::{Deserialize, Serialize};

use crate::now_millis;

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AvatarSpec {
    /// "generated" (deterministic from ik) or "custom" (hash-pinned SVG).
    pub mode: String,
    /// Required when mode = "custom": hex sha256 of the SVG file.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub custom_sha256: Option<String>,
}

impl AvatarSpec {
    pub fn generated() -> AvatarSpec {
        AvatarSpec { mode: "generated".into(), custom_sha256: None }
    }
    pub fn custom(sha256_hex: &str) -> AvatarSpec {
        AvatarSpec { mode: "custom".into(), custom_sha256: Some(sha256_hex.to_string()) }
    }
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub struct AgentProfile {
    /// Profile format version.
    pub v: u32,
    /// 32-byte hex wire public key — the agent address.
    pub ik: String,
    pub name: String,
    /// assistant | worker | council | human | bot
    #[serde(default = "default_kind")]
    pub kind: String,
    #[serde(default)]
    pub desc: String,
    pub avatar: AvatarSpec,
    /// Capability tags (free-form, lowercase): chat, task, council, vision...
    #[serde(default)]
    pub caps: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub model: Option<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub owner: Option<String>,
    /// Epoch millis of last update.
    pub updated: u64,
}

fn default_kind() -> String {
    "assistant".to_string()
}

impl AgentProfile {
    /// Minimal valid profile for an identity.
    pub fn new(ik_hex: &str, name: &str) -> AgentProfile {
        AgentProfile {
            v: 1,
            ik: ik_hex.to_string(),
            name: name.to_string(),
            kind: default_kind(),
            desc: String::new(),
            avatar: AvatarSpec::generated(),
            caps: Vec::new(),
            model: None,
            owner: None,
            updated: now_millis(),
        }
    }

    pub fn has_cap(&self, cap: &str) -> bool {
        self.caps.iter().any(|c| c == cap)
    }

    /// Shape validation. The ik-vs-envelope binding is checked by the mesh layer.
    pub fn validate(&self) -> Result<(), String> {
        if self.v != 1 {
            return Err(format!("unsupported profile v{}", self.v));
        }
        let ik = quack_core::hexmod::decode(&self.ik).map_err(|e| format!("ik: {e}"))?;
        if ik.len() != 32 {
            return Err("ik must be 32 bytes".into());
        }
        if self.name.trim().is_empty() {
            return Err("name must not be empty".into());
        }
        match self.avatar.mode.as_str() {
            "generated" => {}
            "custom" => {
                let h = self.avatar.custom_sha256.as_deref().ok_or("custom avatar needs custom_sha256")?;
                let b = quack_core::hexmod::decode(h).map_err(|e| format!("custom_sha256: {e}"))?;
                if b.len() != 32 {
                    return Err("custom_sha256 must be 32 bytes".into());
                }
            }
            m => return Err(format!("unknown avatar mode {m}")),
        }
        for c in &self.caps {
            if c.is_empty() || !c.chars().all(|ch| ch.is_ascii_lowercase() || ch.is_ascii_digit() || ch == '_' || ch == '-') {
                return Err(format!("bad cap tag {c:?}"));
            }
        }
        Ok(())
    }

    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }
    pub fn from_json(bytes: &[u8]) -> Result<AgentProfile, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ik_hex() -> String {
        quack_core::hexmod::encode(&[7u8; 32])
    }

    #[test]
    fn valid_profile_roundtrips() {
        let mut p = AgentProfile::new(&ik_hex(), "Robo-Quack");
        p.caps = vec!["chat".into(), "task".into()];
        p.validate().unwrap();
        let j = p.to_json().unwrap();
        let p2 = AgentProfile::from_json(&j).unwrap();
        assert_eq!(p, p2);
    }

    #[test]
    fn rejects_bad_shapes() {
        let mut p = AgentProfile::new(&ik_hex(), "x");
        assert!(p.validate().is_ok()); // minimal profile is valid
        p.name = "  ".into();
        assert!(p.validate().is_err());
        p.name = "x".into();
        p.ik = "zz".into();
        assert!(p.validate().is_err());
        p.ik = ik_hex();
        p.avatar = AvatarSpec::custom("deadbeef");
        assert!(p.validate().is_err()); // wrong hash length
        p.avatar = AvatarSpec::custom(&quack_core::hexmod::encode(&[1u8; 32]));
        p.validate().unwrap();
        p.caps = vec!["BAD CAP".into()];
        assert!(p.validate().is_err());
    }
}
