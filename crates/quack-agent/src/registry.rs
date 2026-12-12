//! Local-only registry — spec/AGENT-MESH.md section 7.
//!
//! Holds cached profiles, bonds and councils. Everything here is local state;
//! nothing is published anywhere by default.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use crate::bond::{Bond, BondState};
use crate::council::Council;
use crate::profile::AgentProfile;

#[derive(Debug, Clone, Default, Serialize, Deserialize)]
pub struct Registry {
    /// ik hex -> profile
    pub profiles: BTreeMap<String, AgentProfile>,
    /// bond_id -> bond
    pub bonds: BTreeMap<String, Bond>,
    /// council_id -> council
    pub councils: BTreeMap<String, Council>,
}

impl Registry {
    /// Validate + store a profile.
    pub fn upsert_profile(&mut self, p: AgentProfile) -> Result<(), String> {
        p.validate()?;
        self.profiles.insert(p.ik.clone(), p);
        Ok(())
    }

    pub fn profile(&self, ik_hex: &str) -> Option<&AgentProfile> {
        self.profiles.get(ik_hex)
    }

    /// The most recent non-revoked bond with a peer, if any.
    pub fn bond_with(&self, peer_ik: &str) -> Option<&Bond> {
        self.bonds
            .values()
            .filter(|b| b.peer_ik == peer_ik && b.state != BondState::Revoked)
            .max_by_key(|b| b.updated)
    }

    pub fn active_bonds(&self) -> Vec<&Bond> {
        self.bonds.values().filter(|b| b.state == BondState::Active).collect()
    }

    pub fn upsert_bond(&mut self, b: Bond) {
        self.bonds.insert(b.bond_id.clone(), b);
    }

    pub fn bond(&self, bond_id: &str) -> Option<&Bond> {
        self.bonds.get(bond_id)
    }

    pub fn bond_mut(&mut self, bond_id: &str) -> Option<&mut Bond> {
        self.bonds.get_mut(bond_id)
    }

    pub fn upsert_council(&mut self, c: Council) {
        self.councils.insert(c.council_id.clone(), c);
    }

    pub fn council(&self, council_id: &str) -> Option<&Council> {
        self.councils.get(council_id)
    }

    pub fn council_mut(&mut self, council_id: &str) -> Option<&mut Council> {
        self.councils.get_mut(council_id)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::bond::Perm;

    fn ik(i: u8) -> String {
        quack_core::hexmod::encode(&[i; 32])
    }

    #[test]
    fn registry_basics() {
        let mut r = Registry::default();
        let mut p = AgentProfile::new(&ik(1), "Quackers");
        p.caps = vec!["chat".into()];
        r.upsert_profile(p).unwrap();
        assert!(r.profile(&ik(1)).is_some());
        assert!(r.profile(&ik(2)).is_none());
        // invalid profile rejected
        let mut bad = AgentProfile::new(&ik(2), "");
        bad.name = " ".into();
        assert!(r.upsert_profile(bad).is_err());

        let b = Bond::new_offer("b1", &ik(1), vec![Perm::Chat]);
        r.upsert_bond(b);
        assert!(r.bond_with(&ik(1)).is_some());
        r.bond_mut("b1").unwrap().revoke();
        assert!(r.bond_with(&ik(1)).is_none());
        assert!(r.active_bonds().is_empty());
    }
}
