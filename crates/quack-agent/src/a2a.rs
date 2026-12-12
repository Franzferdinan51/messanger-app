//! A2A mesh message types — spec/AGENT-MESH.md section 5.
//!
//! Mesh messages ride inside the AppMessage "mesh" field (an opaque JSON value
//! to quack-core) and are discriminated by "t". Unknown "t" values are ignored
//! leniently so newer meshes stay compatible with older peers.

use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};

use quack_core::appmsg::AppMessage;

use crate::bond::{BondOp, Perm};
use crate::error::Result;
use crate::profile::AgentProfile;

fn default_expect() -> String {
    "result".to_string()
}

#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
#[serde(tag = "t", rename_all = "snake_case")]
pub enum MeshMessage {
    Profile {
        profile: AgentProfile,
    },
    Bond {
        op: BondOp,
    },
    TaskReq {
        task_id: String,
        goal: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        input: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<u64>,
        #[serde(default = "default_expect")]
        expect: String,
    },
    TaskRes {
        task_id: String,
        ok: bool,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        output: Option<String>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        error: Option<String>,
    },
    Heartbeat {
        status: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        load: Option<f64>,
    },
    CouncilStart {
        council_id: String,
        topic: String,
        rule: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        deadline: Option<u64>,
    },
    CouncilVote {
        council_id: String,
        answer: String,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        confidence: Option<f64>,
    },
    CouncilResult {
        council_id: String,
        outcome: String,
        tally: BTreeMap<String, u32>,
        #[serde(default, skip_serializing_if = "Option::is_none")]
        answer: Option<String>,
    },
}

impl MeshMessage {
    /// Bond permission required to send this mesh type, if any.
    pub fn required_perm(&self) -> Option<Perm> {
        match self {
            MeshMessage::TaskReq { .. } | MeshMessage::TaskRes { .. } => Some(Perm::Task),
            MeshMessage::CouncilStart { .. }
            | MeshMessage::CouncilVote { .. }
            | MeshMessage::CouncilResult { .. } => Some(Perm::Council),
            MeshMessage::Heartbeat { .. } => Some(Perm::Presence),
            MeshMessage::Profile { .. } | MeshMessage::Bond { .. } => None,
        }
    }

    /// Stable lowercase name for logs.
    pub fn name(&self) -> &'static str {
        match self {
            MeshMessage::Profile { .. } => "profile",
            MeshMessage::Bond { .. } => "bond",
            MeshMessage::TaskReq { .. } => "task_req",
            MeshMessage::TaskRes { .. } => "task_res",
            MeshMessage::Heartbeat { .. } => "heartbeat",
            MeshMessage::CouncilStart { .. } => "council_start",
            MeshMessage::CouncilVote { .. } => "council_vote",
            MeshMessage::CouncilResult { .. } => "council_result",
        }
    }

    /// Attach to an AppMessage (caller fills id/ts/text fields).
    pub fn wrap(&self, app: &mut AppMessage) -> Result<()> {
        app.mesh = Some(serde_json::to_value(self)?);
        Ok(())
    }

    /// Strict extract; Err when the mesh value is present but unparseable.
    pub fn unwrap(app: &AppMessage) -> Result<Option<MeshMessage>> {
        match &app.mesh {
            None => Ok(None),
            Some(v) => Ok(Some(serde_json::from_value(v.clone())?)),
        }
    }

    /// Lenient extract: unknown/future mesh types decode to None (spec: ignore
    /// and log; sessions never fail over forward-compatible additions).
    pub fn unwrap_lenient(app: &AppMessage) -> Option<MeshMessage> {
        app.mesh.as_ref().and_then(|v| serde_json::from_value(v.clone()).ok())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> MeshMessage {
        MeshMessage::TaskReq {
            task_id: "t1".into(),
            goal: "summarize".into(),
            input: Some("long text".into()),
            deadline: None,
            expect: "result".into(),
        }
    }

    #[test]
    fn roundtrip_all_variants() {
        let mut p = AgentProfile::new(&quack_core::hexmod::encode(&[9u8; 32]), "Quackers");
        p.caps = vec!["task".into()];
        let mut tally = BTreeMap::new();
        tally.insert("yes".to_string(), 2u32);
        let msgs = vec![
            MeshMessage::Profile { profile: p },
            MeshMessage::Bond { op: BondOp::Accept { bond_id: "b".into() } },
            sample(),
            MeshMessage::TaskRes { task_id: "t1".into(), ok: true, output: Some("done".into()), error: None },
            MeshMessage::Heartbeat { status: "online".into(), load: Some(0.4) },
            MeshMessage::CouncilStart { council_id: "c".into(), topic: "ship it?".into(), rule: "majority".into(), deadline: None },
            MeshMessage::CouncilVote { council_id: "c".into(), answer: "yes".into(), confidence: None },
            MeshMessage::CouncilResult { council_id: "c".into(), outcome: "answer".into(), tally, answer: Some("yes".into()) },
        ];
        for m in &msgs {
            let mut app = AppMessage::text("id", 1, "");
            m.wrap(&mut app).unwrap();
            let back = MeshMessage::unwrap(&app).unwrap().expect("mesh present");
            assert_eq!(&back, m, "variant {}", m.name());
        }
    }

    #[test]
    fn unknown_t_is_ignored_leniently() {
        let mut app = AppMessage::text("id", 1, "plain");
        app.mesh = Some(serde_json::json!({ "t": "totally_new_thing", "x": 1 }));
        assert!(MeshMessage::unwrap_lenient(&app).is_none());
        assert!(MeshMessage::unwrap(&app).is_err()); // strict sees the bad shape
        let plain = AppMessage::text("id", 1, "plain");
        assert!(MeshMessage::unwrap(&plain).unwrap().is_none());
    }

    #[test]
    fn required_perms() {
        assert_eq!(sample().required_perm(), Some(Perm::Task));
        let hb = MeshMessage::Heartbeat { status: "online".into(), load: None };
        assert_eq!(hb.required_perm(), Some(Perm::Presence));
        let bd = MeshMessage::Bond { op: BondOp::Accept { bond_id: "b".into() } };
        assert_eq!(bd.required_perm(), None);
    }
}
