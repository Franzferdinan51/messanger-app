//! APP payload JSON — spec/PROTOCOL.md section 6.1.
//!
//! Field order matters for byte-exact envelope vectors: serialize as
//! t, ts, id, sticker, reply, react, editOf, ttl, pin (optional fields are
//! omitted when absent), matching JSON.stringify insertion order in
//! scripts/gen-vectors.mjs.

use serde::{Deserialize, Serialize};

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct StickerRef {
    pub pack: String,
    pub id: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct ReactRef {
    pub to: String,
    pub emoji: String,
}

#[derive(Clone, Debug, Serialize, Deserialize)]
pub struct AppMessage {
    /// Text body (optional when a sticker is present).
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub t: Option<String>,
    /// Sender epoch millis.
    pub ts: i64,
    /// Dedupe key (uuid-ish string from the sender).
    pub id: String,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub sticker: Option<StickerRef>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub reply: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub react: Option<ReactRef>,
    #[serde(rename = "editOf", skip_serializing_if = "Option::is_none", default)]
    pub edit_of: Option<String>,
    /// Self-destruct window in seconds.
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub ttl: Option<u64>,
    #[serde(skip_serializing_if = "Option::is_none", default)]
    pub pin: Option<bool>,
    /// QuackMesh A2A payload (spec/AGENT-MESH.md section 5); opaque to the core.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub mesh: Option<serde_json::Value>,
}

impl AppMessage {
    pub fn text(id: &str, ts: i64, t: &str) -> Self {
        AppMessage {
            t: Some(t.to_string()),
            ts,
            id: id.to_string(),
            sticker: None,
            reply: None,
            react: None,
            edit_of: None,
            ttl: None,
            pin: None,
            mesh: None,
        }
    }

    pub fn to_json(&self) -> Result<Vec<u8>, serde_json::Error> {
        serde_json::to_vec(self)
    }

    pub fn from_json(bytes: &[u8]) -> Result<AppMessage, serde_json::Error> {
        serde_json::from_slice(bytes)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn vector_json_shape() {
        let m = AppMessage {
            t: Some("hello \u{1f986}".to_string()),
            ts: 1733960000000,
            id: "vec-msg-1".to_string(),
            sticker: None, reply: None, react: None, edit_of: None, ttl: None, pin: None, mesh: None,
        };
        assert_eq!(
            String::from_utf8(m.to_json().unwrap()).unwrap(),
            "{\"t\":\"hello \u{1f986}\",\"ts\":1733960000000,\"id\":\"vec-msg-1\"}"
        );
    }
}
