//! Envelope framing — spec/PROTOCOL.md section 2.
//!
//! ver(1) || suite(1) || typ(1) || ik_s(32) || ik_r(32) || len(u32 BE) || payload
//! The first 67 bytes (ver||suite||typ||ik_s||ik_r) are the AEAD AAD for all
//! encrypted types. NOTE: an earlier draft of this file said 81; the
//! generator (scripts/gen-vectors.mjs) and spec/vectors.json are authoritative:
//! AAD_LEN = 67, full pre-payload header = 71 bytes.

use crate::error::{QuackError, Result};

/// AAD length: ver(1) + suite(1) + typ(1) + ik_s(32) + ik_r(32).
pub const AAD_LEN: usize = 67;
/// Full header including the u32 BE payload length field.
pub const HEADER_LEN: usize = AAD_LEN + 4;
pub const MAX_ENVELOPE: usize = 128 * 1024;
pub const VERSION: u8 = 1;

#[derive(Clone, Copy, PartialEq, Eq, Debug)]
#[repr(u8)]
pub enum Typ {
    Init = 0x01,
    Rekey = 0x02,
    App = 0x03,
    Ack = 0x04,
}

impl Typ {
    pub fn from_u8(v: u8) -> Result<Typ> {
        match v {
            0x01 => Ok(Typ::Init),
            0x02 => Ok(Typ::Rekey),
            0x03 => Ok(Typ::App),
            0x04 => Ok(Typ::Ack),
            other => Err(QuackError::Type(other)),
        }
    }
}

#[derive(Clone, Debug)]
pub struct Envelope {
    pub ver: u8,
    pub suite: u8,
    pub typ: Typ,
    pub ik_s: [u8; 32],
    pub ik_r: [u8; 32],
    pub payload: Vec<u8>,
}

impl Envelope {
    pub fn new(suite: u8, typ: Typ, ik_s: [u8; 32], ik_r: [u8; 32], payload: Vec<u8>) -> Self {
        Envelope { ver: VERSION, suite, typ, ik_s, ik_r, payload }
    }

    /// AAD = ver || suite || typ || ik_s || ik_r (67 bytes).
    pub fn aad(&self) -> [u8; AAD_LEN] {
        let mut a = [0u8; AAD_LEN];
        a[0] = self.ver;
        a[1] = self.suite;
        a[2] = self.typ as u8;
        a[3..35].copy_from_slice(&self.ik_s);
        a[35..67].copy_from_slice(&self.ik_r);
        a
    }

    pub fn encode(&self) -> Vec<u8> {
        let mut out = Vec::with_capacity(HEADER_LEN + self.payload.len());
        out.extend_from_slice(&self.aad());
        out.extend_from_slice(&(self.payload.len() as u32).to_be_bytes());
        out.extend_from_slice(&self.payload);
        out
    }

    pub fn decode(bytes: &[u8]) -> Result<Envelope> {
        if bytes.len() < HEADER_LEN {
            return Err(QuackError::Envelope("too short".into()));
        }
        if bytes[0] != VERSION {
            return Err(QuackError::Envelope(format!("unsupported version {}", bytes[0])));
        }
        let suite = bytes[1];
        if suite != 0x01 && suite != 0x02 {
            return Err(QuackError::Suite(suite));
        }
        let typ = Typ::from_u8(bytes[2])?;
        let mut ik_s = [0u8; 32];
        let mut ik_r = [0u8; 32];
        ik_s.copy_from_slice(&bytes[3..35]);
        ik_r.copy_from_slice(&bytes[35..67]);
        let len = u32::from_be_bytes([bytes[67], bytes[68], bytes[69], bytes[70]]) as usize;
        if len > MAX_ENVELOPE.saturating_sub(HEADER_LEN) {
            return Err(QuackError::Envelope(format!("payload too large: {len}")));
        }
        if bytes.len() != HEADER_LEN + len {
            return Err(QuackError::Envelope(format!(
                "length mismatch: header says {len}, envelope has {}",
                bytes.len().saturating_sub(HEADER_LEN)
            )));
        }
        Ok(Envelope {
            ver: VERSION,
            suite,
            typ,
            ik_s,
            ik_r,
            payload: bytes[HEADER_LEN..].to_vec(),
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn roundtrip() {
        let env = Envelope::new(1, Typ::App, [7u8; 32], [9u8; 32], vec![1, 2, 3]);
        let bytes = env.encode();
        assert_eq!(bytes.len(), HEADER_LEN + 3);
        let dec = Envelope::decode(&bytes).unwrap();
        assert_eq!(dec.typ, Typ::App);
        assert_eq!(dec.payload, vec![1, 2, 3]);
        assert_eq!(dec.ik_s, [7u8; 32]);
    }
    #[test]
    fn aad_is_67_bytes() {
        let env = Envelope::new(1, Typ::Init, [7u8; 32], [9u8; 32], vec![]);
        assert_eq!(env.aad().len(), 67);
        assert_eq!(env.aad()[2], 0x01);
    }
    #[test]
    fn rejects_bad() {
        assert!(Envelope::decode(&[0u8; 10]).is_err());
        let mut bytes = Envelope::new(1, Typ::App, [0u8; 32], [0u8; 32], vec![]).encode();
        bytes[0] = 9;
        assert!(Envelope::decode(&bytes).is_err());
        let mut bytes2 = Envelope::new(1, Typ::App, [0u8; 32], [0u8; 32], vec![]).encode();
        bytes2[1] = 3;
        assert!(Envelope::decode(&bytes2).is_err());
    }
}
