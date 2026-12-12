//! Per-direction KDF chains + replay window — spec/PROTOCOL.md section 4.
//!
//! Message keys are pure functions of (base chain, counter), so any counter
//! within the replay window stays derivable after out-of-order arrivals.

use crate::kdf::{chain_advance, chain_from_root, msg_key};

pub const WINDOW: u64 = 64;

#[derive(Clone, Debug)]
pub struct Chain {
    /// Base chain key for counter 0 (replaced on REKEY).
    pub base: [u8; 32],
    /// Next counter to be used for SENDING on this direction.
    pub send_counter: u64,
    /// Highest counter accepted on the RECEIVE direction of the peer's chain.
    pub highest_seen: Option<u64>,
    /// Replay bitmap: bit d set => counter (highest_seen - d) already used.
    pub window_bits: u64,
}

impl Chain {
    pub fn from_root(root: &[u8; 32], a2b: bool) -> Chain {
        Chain {
            base: chain_from_root(root, a2b),
            send_counter: 0,
            highest_seen: None,
            window_bits: 0,
        }
    }

    /// Message key at an arbitrary counter: HKDF(chain_i, chain_i, MSG||BE64(i))
    /// where chain_i is the chain iterated `counter` times from base.
    pub fn msg_key(&self, counter: u64) -> [u8; 32] {
        msg_key(&chain_at(&self.base, counter), counter)
    }

    pub fn nonce(&self, counter: u64) -> [u8; 12] {
        let mut n = [0u8; 12];
        n[..8].copy_from_slice(&counter.to_be_bytes());
        n
    }

    /// Advance the send direction (call after sealing at send_counter).
    pub fn advance_send(&mut self) {
        self.send_counter += 1;
    }

    /// Record a received counter. Returns Err if duplicate or outside the window.
    pub fn record_seen(&mut self, counter: u64) -> Result<(), u64> {
        match self.highest_seen {
            None => {
                self.highest_seen = Some(counter);
                self.window_bits |= 1;
                Ok(())
            }
            Some(h) => {
                if counter > h {
                    let shift = counter - h;
                    self.window_bits = if shift >= WINDOW { 0 } else { self.window_bits << shift };
                    self.window_bits |= 1;
                    self.highest_seen = Some(counter);
                    Ok(())
                } else {
                    let diff = h - counter;
                    if diff >= WINDOW || (self.window_bits >> diff) & 1 == 1 {
                        Err(counter)
                    } else {
                        self.window_bits |= 1 << diff;
                        Ok(())
                    }
                }
            }
        }
    }

    /// Reset after REKEY: new base, counters back to zero.
    pub fn reset(&mut self, new_root: &[u8; 32], a2b: bool) {
        self.base = chain_from_root(new_root, a2b);
        self.send_counter = 0;
        self.highest_seen = None;
        self.window_bits = 0;
    }
}

/// Derive the chain key at an arbitrary counter from a base (for out-of-order
/// reception within the window).
pub fn chain_at(base: &[u8; 32], counter: u64) -> [u8; 32] {
    let mut k = *base;
    for i in 0..counter {
        k = chain_advance(&k, i);
    }
    k
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn window_basics() {
        let mut c = Chain::from_root(&[1u8; 32], true);
        assert!(c.record_seen(0).is_ok());
        assert!(c.record_seen(0).is_err()); // duplicate
        assert!(c.record_seen(1).is_ok());
        assert!(c.record_seen(0).is_err()); // still in window, seen
        assert!(c.record_seen(70).is_ok()); // jumps window
        assert!(c.record_seen(5).is_err()); // fell out of window (min accepted: 70-63=7)
        assert!(c.record_seen(9).is_ok()); // 9 is still inside [7..70]
        assert!(c.record_seen(71).is_ok());
    }
    #[test]
    fn chain_at_matches_advance() {
        let base = [42u8; 32];
        let c1 = chain_advance(&base, 0);
        assert_eq!(chain_at(&base, 1), c1);
        assert_eq!(chain_at(&base, 0), base);
    }
}
