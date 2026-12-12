//! QUACK WireSpec v1 session state machine.
//!
//! Initiator sends INIT with its ephemeral public key in the clear; both sides
//! derive the root key and the two per-direction chains. APP / ACK / REKEY
//! envelopes are then sealed and opened with the ratchet. Wire framing and the
//! key schedule follow spec/PROTOCOL.md and are validated by spec/vectors.json.

use rand::{CryptoRng, RngCore};

use crate::aead;
use crate::appmsg::AppMessage;
use crate::envelope::{Envelope, Typ, AAD_LEN};
use crate::error::{QuackError, Result};
use crate::keys::Identity;
use crate::kdf;
use crate::ratchet::Chain;

/// Which side of a session a client is.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Role {
    Initiator,
    Responder,
}

/// A live encrypted session with one peer.
#[derive(Debug)]
pub struct Session {
    identity: Identity,
    /// Peer wire identity (32-byte ik) used for envelope addressing.
    peer_wire: [u8; 32],
    /// Peer full public material for ECDH (X25519: 32B; P-256: SEC1 point).
    peer_full: Vec<u8>,
    role: Role,
    root: [u8; 32],
    /// Chain we send on (initiator: A2B, responder: B2A).
    send_chain: Chain,
    /// Chain we receive on (initiator: B2A, responder: A2B).
    recv_chain: Chain,
    established: bool,
    /// Next expected receive counter on the recv direction (strict in-order v1).
    recv_counter: u64,
    /// Our ephemeral private key while a REKEY exchange is in flight.
    pending_rekey_priv: Option<Vec<u8>>,
}

impl Session {
    /// Create a session. Chains are derived during the INIT handshake.
    ///
    /// * `peer_wire` - the peer's 32-byte wire identity (envelope ik_r).
    /// * `peer_full` - the peer's full public material for ECDH. For X25519
    ///   this equals `peer_wire`; for P-256 it is the SEC1 encoded point.
    pub fn new(
        identity: Identity,
        peer_wire: [u8; 32],
        peer_full: Vec<u8>,
        role: Role,
    ) -> Result<Session> {
        let dummy = Chain::from_root(&[0u8; 32], true);
        Ok(Session {
            identity,
            peer_wire,
            peer_full,
            role,
            root: [0u8; 32],
            send_chain: dummy.clone(),
            recv_chain: dummy,
            established: false,
            recv_counter: 0,
            pending_rekey_priv: None,
        })
    }

    pub fn suite(&self) -> u8 {
        self.identity.suite()
    }
    pub fn our_public(&self) -> [u8; 32] {
        self.identity.wire_public()
    }
    pub fn peer_public(&self) -> [u8; 32] {
        self.peer_wire
    }
    pub fn role(&self) -> Role {
        self.role
    }
    pub fn is_established(&self) -> bool {
        self.established
    }
    pub fn root_key(&self) -> [u8; 32] {
        self.root
    }
    pub fn messages_out(&self) -> u64 {
        self.send_chain.send_counter
    }
    pub fn messages_in(&self) -> u64 {
        self.recv_counter
    }

    /// (ik_self, ik_peer) in canonical initiator-first order for the info hash.
    fn ik_pair(&self) -> ([u8; 32], [u8; 32]) {
        let mine = self.identity.wire_public();
        match self.role {
            Role::Initiator => (mine, self.peer_wire),
            Role::Responder => (self.peer_wire, mine),
        }
    }

    /// Build the 67-byte AEAD AAD for a header with the given type.
    fn header_aad(&self, typ: Typ) -> [u8; AAD_LEN] {
        let mut a = [0u8; AAD_LEN];
        a[0] = crate::envelope::VERSION;
        a[1] = self.identity.suite();
        a[2] = typ as u8;
        a[3..35].copy_from_slice(&self.identity.wire_public());
        a[35..67].copy_from_slice(&self.peer_wire);
        a
    }

    /// Initiator: generate an ephemeral key, derive the root, and return the
    /// plaintext INIT envelope to send. Establishes the session immediately.
    pub fn init_envelope<R: CryptoRng + RngCore>(&mut self, rng: &mut R) -> Result<Envelope> {
        if self.role != Role::Initiator {
            return Err(QuackError::Key("init_envelope on responder".into()));
        }
        let (epriv, epub) = self.identity.ephemeral(rng)?;
        let ikm = self.identity.shared_ephemeral(&epriv, &self.peer_full)?;
        let (ik_self, ik_peer) = self.ik_pair();
        self.root = kdf::root_from_ikm(&ikm, &ik_self, &ik_peer);
        self.send_chain = Chain::from_root(&self.root, true); // A2B
        self.recv_chain = Chain::from_root(&self.root, false); // B2A
        self.established = true;
        self.recv_counter = 0;
        Ok(Envelope::new(
            self.identity.suite(),
            Typ::Init,
            self.identity.wire_public(),
            self.peer_wire,
            epub,
        ))
    }

    /// Responder: consume the peer's INIT envelope and derive matching state.
    pub fn accept_init(&mut self, env: &Envelope) -> Result<()> {
        if self.role != Role::Responder {
            return Err(QuackError::Key("accept_init on initiator".into()));
        }
        if env.typ != Typ::Init {
            return Err(QuackError::Envelope("expected INIT".into()));
        }
        if env.ik_s != self.peer_wire {
            return Err(QuackError::Key("INIT sender mismatch".into()));
        }
        // ikm = KEM(our static priv, peer ephemeral pub)
        let ikm = self.identity.shared_with(&env.payload)?;
        let (ik_self, ik_peer) = self.ik_pair();
        self.root = kdf::root_from_ikm(&ikm, &ik_self, &ik_peer);
        self.send_chain = Chain::from_root(&self.root, false); // B2A
        self.recv_chain = Chain::from_root(&self.root, true); // A2B
        self.established = true;
        self.recv_counter = 0;
        Ok(())
    }

    /// Encrypt an application message on the send chain.
    pub fn seal_app(&mut self, msg: &AppMessage) -> Result<Envelope> {
        if !self.established {
            return Err(QuackError::NotReady);
        }
        let pt = msg.to_json().map_err(QuackError::Json)?;
        let aad = self.header_aad(Typ::App);
        let counter = self.send_chain.send_counter;
        let key = self.send_chain.msg_key(counter);
        let nonce = self.send_chain.nonce(counter);
        let payload = aead::seal(self.identity.suite(), &key, &nonce, &aad, &pt)?;
        self.send_chain.advance_send();
        Ok(Envelope::new(
            self.identity.suite(),
            Typ::App,
            self.identity.wire_public(),
            self.peer_wire,
            payload,
        ))
    }

    /// Decrypt an incoming APP envelope (strict in-order v1). Returns Ok(None)
    /// for non-APP envelopes so callers can route INIT/REKEY/ACK elsewhere.
    pub fn open_app(&mut self, env: &Envelope) -> Result<Option<AppMessage>> {
        if env.typ != Typ::App {
            return Ok(None);
        }
        self.open_encrypted(env, &|pt| {
            AppMessage::from_json(pt).map_err(QuackError::Json)
        })
    }

    /// Seal an ACK carrying the highest delivered relay sequence.
    pub fn seal_ack(&mut self, seq: u64) -> Result<Envelope> {
        if !self.established {
            return Err(QuackError::NotReady);
        }
        let pt = seq.to_be_bytes().to_vec();
        let aad = self.header_aad(Typ::Ack);
        let counter = self.send_chain.send_counter;
        let key = self.send_chain.msg_key(counter);
        let nonce = self.send_chain.nonce(counter);
        let payload = aead::seal(self.identity.suite(), &key, &nonce, &aad, &pt)?;
        self.send_chain.advance_send();
        Ok(Envelope::new(
            self.identity.suite(),
            Typ::Ack,
            self.identity.wire_public(),
            self.peer_wire,
            payload,
        ))
    }

    /// Open an incoming ACK envelope, returning the delivered sequence.
    pub fn open_ack(&mut self, env: &Envelope) -> Result<Option<u64>> {
        if env.typ != Typ::Ack {
            return Ok(None);
        }
        self.open_encrypted(env, &|pt| {
            if pt.len() != 8 {
                return Err(QuackError::Envelope("bad ACK length".into()));
            }
            Ok(u64::from_be_bytes([
                pt[0], pt[1], pt[2], pt[3], pt[4], pt[5], pt[6], pt[7],
            ]))
        })
    }

    /// Shared decrypt path for APP/ACK: verify header, decrypt at the expected
    /// receive counter, then record it in the replay window.
    fn open_encrypted<T>(
        &mut self,
        env: &Envelope,
        parse: &dyn Fn(&[u8]) -> Result<T>,
    ) -> Result<Option<T>> {
        if !self.established {
            return Err(QuackError::NotReady);
        }
        if env.ik_s != self.peer_wire {
            return Err(QuackError::Key("sender mismatch".into()));
        }
        let counter = self.recv_counter;
        let key = self.recv_chain.msg_key(counter);
        let nonce = self.recv_chain.nonce(counter);
        let pt = aead::open(env.suite, &key, &nonce, &env.aad(), &env.payload)?;
        self.recv_chain
            .record_seen(counter)
            .map_err(QuackError::Replay)?;
        self.recv_counter += 1;
        parse(&pt).map(Some)
    }

    /// Initiator: start a REKEY. Returns the REKEY envelope (encrypted on the
    /// current send chain) carrying our fresh ephemeral public key.
    pub fn initiate_rekey<R: CryptoRng + RngCore>(&mut self, rng: &mut R) -> Result<Envelope> {
        if !self.established {
            return Err(QuackError::NotReady);
        }
        let (epriv, epub) = self.identity.ephemeral(rng)?;
        self.pending_rekey_priv = Some(epriv);
        let aad = self.header_aad(Typ::Rekey);
        let counter = self.send_chain.send_counter;
        let key = self.send_chain.msg_key(counter);
        let nonce = self.send_chain.nonce(counter);
        let payload = aead::seal(self.identity.suite(), &key, &nonce, &aad, &epub)?;
        self.send_chain.advance_send();
        Ok(Envelope::new(
            self.identity.suite(),
            Typ::Rekey,
            self.identity.wire_public(),
            self.peer_wire,
            payload,
        ))
    }

    /// Responder: accept a peer REKEY. Decrypts the peer's new ephemeral, folds
    /// in a fresh local ephemeral, derives the new root, resets both chains, and
    /// returns the REKEY reply envelope to send back.
    pub fn accept_rekey<R: CryptoRng + RngCore>(
        &mut self,
        env: &Envelope,
        rng: &mut R,
    ) -> Result<Option<Envelope>> {
        if env.typ != Typ::Rekey {
            return Ok(None);
        }
        if !self.established {
            return Err(QuackError::NotReady);
        }
        if env.ik_s != self.peer_wire {
            return Err(QuackError::Key("REKEY sender mismatch".into()));
        }
        // Decrypt the peer's new ephemeral on our recv chain.
        let counter = self.recv_counter;
        let key = self.recv_chain.msg_key(counter);
        let nonce = self.recv_chain.nonce(counter);
        let peer_epub = aead::open(env.suite, &key, &nonce, &env.aad(), &env.payload)?;
        self.recv_chain.record_seen(counter).map_err(QuackError::Replay)?;
        self.recv_counter += 1;
        // Generate our reply ephemeral.
        let (epriv, epub) = self.identity.ephemeral(rng)?;
        // Seal the reply on the OLD send chain (counter continues) so the
        // initiator can still decrypt it with its pre-rekey recv chain.
        let aad = self.header_aad(Typ::Rekey);
        let scount = self.send_chain.send_counter;
        let skey = self.send_chain.msg_key(scount);
        let snonce = self.send_chain.nonce(scount);
        let payload = aead::seal(self.identity.suite(), &skey, &snonce, &aad, &epub)?;
        self.send_chain.advance_send();
        // Now derive the new root and reset both chains.
        let ikm_r = self.identity.shared_ephemeral(&epriv, &peer_epub)?;
        self.root = kdf::rekey_root(&ikm_r, &self.root);
        self.reset_chains();
        Ok(Some(Envelope::new(
            self.identity.suite(),
            Typ::Rekey,
            self.identity.wire_public(),
            self.peer_wire,
            payload,
        )))
    }

    /// Initiator: complete a REKEY by consuming the peer's reply. Derives the
    /// new root from our pending ephemeral and the peer's new ephemeral, then
    /// resets both chains.
    pub fn complete_rekey(&mut self, env: &Envelope) -> Result<Option<()>> {
        if env.typ != Typ::Rekey {
            return Ok(None);
        }
        if !self.established {
            return Err(QuackError::NotReady);
        }
        if env.ik_s != self.peer_wire {
            return Err(QuackError::Key("REKEY sender mismatch".into()));
        }
        let epriv = self
            .pending_rekey_priv
            .take()
            .ok_or_else(|| QuackError::Key("no REKEY in flight".into()))?;
        let counter = self.recv_counter;
        let key = self.recv_chain.msg_key(counter);
        let nonce = self.recv_chain.nonce(counter);
        let peer_epub = aead::open(env.suite, &key, &nonce, &env.aad(), &env.payload)?;
        self.recv_chain.record_seen(counter).map_err(QuackError::Replay)?;
        self.recv_counter += 1;
        let ikm_r = self.identity.shared_ephemeral(&epriv, &peer_epub)?;
        self.root = kdf::rekey_root(&ikm_r, &self.root);
        self.reset_chains();
        Ok(Some(()))
    }

    fn reset_chains(&mut self) {
        let a2b = match self.role {
            Role::Initiator => true,
            Role::Responder => false,
        };
        // send chain is our direction; recv chain is the peer's.
        self.send_chain = Chain::from_root(&self.root, a2b);
        self.recv_chain = Chain::from_root(&self.root, !a2b);
        self.recv_counter = 0;
    }

    /// Safety-number seed for out-of-band verification (16 bytes).
    pub fn fingerprint(&self) -> [u8; 16] {
        let (ik_self, ik_peer) = self.ik_pair();
        crate::keys::fingerprint_seed(&ik_self, &ik_peer)
    }
}
