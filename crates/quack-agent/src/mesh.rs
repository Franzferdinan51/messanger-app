//! Mesh glue: seal/open mesh messages over quack-core sessions and apply
//! registry side-effects (profile cache, bond lifecycle, permission gating).

use quack_core::appmsg::AppMessage;
use quack_core::envelope::Envelope;
use quack_core::session::Session;
use rand::{CryptoRng, RngCore};

use crate::a2a::MeshMessage;
use crate::bond::{Bond, BondOp, BondState, Perm};
use crate::council::{Council, CouncilRule};
use crate::error::{MeshError, Result};
use crate::registry::Registry;
use crate::{now_millis, random_id};

/// First 8 chars of an ik, for human logs.
pub fn short(ik_hex: &str) -> String {
    ik_hex.chars().take(8).collect()
}

/// Build an AppMessage carrying a mesh payload and seal it for the peer.
/// Gated on the bond permission when a bond with the peer exists.
pub fn seal_mesh<R: CryptoRng + RngCore>(
    session: &mut Session,
    registry: &Registry,
    mesh: &MeshMessage,
    rng: &mut R,
) -> Result<Envelope> {
    let peer = quack_core::hexmod::encode(&session.peer_public());
    if let Some(perm) = mesh.required_perm() {
        if let Some(bond) = registry.bond_with(&peer) {
            if !bond.allows(perm) {
                return Err(MeshError::mesh(format!(
                    "bond with {} does not grant {}",
                    short(&peer),
                    perm.as_str()
                )));
            }
        }
    }
    let mut app = AppMessage {
        t: None,
        ts: now_millis() as i64,
        id: random_id(rng),
        sticker: None,
        reply: None,
        react: None,
        edit_of: None,
        ttl: None,
        pin: None,
        mesh: None,
    };
    mesh.wrap(&mut app)?;
    Ok(session.seal_app(&app)?)
}

/// Plain text (optionally with a sticker reference), chat-permission gated.
pub fn seal_text<R: CryptoRng + RngCore>(
    session: &mut Session,
    registry: &Registry,
    text: &str,
    rng: &mut R,
    sticker: Option<(String, String)>,
) -> Result<Envelope> {
    let peer = quack_core::hexmod::encode(&session.peer_public());
    if let Some(bond) = registry.bond_with(&peer) {
        if !bond.allows(Perm::Chat) {
            return Err(MeshError::mesh(format!(
                "bond with {} does not grant chat",
                short(&peer)
            )));
        }
    }
    let mut app = AppMessage::text(&random_id(rng), now_millis() as i64, text);
    if let Some((pack, id)) = sticker {
        app.sticker = Some(quack_core::appmsg::StickerRef { pack, id });
    }
    Ok(session.seal_app(&app)?)
}

/// Open an envelope; Some((app, mesh)) for APP envelopes, None for INIT/etc.
pub fn open_mesh(
    session: &mut Session,
    env: &Envelope,
) -> Result<Option<(AppMessage, Option<MeshMessage>)>> {
    match session.open_app(env)? {
        None => Ok(None),
        Some(app) => Ok(Some((app.clone(), MeshMessage::unwrap_lenient(&app)))),
    }
}

/// Apply a mesh message's registry side-effects. Returns a CLI-friendly line.
/// Enforces identity binding: profile.ik must equal the envelope sender.
pub fn apply_mesh(registry: &mut Registry, from_ik_hex: &str, mesh: &MeshMessage) -> Result<String> {
    match mesh {
        MeshMessage::Profile { profile } => {
            if profile.ik != from_ik_hex {
                return Err(MeshError::mesh("profile ik does not match envelope sender"));
            }
            let name = profile.name.clone();
            registry.upsert_profile(profile.clone()).map_err(MeshError::mesh)?;
            Ok(format!("profile cached: {} ({})", name, short(from_ik_hex)))
        }
        MeshMessage::Bond { op } => apply_bond_op(registry, from_ik_hex, op),
        MeshMessage::CouncilStart { council_id, topic, rule, .. } => {
            let rule = match CouncilRule::parse(rule) {
                Some(r) => r,
                None => {
                    return Ok(format!(
                        "council {} cached with unknown rule '{}' skipped (forward compat)",
                        short(council_id), rule
                    ))
                }
            };
            if registry.council(council_id).is_none() {
                let c = Council::new(council_id, topic, rule, vec![from_ik_hex.to_string()]);
                registry.upsert_council(c);
                return Ok(format!(
                    "council {} cached (members: creator {} — run council join to add more)",
                    short(council_id), short(from_ik_hex)
                ));
            }
            Ok(format!("council {} already known", short(council_id)))
        }
        MeshMessage::CouncilVote { council_id, answer, .. } => {
            match registry.council_mut(council_id) {
                None => Ok(format!("vote for unknown council {} ignored", short(council_id))),
                Some(c) => match c.add_vote(from_ik_hex, answer) {
                    Ok(()) => Ok(format!("vote recorded on council {}", short(council_id))),
                    Err(e) => Ok(format!("vote on {} rejected: {}", short(council_id), e)),
                },
            }
        }
        other => Ok(format!("mesh type {} accepted (no registry side-effect)", other.name())),
    }
}

fn apply_bond_op(registry: &mut Registry, from_ik_hex: &str, op: &BondOp) -> Result<String> {
    match op {
        BondOp::Offer { bond_id, perms } => {
            let b = Bond::new_offer(bond_id, from_ik_hex, perms.clone());
            registry.upsert_bond(b);
            let ps: Vec<&str> = perms.iter().map(|p| p.as_str()).collect();
            Ok(format!(
                "bond offer {} from {} [perms: {}]",
                short(bond_id),
                short(from_ik_hex),
                ps.join(",")
            ))
        }
        BondOp::Accept { bond_id } => {
            let b = registry
                .bond_mut(bond_id)
                .ok_or_else(|| MeshError::mesh("no such bond"))?;
            if b.peer_ik != from_ik_hex {
                return Err(MeshError::mesh("accept from wrong peer"));
            }
            if b.state != BondState::Offered {
                return Err(MeshError::mesh("bond is not in offered state"));
            }
            b.activate();
            Ok(format!("bond {} ACTIVE with {}", short(bond_id), short(from_ik_hex)))
        }
        BondOp::Decline { bond_id, reason } => {
            let b = registry
                .bond_mut(bond_id)
                .ok_or_else(|| MeshError::mesh("no such bond"))?;
            if b.peer_ik != from_ik_hex {
                return Err(MeshError::mesh("decline from wrong peer"));
            }
            b.revoke();
            match reason {
                Some(r) => Ok(format!("bond {} declined: {}", short(bond_id), r)),
                None => Ok(format!("bond {} declined", short(bond_id))),
            }
        }
        BondOp::Revoke { bond_id } => {
            let b = registry
                .bond_mut(bond_id)
                .ok_or_else(|| MeshError::mesh("no such bond"))?;
            if b.peer_ik != from_ik_hex {
                return Err(MeshError::mesh("revoke from wrong peer"));
            }
            b.revoke();
            Ok(format!("bond {} revoked", short(bond_id)))
        }
    }
}
