//! quack-agent CLI — QuackMesh local agent mesh over QuackSecure WireSpec v1.
//!
//! Spec: spec/AGENT-MESH.md. Everything here is local-first: identities,
//! profiles, bonds, councils and session state live under one root directory
//! (default ~/.quack-agent, files 0600). The transport is a shared mailbox
//! directory (default <root>/mailbox); swap it for a relay by pointing
//! --drop at the relay's ingest folder.
//!
//! Commands:
//!   init                 create an agent identity + profile + avatar
//!   whoami               show my identity, profile and avatar
//!   avatar <ik>          render a deterministic cute avatar for any ik
//!   manifest --iks ...   batch-render avatars + manifest.json
//!   profile set|show|list|sync
//!   bond offer|accept|decline|revoke|list
//!   send                 seal text/task/heartbeat/mesh JSON to a peer
//!   recv                 process envelopes addressed to me from the mailbox
//!   council start|vote|tally|show

use std::collections::BTreeMap;
use std::fs;
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;
use sha2::{Digest, Sha256};

use quack_agent::a2a::MeshMessage;
use quack_agent::avatar;
use quack_agent::bond::{Bond, BondOp, BondState, Perm};
use quack_agent::council::{Council, CouncilRule};
use quack_agent::error::MeshError;
use quack_agent::mesh;
use quack_agent::profile::{AgentProfile, AvatarSpec};
use quack_agent::registry::Registry;
use quack_agent::store::AgentDir;

use quack_core::envelope::{Envelope, Typ};
use quack_core::hexmod;
use quack_core::keys::{self, Identity};
use quack_core::session::{Role, Session};

type R<T> = std::result::Result<T, MeshError>;

fn mesh_err(msg: impl Into<String>) -> MeshError {
    MeshError::Mesh(msg.into())
}

fn hex32(s: &str) -> R<[u8; 32]> {
    let v = hexmod::decode(s.trim()).map_err(MeshError::Hex)?;
    if v.len() != 32 {
        return Err(MeshError::Hex("expected 32 bytes (64 hex chars)".into()));
    }
    let mut a = [0u8; 32];
    a.copy_from_slice(&v);
    Ok(a)
}

fn prefix16(s: &str) -> String {
    s.chars().take(16).collect()
}

fn state_display(b: &BondState) -> String {
    match b {
        BondState::Offered => "offered".to_string(),
        BondState::Active => "active".to_string(),
        BondState::Revoked => "revoked".to_string(),
    }
}

fn root_dir(args: &[String]) -> PathBuf {
    match arg_val(args, "--root") {
        Some(p) => PathBuf::from(p),
        None => {
            let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
            PathBuf::from(home).join(".quack-agent")
        }
    }
}

fn drop_dir(args: &[String], root: &Path) -> PathBuf {
    match arg_val(args, "--drop") {
        Some(p) => PathBuf::from(p),
        None => root.join("mailbox"),
    }
}

fn arg_val(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn has_flag(args: &[String], name: &str) -> bool {
    args.iter().any(|a| a == name)
}

fn my_ik(id: &Identity) -> String {
    hexmod::encode(&id.wire_public())
}

fn load_identity(dir: &AgentDir) -> R<Identity> {
    dir.load_identity()?
        .ok_or_else(|| mesh_err("no identity here — run quack-agent init --name YOU first"))
}

fn suite_byte(s: &str) -> R<u8> {
    match s.trim() {
        "x25519" | "1" => Ok(0x01),
        "p256" | "2" => Ok(0x02),
        other => Err(mesh_err(format!("unknown suite {other} (use x25519 or p256)"))),
    }
}

// ---------------------------------------------------------------------------
// Session + mailbox plumbing
// ---------------------------------------------------------------------------

/// Load the persisted session with a peer, or start a fresh initiator session.
/// The bool says "fresh": the caller must send the INIT envelope first.
fn load_or_session(
    dir: &AgentDir,
    id: &Identity,
    peer_ik_hex: &str,
    peer_full: &[u8],
) -> R<(Session, bool)> {
    if let Some(st) = dir.load_session(peer_ik_hex)? {
        let s = Session::from_state(st)?;
        if s.is_established() {
            return Ok((s, false));
        }
    }
    let peer_wire = hex32(peer_ik_hex)?;
    let s = Session::new(id.clone(), peer_wire, peer_full.to_vec(), Role::Initiator)?;
    Ok((s, true))
}

fn write_env(drop: &Path, recipient_ik_hex: &str, bytes: &[u8]) -> R<PathBuf> {
    let dir = drop.join(prefix16(recipient_ik_hex));
    fs::create_dir_all(&dir)?;
    // Monotonic per-drop sequence keeps envelope order stable across writes
    // made within the same millisecond (INIT must sort before its APPs).
    let seq_path = drop.join(".seq");
    let next = fs::read_to_string(&seq_path)
        .ok()
        .and_then(|s| s.trim().parse::<u64>().ok())
        .unwrap_or(0)
        + 1;
    fs::write(&seq_path, next.to_string())?;
    let name = format!(
        "{:013}-{:010}-{}.hex",
        quack_agent::now_millis(),
        next,
        &quack_agent::random_id(&mut OsRng)[..6]
    );
    let path = dir.join(name);
    fs::write(&path, hexmod::encode(bytes))?;
    Ok(path)
}

/// Deliver one mesh message: INIT (if the session is new) + sealed APP.
fn deliver(
    dir: &AgentDir,
    drop: &Path,
    registry: &Registry,
    id: &Identity,
    peer_ik_hex: &str,
    peer_full: &[u8],
    msg: &MeshMessage,
) -> R<usize> {
    let (mut session, fresh) = load_or_session(dir, id, peer_ik_hex, peer_full)?;
    let mut n = 0;
    if fresh {
        let init = session.init_envelope(&mut OsRng)?;
        write_env(drop, peer_ik_hex, &init.encode())?;
        n += 1;
    }
    let env = mesh::seal_mesh(&mut session, registry, msg, &mut OsRng)?;
    write_env(drop, peer_ik_hex, &env.encode())?;
    dir.save_session(peer_ik_hex, &session.to_state()?)?;
    Ok(n + 1)
}

fn deliver_text(
    dir: &AgentDir,
    drop: &Path,
    registry: &Registry,
    id: &Identity,
    peer_ik_hex: &str,
    peer_full: &[u8],
    text: &str,
) -> R<usize> {
    let (mut session, fresh) = load_or_session(dir, id, peer_ik_hex, peer_full)?;
    let mut n = 0;
    if fresh {
        let init = session.init_envelope(&mut OsRng)?;
        write_env(drop, peer_ik_hex, &init.encode())?;
        n += 1;
    }
    let env = mesh::seal_text(&mut session, registry, text, &mut OsRng, None)?;
    write_env(drop, peer_ik_hex, &env.encode())?;
    dir.save_session(peer_ik_hex, &session.to_state()?)?;
    Ok(n + 1)
}

/// Peer full public material. X25519: full == wire. P-256 peers need the
/// SEC1 point passed via --peer-full.
fn peer_full_of(args: &[String], peer_ik_hex: &str) -> R<Vec<u8>> {
    if let Some(p) = arg_val(args, "--peer-full") {
        return hexmod::decode(p.trim()).map_err(MeshError::Hex);
    }
    Ok(hexmod::decode(peer_ik_hex.trim()).map_err(MeshError::Hex)?)
}

// ---------------------------------------------------------------------------
// Commands
// ---------------------------------------------------------------------------

fn cmd_init(args: &[String]) -> R<()> {
    let root = root_dir(args);
    let dir = AgentDir::open(&root)?;
    if dir.identity_path().exists() && !has_flag(args, "--force") {
        return Err(mesh_err("identity already exists (use --force to rotate — this breaks bonds)"));
    }
    let suite = suite_byte(&arg_val(args, "--suite").unwrap_or_else(|| "x25519".into()))?;
    let id = Identity::generate(suite, &mut OsRng)?;
    let ik = my_ik(&id);
    dir.save_identity(&id)?;

    let mut p = AgentProfile::new(&ik, &arg_val(args, "--name").ok_or_else(|| mesh_err("init needs --name"))?);
    if let Some(k) = arg_val(args, "--kind") { p.kind = k; }
    if let Some(d) = arg_val(args, "--desc") { p.desc = d; }
    if let Some(c) = arg_val(args, "--caps") {
        p.caps = c.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    }
    if let Some(m) = arg_val(args, "--model") { p.model = Some(m); }
    if let Some(o) = arg_val(args, "--owner") { p.owner = Some(o); }
    p.validate().map_err(mesh_err)?;

    let mut registry = dir.load_registry()?;
    registry.upsert_profile(p).map_err(mesh_err)?;
    dir.save_registry(&registry)?;

    let ik_bytes = hex32(&ik)?;
    let svg = avatar::generate_svg(&ik_bytes);
    let av_path = dir.avatar_path(&ik);
    fs::write(&av_path, svg)?;

    println!("identity : {}", ik);
    println!("suite    : 0x{:02x}", id.suite());
    println!("state    : {}", dir.root.join("identity.json").display());
    println!("avatar   : {} (deterministic from ik)", av_path.display());
    println!("registry : {}", dir.registry_path().display());
    println!("note     : state files are secrets (0600). Back up identity.json to move this agent.");
    Ok(())
}

fn cmd_whoami(args: &[String]) -> R<()> {
    let dir = AgentDir::open(&root_dir(args))?;
    let id = load_identity(&dir)?;
    let ik = my_ik(&id);
    let registry = dir.load_registry()?;
    println!("ik       : {}", ik);
    println!("suite    : 0x{:02x}", id.suite());
    match registry.profile(&ik) {
        Some(p) => {
            println!("name     : {}", p.name);
            println!("kind     : {}", p.kind);
            println!("caps     : {}", p.caps.join(","));
            println!("avatar   : {}", dir.avatar_path(&ik).display());
        }
        None => println!("profile  : (none — run quack-agent profile set --name ...)"),
    }
    Ok(())
}

fn cmd_avatar(args: &[String]) -> R<()> {
    let ik_hex = args
        .iter()
        .find(|a| !a.starts_with("--"))
        .cloned()
        .or_else(|| arg_val(args, "--ik"))
        .ok_or_else(|| mesh_err("usage: quack-agent avatar <ik-hex> [--out FILE]"))?;
    let ik_bytes = hex32(&ik_hex)?;
    let svg = avatar::generate_svg(&ik_bytes);
    let p = avatar::params(&ik_bytes);
    let mut h = Sha256::new();
    h.update(svg.as_bytes());
    let sha = hexmod::encode(&h.finalize());
    let path = match arg_val(args, "--out") {
        Some(f) => PathBuf::from(f),
        None => AgentDir::open(&root_dir(args))?.avatar_path(&ik_hex),
    };
    if let Some(parent) = path.parent() { fs::create_dir_all(parent)?; }
    fs::write(&path, &svg)?;
    println!("ik       : {}", ik_hex);
    println!("params   : hue={} accessory={} face={} blush={} bg={}", p.hue,
        avatar::ACCESSORIES[p.accessory as usize], avatar::FACES[p.face as usize], p.blush,
        avatar::BACKGROUNDS[p.bg as usize]);
    println!("sha256   : {}", sha);
    println!("file     : {}", path.display());
    Ok(())
}

fn cmd_manifest(args: &[String]) -> R<()> {
    let iks_raw = arg_val(args, "--iks").ok_or_else(|| mesh_err("usage: manifest --iks IK1,IK2,... --out-dir DIR"))?;
    let out_dir = PathBuf::from(arg_val(args, "--out-dir").unwrap_or_else(|| "avatars".into()));
    fs::create_dir_all(&out_dir)?;
    let mut entries = Vec::new();
    for ik_hex in iks_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
        let ik_bytes = hex32(ik_hex)?;
        let svg = avatar::generate_svg(&ik_bytes);
        let mut h = Sha256::new();
        h.update(svg.as_bytes());
        let sha = hexmod::encode(&h.finalize());
        let file = format!("{}.svg", prefix16(ik_hex));
        fs::write(out_dir.join(&file), &svg)?;
        let p = avatar::params(&ik_bytes);
        entries.push(serde_json::json!({
            "ik": ik_hex,
            "file": file,
            "sha256": sha,
            "params": {
                "hue": p.hue,
                "accessory": avatar::ACCESSORIES[p.accessory as usize],
                "face": avatar::FACES[p.face as usize],
                "blush": p.blush,
                "bg": avatar::BACKGROUNDS[p.bg as usize],
            }
        }));
    }
    let manifest = serde_json::json!({ "v": 1, "generated": quack_agent::now_millis(), "count": entries.len(), "avatars": entries });
    let mpath = out_dir.join("manifest.json");
    fs::write(&mpath, serde_json::to_vec_pretty(&manifest)?)?;
    println!("wrote {} avatars + {}", entries.len(), mpath.display());
    Ok(())
}

fn cmd_profile(args: &[String], sub: Option<&str>) -> R<()> {
    let dir = AgentDir::open(&root_dir(args))?;
    let sub = sub.unwrap_or("show");
    match sub {
        "set" => {
            let id = load_identity(&dir)?;
            let ik = my_ik(&id);
            let mut registry = dir.load_registry()?;
            let mut p = registry
                .profile(&ik)
                .cloned()
                .unwrap_or_else(|| AgentProfile::new(&ik, "unnamed"));
            if let Some(n) = arg_val(args, "--name") { p.name = n; }
            if let Some(k) = arg_val(args, "--kind") { p.kind = k; }
            if let Some(d) = arg_val(args, "--desc") { p.desc = d; }
            if let Some(c) = arg_val(args, "--caps") {
                p.caps = c.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
            }
            if let Some(m) = arg_val(args, "--model") { p.model = Some(m); }
            if let Some(o) = arg_val(args, "--owner") { p.owner = Some(o); }
            if has_flag(args, "--avatar-generated") { p.avatar = AvatarSpec::generated(); }
            if let Some(f) = arg_val(args, "--avatar-file") {
                let bytes = fs::read(&f)?;
                let mut h = Sha256::new();
                h.update(&bytes);
                let sha = hexmod::encode(&h.finalize());
                p.avatar = AvatarSpec::custom(&sha);
                fs::write(dir.avatar_path(&ik), &bytes)?;
            }
            p.updated = quack_agent::now_millis();
            p.validate().map_err(mesh_err)?;
            registry.upsert_profile(p.clone()).map_err(mesh_err)?;
            dir.save_registry(&registry)?;
            println!("profile updated: {} ({})", p.name, mesh::short(&ik));
            println!("{}", serde_json::to_string_pretty(&p)?);
            Ok(())
        }
        "show" => {
            let registry = dir.load_registry()?;
            let target = match args.iter().find(|a| !a.starts_with("--")).cloned() {
                Some(t) => t,
                None => {
                    let id = load_identity(&dir)?;
                    my_ik(&id)
                }
            };
            match registry.profile(&target) {
                Some(p) => println!("{}", serde_json::to_string_pretty(p)?),
                None => return Err(mesh_err(format!("no profile cached for {}", mesh::short(&target)))),
            }
            Ok(())
        }
        "list" => {
            let registry = dir.load_registry()?;
            if registry.profiles.is_empty() {
                println!("(no profiles cached yet — receive a profile message or run profile set)");
                return Ok(());
            }
            for (ik, p) in &registry.profiles {
                let bond = registry
                    .bond_with(ik)
                    .map(|b| state_display(&b.state))
                    .unwrap_or_else(|| "none".into());
                println!("{}  {:<16} {:<10} caps[{}] bond:{}", mesh::short(ik), p.name, p.kind, p.caps.join(","), bond);
            }
            Ok(())
        }
        "sync" => {
            let id = load_identity(&dir)?;
            let ik = my_ik(&id);
            let registry = dir.load_registry()?;
            let p = registry.profile(&ik).cloned().ok_or_else(|| mesh_err("set your profile first"))?;
            let peer = arg_val(args, "--peer").ok_or_else(|| mesh_err("profile sync needs --peer IK"))?;
            let full = peer_full_of(args, &peer)?;
            let n = deliver(&dir, &drop_dir(args, &dir.root), &registry, &id, &peer, &full,
                &MeshMessage::Profile { profile: p })?;
            println!("profile synced to {} ({} envelopes)", mesh::short(&peer), n);
            Ok(())
        }
        other => Err(mesh_err(format!("unknown profile subcommand {other}"))),
    }
}

fn cmd_bond(args: &[String], sub: Option<&str>) -> R<()> {
    let dir = AgentDir::open(&root_dir(args))?;
    let id = load_identity(&dir)?;
    let ik = my_ik(&id);
    let mut registry = dir.load_registry()?;
    let sub = sub.unwrap_or("list");
    match sub {
        "offer" => {
            let peer = arg_val(args, "--peer").ok_or_else(|| mesh_err("bond offer needs --peer IK"))?;
            let perms_raw = arg_val(args, "--perms").unwrap_or_else(|| "chat".into());
            let perms = Perm::parse_list(&perms_raw).ok_or_else(|| mesh_err("perms: use chat,task,council,presence"))?;
            let bond_id = quack_agent::random_id(&mut OsRng);
            let mut b = Bond::new_offer(&bond_id, &peer, perms.clone());
            b.mine = true;
            registry.upsert_bond(b);
            let full = peer_full_of(args, &peer)?;
            let drop = drop_dir(args, &dir.root);
            // Profile first (spec section 4: profile travels in its own message).
            let mut n = 0;
            if let Some(p) = registry.profile(&ik).cloned() {
                n += deliver(&dir, &drop, &registry, &id, &peer, &full, &MeshMessage::Profile { profile: p })?;
            }
            let ps: Vec<&str> = perms.iter().map(|p| p.as_str()).collect();
            n += deliver(&dir, &drop, &registry, &id, &peer, &full,
                &MeshMessage::Bond { op: BondOp::Offer { bond_id: bond_id.clone(), perms } })?;
            dir.save_registry(&registry)?;
            println!("bond {} offered to {} [{}] ({} envelopes)", mesh::short(&bond_id), mesh::short(&peer), ps.join(","), n);
            println!("safety number (confirm out-of-band): {}", safety_number(&id, &peer)?);
            Ok(())
        }
        "accept" | "decline" | "revoke" => {
            let bond_id = arg_val(args, "--bond-id").ok_or_else(|| mesh_err(format!("bond {sub} needs --bond-id")))?;
            let b = registry.bond(bond_id.as_str()).cloned().ok_or_else(|| mesh_err("no such bond"))?;
            if b.state != BondState::Offered && sub != "revoke" {
                return Err(mesh_err(format!("bond is {}, expected offered", state_display(&b.state))));
            }
            let op = match sub {
                "accept" => BondOp::Accept { bond_id: bond_id.clone() },
                "decline" => BondOp::Decline { bond_id: bond_id.clone(), reason: arg_val(args, "--reason") },
                _ => BondOp::Revoke { bond_id: bond_id.clone() },
            };
            let full = peer_full_of(args, &b.peer_ik)?;
            deliver(&dir, &drop_dir(args, &dir.root), &registry, &id, &b.peer_ik, &full,
                &MeshMessage::Bond { op })?;
            if let Some(b) = registry.bond_mut(bond_id.as_str()) {
                match sub {
                    "accept" => {
                        b.activate();
                        println!("bond {} ACTIVE with {}", mesh::short(bond_id.as_str()), mesh::short(&b.peer_ik));
                        println!("safety number (TOFU ritual): {}", safety_number(&id, &b.peer_ik)?);
                    }
                    "decline" => { b.revoke(); println!("bond {} declined", mesh::short(bond_id.as_str())); }
                    _ => { b.revoke(); println!("bond {} revoked", mesh::short(bond_id.as_str())); }
                }
            }
            dir.save_registry(&registry)?;
            Ok(())
        }
        "list" => {
            if registry.bonds.is_empty() {
                println!("(no bonds — run quack-agent bond offer --peer IK --perms chat,task)");
                return Ok(());
            }
            for b in registry.bonds.values() {
                let name = registry.profile(&b.peer_ik).map(|p| p.name.clone()).unwrap_or_else(|| mesh::short(&b.peer_ik));
                let ps: Vec<&str> = b.perms.iter().map(|p| p.as_str()).collect();
                println!("{}  {:<16} {:<8} perms[{}]", b.bond_id, name, state_display(&b.state), ps.join(","));
            }
            Ok(())
        }
        other => Err(mesh_err(format!("unknown bond subcommand {other}"))),
    }
}

fn safety_number(id: &Identity, peer_ik_hex: &str) -> R<String> {
    let peer = hex32(peer_ik_hex)?;
    let seed = keys::fingerprint_seed(&id.wire_public(), &peer);
    Ok(keys::fingerprint_display(&seed))
}

fn cmd_send(args: &[String]) -> R<()> {
    let dir = AgentDir::open(&root_dir(args))?;
    let id = load_identity(&dir)?;
    let registry = dir.load_registry()?;
    let peer = arg_val(args, "--peer").ok_or_else(|| mesh_err("send needs --peer IK"))?;
    let full = peer_full_of(args, &peer)?;
    let drop = drop_dir(args, &dir.root);

    if let Some(t) = arg_val(args, "--text") {
        let n = deliver_text(&dir, &drop, &registry, &id, &peer, &full, &t)?;
        println!("text sent to {} ({} envelopes)", mesh::short(&peer), n);
        return Ok(());
    }
    let msg = if let Some(goal) = arg_val(args, "--task") {
        MeshMessage::TaskReq {
            task_id: quack_agent::random_id(&mut OsRng),
            goal,
            input: arg_val(args, "--input"),
            deadline: None,
            expect: arg_val(args, "--expect").unwrap_or_else(|| "result".into()),
        }
    } else if let Some(status) = arg_val(args, "--heartbeat") {
        MeshMessage::Heartbeat { status, load: arg_val(args, "--load").and_then(|s| s.parse().ok()) }
    } else if let Some(j) = arg_val(args, "--mesh") {
        serde_json::from_str::<MeshMessage>(&j)?
    } else {
        return Err(mesh_err("send needs --text, --task GOAL, --heartbeat STATUS, or --mesh JSON"));
    };

    if let MeshMessage::TaskReq { task_id, .. } = &msg {
        println!("task_id: {task_id}");
    }
    let n = deliver(&dir, &drop, &registry, &id, &peer, &full, &msg)?;
    println!("{} sent to {} ({} envelopes)", msg.name(), mesh::short(&peer), n);
    Ok(())
}

fn cmd_recv(args: &[String]) -> R<()> {
    let dir = AgentDir::open(&root_dir(args))?;
    let id = load_identity(&dir)?;
    let mut registry = dir.load_registry()?;
    let drop = drop_dir(args, &dir.root);
    let mbox = drop.join(prefix16(&my_ik(&id)));
    if !mbox.exists() {
        println!("mailbox empty ({})", mbox.display());
        return Ok(());
    }
    let mut files: Vec<PathBuf> = fs::read_dir(&mbox)?
        .filter_map(|e| e.ok().map(|e| e.path()))
        .filter(|p| p.extension().map(|x| x == "hex").unwrap_or(false))
        .collect();
    files.sort();
    if files.is_empty() {
        println!("mailbox empty ({})", mbox.display());
        return Ok(());
    }
    let mut processed = 0usize;
    for path in files {
        match process_envelope(&dir, &drop, &id, &mut registry, &path) {
            Ok(lines) => {
                for l in &lines { println!("{l}"); }
                fs::rename(&path, path.with_extension("done"))?;
                processed += 1;
            }
            Err(e) => {
                eprintln!("{}: {e}", path.display());
                fs::rename(&path, path.with_extension("err"))?;
            }
        }
    }
    dir.save_registry(&registry)?;
    println!("-- {processed} envelope(s) processed");
    Ok(())
}

fn process_envelope(dir: &AgentDir, drop: &Path, id: &Identity, registry: &mut Registry, path: &Path) -> R<Vec<String>> {
    let raw = hexmod::decode(fs::read_to_string(path)?.trim()).map_err(MeshError::Hex)?;
    let env = Envelope::decode(&raw)?;
    let from_ik = hexmod::encode(&env.ik_s);
    let name = registry.profile(&from_ik).map(|p| p.name.clone()).unwrap_or_else(|| mesh::short(&from_ik));
    let mut out = Vec::new();

    if env.ik_r != id.wire_public() {
        return Err(mesh_err(format!("envelope addressed to {}, not me", mesh::short(&hexmod::encode(&env.ik_r)))));
    }

    match env.typ {
        Typ::Init => {
            if dir.load_session(&from_ik)?.map(|s| s.established).unwrap_or(false) {
                return Err(mesh_err(format!("unexpected INIT from {} (session already exists)", mesh::short(&from_ik))));
            }
            // X25519 peer_full == wire; P-256 responders ECDH against the
            // envelope payload (the peer ephemeral), so this is fine for both.
            let mut s = Session::new(id.clone(), env.ik_s, env.ik_s.to_vec(), Role::Responder)?;
            s.accept_init(&env)?;
            dir.save_session(&from_ik, &s.to_state()?)?;
            out.push(format!("INIT from {name}: session established"));
        }
        Typ::App => {
            let st = dir.load_session(&from_ik)?
                .ok_or_else(|| mesh_err(format!("no session with {name} — expecting INIT first")))?;
            let mut s = Session::from_state(st)?;
            let opened = mesh::open_mesh(&mut s, &env)?;
            dir.save_session(&from_ik, &s.to_state()?)?;
            match opened {
                None => out.push(format!("APP from {name}: (non-APP envelope)")),
                Some((app, mesh_msg)) => {
                    if let Some(t) = &app.t {
                        out.push(format!("[{name}] {t}"));
                    }
                    if let Some(sticker) = &app.sticker {
                        out.push(format!("[{name}] sticker {}/{}", sticker.pack, sticker.id));
                    }
                    if let Some(m) = &mesh_msg {
                        out.push(format!("[{name}] mesh {} -> {}", m.name(), mesh::apply_mesh(registry, &from_ik, m)?));
                    }
                }
            }
        }
        Typ::Rekey => {
            let st = dir.load_session(&from_ik)?
                .ok_or_else(|| mesh_err(format!("no session with {name} for REKEY")))?;
            let mut s = Session::from_state(st)?;
            match s.role() {
                Role::Responder => {
                    if let Some(reply) = s.accept_rekey(&env, &mut OsRng)? {
                        write_env(drop, &from_ik, &reply.encode())?;
                        out.push(format!("REKEY from {name}: rotated, reply queued"));
                    }
                }
                Role::Initiator => {
                    s.complete_rekey(&env)?;
                    out.push(format!("REKEY from {name}: rotation complete"));
                }
            }
            dir.save_session(&from_ik, &s.to_state()?)?;
        }
        Typ::Ack => {
            let st = dir.load_session(&from_ik)?
                .ok_or_else(|| mesh_err(format!("no session with {name} for ACK")))?;
            let mut s = Session::from_state(st)?;
            if let Some(seq) = s.open_ack(&env)? {
                out.push(format!("ACK from {name}: delivered through seq {seq}"));
            }
            dir.save_session(&from_ik, &s.to_state()?)?;
        }
    }
    Ok(out)
}

fn cmd_council(args: &[String], sub: Option<&str>) -> R<()> {
    let dir = AgentDir::open(&root_dir(args))?;
    let id = load_identity(&dir)?;
    let ik = my_ik(&id);
    let mut registry = dir.load_registry()?;
    let drop = drop_dir(args, &dir.root);
    let sub = sub.unwrap_or("show");
    match sub {
        "start" => {
            let topic = arg_val(args, "--topic").ok_or_else(|| mesh_err("council start needs --topic"))?;
            let rule = CouncilRule::parse(&arg_val(args, "--rule").unwrap_or_else(|| "majority".into()))
                .ok_or_else(|| mesh_err("rule: unanimous | majority | quorum"))?;
            let members_raw = arg_val(args, "--members").unwrap_or_default();
            let mut members = vec![ik.clone()];
            for m in members_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let b = hex32(m)?;
                let h = hexmod::encode(&b);
                if !members.contains(&h) { members.push(h); }
            }
            let council_id = quack_agent::random_id(&mut OsRng);
            let council_id = &council_id[..16];
            let c = Council::new(council_id, &topic, rule, members.clone());
            registry.upsert_council(c);
            dir.save_registry(&registry)?;
            let mut sent = 0;
            for m in members.iter().filter(|m| **m != ik) {
                let full = peer_full_of(args, m)?;
                deliver(&dir, &drop, &registry, &id, m, &full, &MeshMessage::CouncilStart {
                    council_id: council_id.to_string(),
                    topic: topic.clone(),
                    rule: rule.as_str().to_string(),
                    deadline: None,
                })?;
                sent += 1;
            }
            println!("council {} started: topic '{}' rule={} members={} (notified {})", council_id, topic, rule.as_str(), members.len(), sent);
            println!("vote with: quack-agent council vote --council {council_id} --answer YES");
            Ok(())
        }
        "vote" => {
            let cid = arg_val(args, "--council").ok_or_else(|| mesh_err("council vote needs --council"))?;
            let answer = arg_val(args, "--answer").ok_or_else(|| mesh_err("council vote needs --answer"))?;
            let mut c = registry.council(cid.as_str()).cloned().ok_or_else(|| mesh_err("no such council"))?;
            c.add_vote(&ik, &answer).map_err(mesh_err)?;
            let creator = c.members.first().cloned().ok_or_else(|| mesh_err("council has no members"))?;
            if creator != ik {
                let full = peer_full_of(args, &creator)?;
                deliver(&dir, &drop, &registry, &id, &creator, &full, &MeshMessage::CouncilVote {
                    council_id: cid.to_string(),
                    answer: answer.clone(),
                    confidence: arg_val(args, "--confidence").and_then(|s| s.parse().ok()),
                })?;
            }
            registry.upsert_council(c);
            dir.save_registry(&registry)?;
            println!("vote recorded on {cid}");
            Ok(())
        }
        "tally" => {
            let cid = arg_val(args, "--council").ok_or_else(|| mesh_err("council tally needs --council"))?;
            let mut c = registry.council(cid.as_str()).cloned().ok_or_else(|| mesh_err("no such council"))?;
            let creator = c.members.first().cloned().ok_or_else(|| mesh_err("council has no members"))?;
            if creator != ik {
                return Err(mesh_err("only the council creator can tally"));
            }
            let t = c.decide();
            let tally_map: BTreeMap<String, u32> = t.votes.clone();
            registry.upsert_council(c.clone());
            dir.save_registry(&registry)?;
            for m in c.members.iter().filter(|m| **m != ik) {
                let full = peer_full_of(args, m)?;
                deliver(&dir, &drop, &registry, &id, m, &full, &MeshMessage::CouncilResult {
                    council_id: cid.to_string(),
                    outcome: t.outcome.clone(),
                    tally: tally_map.clone(),
                    answer: t.answer.clone(),
                })?;
            }
            let votes: Vec<String> = t.votes.iter().map(|(k, v)| format!("{k}:{v}")).collect();
            match &t.answer {
                Some(a) => println!("council {cid} decided: {} -> {a}  [tally: {}]", t.outcome, votes.join(" ")),
                None => println!("council {cid} decided: {}  [tally: {}]", t.outcome, votes.join(" ")),
            }
            Ok(())
        }
        "join" => {
            // Members register the council locally after receiving council_start
            // (the sealed start message caches it with creator-only membership;
            // join fills in the full member list).
            let cid = arg_val(args, "--council").ok_or_else(|| mesh_err("council join needs --council"))?;
            let members_raw = arg_val(args, "--members").ok_or_else(|| mesh_err("council join needs --members IK1,IK2"))?;
            let mut members = Vec::new();
            for m in members_raw.split(',').map(|s| s.trim()).filter(|s| !s.is_empty()) {
                let b = hex32(m)?;
                let h = hexmod::encode(&b);
                if !members.contains(&h) { members.push(h); }
            }
            if members.is_empty() {
                return Err(mesh_err("council join: empty member list"));
            }
            let topic = arg_val(args, "--topic").unwrap_or_else(|| "(topic unknown)".into());
            let rule = CouncilRule::parse(&arg_val(args, "--rule").unwrap_or_else(|| "majority".into()))
                .ok_or_else(|| mesh_err("rule: unanimous | majority | quorum"))?;
            let c = match registry.council(cid.as_str()).cloned() {
                Some(mut c) => { c.members = members.clone(); c }
                None => Council::new(cid.as_str(), &topic, rule, members.clone()),
            };
            registry.upsert_council(c);
            dir.save_registry(&registry)?;
            println!("council {} registered locally ({} members)", mesh::short(&cid), members.len());
            Ok(())
        }
        "show" => {
            let cid = arg_val(args, "--council").ok_or_else(|| mesh_err("council show needs --council"))?;
            let c = registry.council(cid.as_str()).ok_or_else(|| mesh_err("no such council"))?;
            println!("{}", serde_json::to_string_pretty(c)?);
            Ok(())
        }
        other => Err(mesh_err(format!("unknown council subcommand {other}"))),
    }
}

const HELP: &str = r#"quack-agent — QuackMesh CLI (QuackSecure agent mesh v1)

identity
  init --name NAME [--kind assistant|worker|council|human|bot] [--desc D]
       [--caps chat,task] [--model M] [--owner O] [--suite x25519|p256]
       [--root DIR] [--force]
  whoami [--root DIR]

avatars
  avatar <ik-hex> [--out FILE] [--root DIR]
  manifest --iks IK1,IK2,... [--out-dir DIR]

profiles
  profile set [--name N] [--kind K] [--desc D] [--caps a,b] [--model M] [--owner O]
              [--avatar-generated | --avatar-file FILE.svg] [--root DIR]
  profile show [IK] | profile list | profile sync --peer IK [--drop DIR]

bonds (connections)
  bond offer --peer IK --perms chat,task,council,presence [--drop DIR]
  bond accept --bond-id ID | bond decline --bond-id ID [--reason R] | bond revoke --bond-id ID
  bond list

messaging
  send --peer IK --text "hello"            [--drop DIR]
  send --peer IK --task "goal" [--input X] [--expect result]
  send --peer IK --heartbeat online [--load 0.2]
  send --peer IK --mesh JSON
  recv [--drop DIR]

councils
  council start --topic "ship it?" --rule majority|unanimous|quorum --members IK1,IK2
  council join --council ID --members IK1,IK2 [--topic T] [--rule R]   (for members)
  council vote --council ID --answer YES [--confidence 0.9]
  council tally --council ID
  council show --council ID

--root defaults to ~/.quack-agent; --drop defaults to <root>/mailbox (the local
mailbox transport — point it at a relay ingest folder to go multi-machine).
P-256 peers: pass --peer-full <SEC1 hex> with send/bond/council commands."#;

fn cmd_help() {
    print!("{HELP}");
}

/// Strip the subcommand word (first non-flag arg) from the arg list.
fn rest_without_sub(rest: &[String]) -> Vec<String> {
    match rest.iter().position(|s| !s.starts_with("--")) {
        Some(i) => {
            let mut v = rest.to_vec();
            v.remove(i);
            v
        }
        None => rest.to_vec(),
    }
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let cmd = argv.get(1).map(|s| s.as_str()).unwrap_or("help");
    let rest: Vec<String> = if argv.len() > 2 { argv[2..].to_vec() } else { vec![] };
    let result = match cmd {
        "init" => cmd_init(&rest),
        "whoami" => cmd_whoami(&rest),
        "avatar" => cmd_avatar(&rest),
        "manifest" => cmd_manifest(&rest),
        "profile" => {
            let sub = rest.first().filter(|s| !s.starts_with("--")).map(|s| s.as_str());
            cmd_profile(&rest_without_sub(&rest), sub)
        }
        "bond" => {
            let sub = rest.first().filter(|s| !s.starts_with("--")).map(|s| s.as_str());
            cmd_bond(&rest_without_sub(&rest), sub)
        }
        "council" => {
            let sub = rest.first().filter(|s| !s.starts_with("--")).map(|s| s.as_str());
            cmd_council(&rest_without_sub(&rest), sub)
        }
        "send" => cmd_send(&rest),
        "recv" => cmd_recv(&rest),
        "help" | "-h" | "--help" => { cmd_help(); Ok(()) }
        other => Err(mesh_err(format!("unknown command {other} — try quack-agent help"))),
    };
    if let Err(e) = result {
        eprintln!("error: {e}");
        std::process::exit(1);
    }
}
