//! quack-web — Telegram-flavored web console over the local QuackMesh mailbox.
//!
//! A small dependency-free HTTP server that wraps one agent's local state
//! (identity, registry, sessions, mailbox) in a JSON API and serves a
//! single-page UI. Every message still travels sealed inside a WireSpec v1
//! APP envelope exactly like the CLI; the browser only ever sees plaintext
//! from its own agent's mailbox on this machine.
//!
//! Usage: quack-web --root DIR [--drop DIR] [--port 8787] [--stickers DIR]

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::path::{Path, PathBuf};

use rand::rngs::OsRng;

use quack_agent::a2a::MeshMessage;
use quack_agent::avatar;
use quack_agent::bond::{Bond, BondOp, BondState, Perm};
use quack_agent::error::MeshError;
use quack_agent::mesh;
use quack_agent::profile::AgentProfile;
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

fn my_ik(id: &Identity) -> String {
    hexmod::encode(&id.wire_public())
}

fn load_identity(dir: &AgentDir) -> R<Identity> {
    dir.load_identity()?
        .ok_or_else(|| mesh_err("no identity here — POST /api/init first"))
}

fn load_state(srv: &Server) -> R<(Identity, Registry)> {
    let id = load_identity(&srv.dir)?;
    let reg = srv.dir.load_registry()?;
    Ok((id, reg))
}

fn safety_number(id: &Identity, peer_ik_hex: &str) -> R<String> {
    let peer = hex32(peer_ik_hex)?;
    let seed = keys::fingerprint_seed(&id.wire_public(), &peer);
    Ok(keys::fingerprint_display(&seed))
}

fn peer_full_of(peer_ik_hex: &str) -> R<Vec<u8>> {
    // X25519: full == wire. P-256 peers would need SEC1 material; the web
    // console demo uses X25519 identities.
    Ok(hexmod::decode(peer_ik_hex.trim()).map_err(MeshError::Hex)?)
}

// ---------------------------------------------------------------------------
// Mailbox transport (same wire format and ordering rules as the CLI)
// ---------------------------------------------------------------------------

fn write_env(drop: &Path, recipient_ik_hex: &str, bytes: &[u8]) -> R<PathBuf> {
    let dir = drop.join(prefix16(recipient_ik_hex));
    fs::create_dir_all(&dir)?;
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

fn deliver(
    srv: &Server,
    registry: &Registry,
    id: &Identity,
    peer_ik_hex: &str,
    peer_full: &[u8],
    msg: &MeshMessage,
) -> R<usize> {
    let (mut session, fresh) = load_or_session(&srv.dir, id, peer_ik_hex, peer_full)?;
    let mut n = 0;
    if fresh {
        let init = session.init_envelope(&mut OsRng)?;
        write_env(&srv.drop, peer_ik_hex, &init.encode())?;
        n += 1;
    }
    let env = mesh::seal_mesh(&mut session, registry, msg, &mut OsRng)?;
    write_env(&srv.drop, peer_ik_hex, &env.encode())?;
    srv.dir.save_session(peer_ik_hex, &session.to_state()?)?;
    Ok(n + 1)
}

fn deliver_text(
    srv: &Server,
    registry: &Registry,
    id: &Identity,
    peer_ik_hex: &str,
    peer_full: &[u8],
    text: &str,
    sticker: Option<(String, String)>,
) -> R<usize> {
    let (mut session, fresh) = load_or_session(&srv.dir, id, peer_ik_hex, peer_full)?;
    let mut n = 0;
    if fresh {
        let init = session.init_envelope(&mut OsRng)?;
        write_env(&srv.drop, peer_ik_hex, &init.encode())?;
        n += 1;
    }
    let env = mesh::seal_text(&mut session, registry, text, &mut OsRng, sticker)?;
    write_env(&srv.drop, peer_ik_hex, &env.encode())?;
    srv.dir.save_session(peer_ik_hex, &session.to_state()?)?;
    Ok(n + 1)
}

// ---------------------------------------------------------------------------
// Chat log (local history so a page reload does not lose the conversation)
// ---------------------------------------------------------------------------

fn chatlog_path(srv: &Server) -> PathBuf {
    srv.dir.root.join("chatlog.json")
}

fn chatlog_read(srv: &Server) -> Vec<serde_json::Value> {
    fs::read_to_string(chatlog_path(srv))
        .ok()
        .and_then(|s| serde_json::from_str(&s).ok())
        .unwrap_or_else(|| Vec::new())
}

fn chatlog_push(srv: &Server, entry: serde_json::Value) {
    let mut log = chatlog_read(srv);
    log.push(entry);
    if log.len() > 2000 {
        let cut = log.len() - 2000;
        log.drain(0..cut);
    }
    if let Ok(bytes) = serde_json::to_vec_pretty(&log) {
        let _ = fs::write(chatlog_path(srv), bytes);
    }
}

// ---------------------------------------------------------------------------
// Mailbox polling -> UI events
// ---------------------------------------------------------------------------

fn poll_events(srv: &Server) -> R<Vec<serde_json::Value>> {
    let (id, mut reg) = load_state(srv)?;
    let my = my_ik(&id);
    let mut events = Vec::new();
    let mbox = srv.drop.join(prefix16(&my));
    if mbox.exists() {
        let mut files: Vec<PathBuf> = fs::read_dir(&mbox)?
            .filter_map(|e| e.ok().map(|e| e.path()))
            .filter(|p| p.extension().map(|x| x == "hex").unwrap_or(false))
            .collect();
        files.sort();
        for path in files {
            match process_one(srv, &id, &mut reg, &path) {
                Ok(evts) => {
                    let _ = fs::rename(&path, path.with_extension("done"));
                    events.extend(evts);
                }
                Err(e) => {
                    let _ = fs::rename(&path, path.with_extension("err"));
                    events.push(serde_json::json!({
                        "kind": "system", "from": "", "name": "", "ts": quack_agent::now_millis(),
                        "note": format!("mailbox error: {e}")
                    }));
                }
            }
        }
    }
    srv.dir.save_registry(&reg)?;
    Ok(events)
}

fn process_one(
    srv: &Server,
    id: &Identity,
    reg: &mut Registry,
    path: &Path,
) -> R<Vec<serde_json::Value>> {
    let raw = hexmod::decode(fs::read_to_string(path)?.trim()).map_err(MeshError::Hex)?;
    let env = Envelope::decode(&raw)?;
    let from_ik = hexmod::encode(&env.ik_s);
    let name = reg
        .profile(&from_ik)
        .map(|p| p.name.clone())
        .unwrap_or_else(|| mesh::short(&from_ik));
    let mut out = Vec::new();

    if env.ik_r != id.wire_public() {
        return Err(mesh_err(format!(
            "envelope addressed to {}, not me",
            mesh::short(&hexmod::encode(&env.ik_r))
        )));
    }

    match env.typ {
        Typ::Init => {
            if srv.dir.load_session(&from_ik)?.map(|s| s.established).unwrap_or(false) {
                return Err(mesh_err(format!(
                    "unexpected INIT from {} (session already exists)",
                    mesh::short(&from_ik)
                )));
            }
            let mut s = Session::new(id.clone(), env.ik_s, env.ik_s.to_vec(), Role::Responder)?;
            s.accept_init(&env)?;
            srv.dir.save_session(&from_ik, &s.to_state()?)?;
            out.push(serde_json::json!({
                "kind": "system", "from": from_ik, "name": name, "ts": quack_agent::now_millis(),
                "note": format!("secure session established with {name}")
            }));
        }
        Typ::App => {
            let st = srv
                .dir
                .load_session(&from_ik)?
                .ok_or_else(|| mesh_err(format!("no session with {name} — expecting INIT first")))?;
            let mut s = Session::from_state(st)?;
            let opened = mesh::open_mesh(&mut s, &env)?;
            srv.dir.save_session(&from_ik, &s.to_state()?)?;
            match opened {
                None => {}
                Some((app, mesh_msg)) => {
                    let ts = app.ts as u64;
                    let sticker = app.sticker.as_ref().map(|st| serde_json::json!({
                        "pack": st.pack, "id": st.id, "url": format!("/sticker/{}/{}", st.pack, st.id)
                    }));
                    match mesh_msg {
                        None => {
                            let text = app.t.clone().unwrap_or_default();
                            out.push(serde_json::json!({
                                "kind": "chat", "from": from_ik, "name": name, "ts": ts,
                                "text": text, "sticker": sticker
                            }));
                            chatlog_push(srv, serde_json::json!({
                                "peer": from_ik, "dir": "in", "ts": ts, "kind": "chat",
                                "text": text, "sticker": sticker
                            }));
                        }
                        Some(m) => {
                            let note = mesh::apply_mesh(reg, &from_ik, &m)?;
                            let ev = match &m {
                                MeshMessage::TaskReq { task_id, goal, input, .. } => serde_json::json!({
                                    "kind": "task_req", "from": from_ik, "name": name, "ts": ts,
                                    "task": { "task_id": task_id, "goal": goal, "input": input }
                                }),
                                MeshMessage::TaskRes { task_id, ok, output, error, .. } => serde_json::json!({
                                    "kind": "task_res", "from": from_ik, "name": name, "ts": ts,
                                    "result": { "task_id": task_id, "ok": ok, "output": output, "error": error }
                                }),
                                MeshMessage::Heartbeat { status, .. } => serde_json::json!({
                                    "kind": "heartbeat", "from": from_ik, "name": name, "ts": ts,
                                    "note": format!("{name} heartbeat: {status}")
                                }),
                                MeshMessage::Bond { op } => {
                                    let kind = match op {
                                        BondOp::Offer { .. } => "bond_offer",
                                        BondOp::Accept { .. } => "bond_active",
                                        BondOp::Decline { .. } => "bond_declined",
                                        BondOp::Revoke { .. } => "bond_revoked",
                                    };
                                    serde_json::json!({ "kind": kind, "from": from_ik, "name": name, "ts": ts, "note": note })
                                }
                                MeshMessage::Profile { profile } => serde_json::json!({
                                    "kind": "profile", "from": from_ik, "name": profile.name.clone(), "ts": ts,
                                    "note": format!("{} synced their profile", profile.name)
                                }),
                                other => serde_json::json!({
                                    "kind": "system", "from": from_ik, "name": name, "ts": ts, "note": note
                                        + &format!(" [{}]", other.name())
                                }),
                            };
                            if matches!(m, MeshMessage::TaskReq { .. } | MeshMessage::TaskRes { .. }) {
                                chatlog_push(srv, serde_json::json!({
                                    "peer": from_ik, "dir": "in", "ts": ts, "kind": ev["kind"], "payload": ev
                                }));
                            }
                            out.push(ev);
                        }
                    }
                }
            }
        }
        Typ::Rekey | Typ::Ack => {
            let st = srv
                .dir
                .load_session(&from_ik)?
                .ok_or_else(|| mesh_err(format!("no session with {name}")))?;
            let mut s = Session::from_state(st)?;
            match env.typ {
                Typ::Rekey => {
                    if s.role() == Role::Responder {
                        if let Some(reply) = s.accept_rekey(&env, &mut OsRng)? {
                            write_env(&srv.drop, &from_ik, &reply.encode())?;
                        }
                    } else {
                        s.complete_rekey(&env)?;
                    }
                }
                _ => {
                    s.open_ack(&env)?;
                }
            }
            srv.dir.save_session(&from_ik, &s.to_state()?)?;
        }
    }
    Ok(out)
}

// ---------------------------------------------------------------------------
// API handlers
// ---------------------------------------------------------------------------

fn api_me(srv: &Server) -> serde_json::Value {
    let id = match load_identity(&srv.dir) {
        Ok(id) => id,
        Err(_) => return serde_json::json!({ "initialized": false }),
    };
    let ik = my_ik(&id);
    let reg = srv.dir.load_registry().unwrap_or_default();
    let mut bonds = Vec::new();
    for b in reg.bonds.values() {
        if b.state == BondState::Revoked {
            continue;
        }
        let peer_name = reg
            .profile(&b.peer_ik)
            .map(|p| p.name.clone())
            .unwrap_or_else(|| mesh::short(&b.peer_ik));
        let safety = safety_number(&id, &b.peer_ik).unwrap_or_default();
        bonds.push(serde_json::json!({
            "bond_id": b.bond_id,
            "peer_ik": b.peer_ik,
            "peer_name": peer_name,
            "peer_avatar": format!("/avatar/{}.svg", b.peer_ik),
            "state": format!("{:?}", b.state).to_lowercase(),
            "perms": b.perms.iter().map(|p| p.as_str()).collect::<Vec<_>>(),
            "mine": b.mine,
            "updated": b.updated,
            "safety": safety,
        }));
    }
    bonds.sort_by_key(|b| std::cmp::Reverse(b["updated"].as_u64().unwrap_or(0)));
    let profiles: serde_json::Map<String, serde_json::Value> = reg
        .profiles
        .iter()
        .map(|(k, p)| {
            (
                k.clone(),
                serde_json::json!({
                    "ik": p.ik, "name": p.name, "kind": p.kind, "desc": p.desc, "caps": p.caps,
                    "avatar": format!("/avatar/{}.svg", p.ik),
                }),
            )
        })
        .collect();
    let mine = reg.profile(&ik).cloned();
    serde_json::json!({
        "initialized": true,
        "ik": ik,
        "suite": id.suite(),
        "name": mine.as_ref().map(|p| p.name.clone()).unwrap_or_else(|| "unnamed".into()),
        "kind": mine.as_ref().map(|p| p.kind.clone()).unwrap_or_default(),
        "desc": mine.as_ref().map(|p| p.desc.clone()).unwrap_or_default(),
        "caps": mine.as_ref().map(|p| p.caps.clone()).unwrap_or_default(),
        "avatar": format!("/avatar/{}.svg", ik),
        "bonds": bonds,
        "profiles": profiles,
    })
}

fn api_init(srv: &Server, body: &serde_json::Value) -> R<serde_json::Value> {
    if srv.dir.identity_path().exists() {
        return Err(mesh_err("identity already exists"));
    }
    let name = body["name"].as_str().unwrap_or("").trim().to_string();
    if name.is_empty() {
        return Err(mesh_err("name required"));
    }
    let id = Identity::generate(0x01, &mut OsRng)?;
    let ik = my_ik(&id);
    srv.dir.save_identity(&id)?;
    let mut p = AgentProfile::new(&ik, &name);
    if let Some(k) = body["kind"].as_str() {
        p.kind = k.to_string();
    }
    if let Some(d) = body["desc"].as_str() {
        p.desc = d.to_string();
    }
    p.caps = vec!["chat".into(), "task".into(), "presence".into()];
    p.validate().map_err(mesh_err)?;
    let mut reg = srv.dir.load_registry()?;
    reg.upsert_profile(p).map_err(mesh_err)?;
    srv.dir.save_registry(&reg)?;
    let svg = avatar::generate_svg(&hex32(&ik)?);
    if let Some(parent) = srv.dir.avatar_path(&ik).parent() {
        let _ = fs::create_dir_all(parent);
    }
    fs::write(srv.dir.avatar_path(&ik), svg)?;
    Ok(api_me(srv))
}

fn api_profile(srv: &Server, body: &serde_json::Value) -> R<serde_json::Value> {
    let (id, mut reg) = load_state(srv)?;
    let ik = my_ik(&id);
    let mut p = reg
        .profile(&ik)
        .cloned()
        .unwrap_or_else(|| AgentProfile::new(&ik, "unnamed"));
    if let Some(n) = body["name"].as_str() {
        if !n.trim().is_empty() {
            p.name = n.to_string();
        }
    }
    if let Some(d) = body["desc"].as_str() {
        p.desc = d.to_string();
    }
    if let Some(c) = body["caps"].as_str() {
        p.caps = c.split(',').map(|s| s.trim().to_string()).filter(|s| !s.is_empty()).collect();
    }
    p.updated = quack_agent::now_millis();
    p.validate().map_err(mesh_err)?;
    reg.upsert_profile(p).map_err(mesh_err)?;
    srv.dir.save_registry(&reg)?;
    Ok(api_me(srv))
}

fn api_bond_offer(srv: &Server, body: &serde_json::Value) -> R<serde_json::Value> {
    let (id, mut reg) = load_state(srv)?;
    let ik = my_ik(&id);
    let peer = body["peer_ik"].as_str().ok_or_else(|| mesh_err("peer_ik required"))?;
    hex32(peer)?;
    let perms: Vec<Perm> = body["perms"].as_array().map(|a| {
        a.iter()
            .filter_map(|v| v.as_str().and_then(Perm::parse))
            .collect()
    }).unwrap_or_else(|| vec![Perm::Chat]);
    if perms.is_empty() {
        return Err(mesh_err("pick at least one permission"));
    }
    let bond_id = quack_agent::random_id(&mut OsRng);
    let mut b = Bond::new_offer(&bond_id, peer, perms.clone());
    b.mine = true;
    reg.upsert_bond(b);
    let full = peer_full_of(peer)?;
    let mut n = 0;
    if let Some(p) = reg.profile(&ik).cloned() {
        n += deliver(srv, &reg, &id, peer, &full, &MeshMessage::Profile { profile: p })?;
    }
    let ps: Vec<&str> = perms.iter().map(|p| p.as_str()).collect();
    n += deliver(
        srv,
        &reg,
        &id,
        peer,
        &full,
        &MeshMessage::Bond { op: BondOp::Offer { bond_id: bond_id.clone(), perms } },
    )?;
    srv.dir.save_registry(&reg)?;
    Ok(serde_json::json!({
        "bond_id": bond_id, "peer_ik": peer, "perms": ps, "envelopes": n,
        "safety": safety_number(&id, peer)?
    }))
}

fn api_bond_act(srv: &Server, body: &serde_json::Value) -> R<serde_json::Value> {
    let (id, mut reg) = load_state(srv)?;
    let bond_id = body["bond_id"].as_str().ok_or_else(|| mesh_err("bond_id required"))?;
    let op_name = body["op"].as_str().unwrap_or("accept");
    let b = reg.bond(bond_id).cloned().ok_or_else(|| mesh_err("no such bond"))?;
    if b.state != BondState::Offered && op_name != "revoke" {
        return Err(mesh_err("bond is not in offered state"));
    }
    let op = match op_name {
        "accept" => BondOp::Accept { bond_id: bond_id.to_string() },
        "decline" => BondOp::Decline { bond_id: bond_id.to_string(), reason: None },
        "revoke" => BondOp::Revoke { bond_id: bond_id.to_string() },
        other => return Err(mesh_err(format!("unknown op {other}"))),
    };
    let full = peer_full_of(&b.peer_ik)?;
    deliver(srv, &reg, &id, &b.peer_ik, &full, &MeshMessage::Bond { op })?;
    let mut safety = String::new();
    if let Some(b) = reg.bond_mut(bond_id) {
        match op_name {
            "accept" => {
                b.activate();
                safety = safety_number(&id, &b.peer_ik)?;
            }
            "decline" => b.revoke(),
            _ => b.revoke(),
        }
    }
    srv.dir.save_registry(&reg)?;
    Ok(serde_json::json!({ "bond_id": bond_id, "op": op_name, "safety": safety }))
}

fn api_send(srv: &Server, body: &serde_json::Value) -> R<serde_json::Value> {
    let (id, reg) = load_state(srv)?;
    let peer = body["peer_ik"].as_str().ok_or_else(|| mesh_err("peer_ik required"))?;
    hex32(peer)?;
    let full = peer_full_of(peer)?;
    let ts = quack_agent::now_millis();

    if let Some(text) = body["text"].as_str() {
        let sticker = body["sticker"].as_array().and_then(|a| {
            Some((a[0].as_str()?.to_string(), a[1].as_str()?.to_string()))
        });
        let n = deliver_text(srv, &reg, &id, peer, &full, text, sticker.clone())?;
        chatlog_push(srv, serde_json::json!({
            "peer": peer, "dir": "out", "ts": ts, "kind": "chat", "text": text,
            "sticker": sticker.map(|(p, i)| serde_json::json!({
                "pack": p, "id": i, "url": format!("/sticker/{}/{}", p, i)
            }))
        }));
        return Ok(serde_json::json!({ "sent": n, "kind": "chat" }));
    }
    if let Some(goal) = body["task"].as_str() {
        let msg = MeshMessage::TaskReq {
            task_id: quack_agent::random_id(&mut OsRng),
            goal: goal.to_string(),
            input: body["input"].as_str().map(|s| s.to_string()),
            deadline: None,
            expect: "result".to_string(),
        };
        let n = deliver(srv, &reg, &id, peer, &full, &msg)?;
        chatlog_push(srv, serde_json::json!({
            "peer": peer, "dir": "out", "ts": ts, "kind": "task_req",
            "payload": { "kind": "task_req", "ts": ts, "task": { "goal": goal, "input": body["input"].as_str() } }
        }));
        return Ok(serde_json::json!({ "sent": n, "kind": "task_req" }));
    }
    if body["result"].is_object() {
        let r = &body["result"];
        let task_id = r["task_id"].as_str().ok_or_else(|| mesh_err("result.task_id required"))?;
        let msg = MeshMessage::TaskRes {
            task_id: task_id.to_string(),
            ok: r["ok"].as_bool().unwrap_or(true),
            output: r["output"].as_str().map(|s| s.to_string()),
            error: r["error"].as_str().map(|s| s.to_string()),
        };
        let n = deliver(srv, &reg, &id, peer, &full, &msg)?;
        chatlog_push(srv, serde_json::json!({
            "peer": peer, "dir": "out", "ts": ts, "kind": "task_res", "payload": msg
        }));
        return Ok(serde_json::json!({ "sent": n, "kind": "task_res" }));
    }
    if let Some(status) = body["heartbeat"].as_str() {
        let msg = MeshMessage::Heartbeat { status: status.to_string(), load: None };
        let n = deliver(srv, &reg, &id, peer, &full, &msg)?;
        return Ok(serde_json::json!({ "sent": n, "kind": "heartbeat" }));
    }
    Err(mesh_err("send needs text, task, result or heartbeat"))
}

// ---------------------------------------------------------------------------
// Static assets + tiny HTTP layer
// ---------------------------------------------------------------------------

fn static_file(srv: &Server, rel: &str) -> Option<(&'static str, Vec<u8>)> {
    let p = srv.web.join(rel);
    let bytes = fs::read(&p).ok()?;
    let ctype = match rel {
        "index.html" => "text/html; charset=utf-8",
        "app.js" => "text/javascript; charset=utf-8",
        _ => "text/css; charset=utf-8",
    };
    Some((ctype, bytes))
}

fn sticker_list(srv: &Server) -> Vec<serde_json::Value> {
    let mut out = Vec::new();
    let packs = srv.stickers.join("packs");
    if let Ok(entries) = fs::read_dir(&packs) {
        for e in entries.filter_map(|e| e.ok()) {
            let pack = e.file_name().to_string_lossy().to_string();
            if pack == "animated" {
                continue; // animation JSON needs a player; SVG packs render inline
            }
            if let Ok(files) = fs::read_dir(e.path()) {
                for f in files.filter_map(|f| f.ok()) {
                    let id = f.file_name().to_string_lossy().to_string();
                    if !id.ends_with(".svg") {
                        continue;
                    }
                    out.push(serde_json::json!({
                        "pack": pack,
                        "id": id.trim_end_matches(".svg"),
                        "url": format!("/sticker/{}/{}", pack, id),
                    }));
                }
            }
        }
    }
    out.sort_by_key(|v| (v["pack"].as_str().unwrap_or("").to_string(), v["id"].as_str().unwrap_or("").to_string()));
    out
}

fn safe_name(s: &str) -> bool {
    !s.is_empty() && !s.contains("..") && !s.contains('/') && s.chars().all(|c| c.is_ascii_alphanumeric() || c == '-' || c == '_' || c == '.')
}

fn respond(stream: &mut TcpStream, status: u16, ctype: &str, body: Vec<u8>) {
    let reason = match status {
        200 => "OK",
        400 => "Bad Request",
        404 => "Not Found",
        500 => "Internal Server Error",
        _ => "OK",
    };
    let head = format!(
        "HTTP/1.1 {status} {reason}\r\nContent-Type: {ctype}\r\nContent-Length: {}\r\nCache-Control: no-store\r\nConnection: close\r\n\r\n",
        body.len()
    );
    let _ = stream.write_all(head.as_bytes());
    let _ = stream.write_all(&body);
}

fn json_resp(status: u16, v: serde_json::Value) -> (u16, String, Vec<u8>) {
    (status, "application/json".into(), serde_json::to_vec(&v).unwrap_or_else(|_| b"{}".to_vec()))
}

fn err_resp(e: &MeshError) -> (u16, String, Vec<u8>) {
    json_resp(400, serde_json::json!({ "error": format!("{e}") }))
}

fn handle(conn: &mut TcpStream, srv: &Server) {
    let mut buf: Vec<u8> = Vec::new();
    let mut tmp = [0u8; 8192];
    let header_end;
    loop {
        let n = match conn.read(&mut tmp) {
            Ok(0) => return,
            Ok(n) => n,
            Err(_) => return,
        };
        buf.extend_from_slice(&tmp[..n]);
        if let Some(pos) = find(&buf, b"\r\n\r\n") {
            header_end = pos;
            break;
        }
        if buf.len() > 1_000_000 {
            return;
        }
    }
    let head = String::from_utf8_lossy(&buf[..header_end]).to_string();
    let mut lines = head.lines();
    let request_line = lines.next().unwrap_or("");
    let mut parts = request_line.split(' ');
    let method = parts.next().unwrap_or("GET").to_string();
    let target = parts.next().unwrap_or("/").to_string();
    let content_length = lines
        .find(|l| l.to_ascii_lowercase().starts_with("content-length:"))
        .and_then(|l| l.split(':').nth(1))
        .and_then(|s| s.trim().parse::<usize>().ok())
        .unwrap_or(0);
    let mut body = buf[header_end + 4..].to_vec();
    while body.len() < content_length {
        let n = match conn.read(&mut tmp) {
            Ok(0) => break,
            Ok(n) => n,
            Err(_) => break,
        };
        body.extend_from_slice(&tmp[..n]);
    }
    body.truncate(content_length);

    let (mut path, query) = match target.find('?') {
        Some(i) => (target[..i].to_string(), target[i + 1..].to_string()),
        None => (target.clone(), String::new()),
    };
    if path.len() > 1 && path.ends_with('/') {
        path.pop();
    }

    let parsed_body: serde_json::Value = if body.is_empty() {
        serde_json::json!({})
    } else {
        serde_json::from_slice(&body).unwrap_or_else(|_| serde_json::json!({}))
    };

    let result = route(srv, &method, &path, &query, &parsed_body);
    let (status, ctype, bytes) = match result {
        Ok(r) => r,
        Err(e) => err_resp(&e),
    };
    respond(conn, status, &ctype, bytes);
}

fn find(hay: &[u8], needle: &[u8]) -> Option<usize> {
    hay.windows(needle.len()).position(|w| w == needle)
}

fn query_get(query: &str, key: &str) -> Option<String> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        (k == key).then(|| percent_decode(v))
    })
}

fn percent_decode(s: &str) -> String {
    let b = s.as_bytes();
    let mut out = Vec::with_capacity(b.len());
    let mut i = 0;
    while i < b.len() {
        if b[i] == b'%' && i + 2 < b.len() {
            if let Ok(v) = u8::from_str_radix(&s[i + 1..i + 3], 16) {
                out.push(v);
                i += 3;
                continue;
            }
        }
        out.push(b[i]);
        i += 1;
    }
    String::from_utf8_lossy(&out).to_string()
}

fn route(
    srv: &Server,
    method: &str,
    path: &str,
    query: &str,
    body: &serde_json::Value,
) -> R<(u16, String, Vec<u8>)> {
    let get = method == "GET";
    let post = method == "POST";

    if get && (path == "/" || path == "/index.html") {
        return Ok(static_file(srv, "index.html").map(|(c, b)| (200, c.to_string(), b)).ok_or_else(|| mesh_err("web assets missing"))?);
    }
    if get && path == "/app.js" {
        return Ok(static_file(srv, "app.js").map(|(c, b)| (200, c.to_string(), b)).ok_or_else(|| mesh_err("web assets missing"))?);
    }
    if get && path == "/style.css" {
        return Ok(static_file(srv, "style.css").map(|(c, b)| (200, c.to_string(), b)).ok_or_else(|| mesh_err("web assets missing"))?);
    }
    if get && path.starts_with("/avatar/") && path.ends_with(".svg") {
        let ik = &path[8..path.len() - 4];
        if !safe_name(ik) || ik.len() != 64 {
            return Ok(json_resp(400, serde_json::json!({ "error": "bad ik" })));
        }
        let svg = avatar::generate_svg(&hex32(ik)?);
        return Ok((200, "image/svg+xml".into(), svg.into_bytes()));
    }
    if get && path == "/sticker-list" || get && path == "/api/stickers" {
        return Ok(json_resp(200, serde_json::json!({ "stickers": sticker_list(srv) })));
    }
    if get && path.starts_with("/sticker/") {
        let rest = &path[9..];
        let mut it = rest.split('/');
        let (pack, id) = match (it.next(), it.next()) {
            (Some(p), Some(i)) => (p, i),
            _ => return Ok(json_resp(400, serde_json::json!({ "error": "bad sticker" }))),
        };
        let id = id.trim_end_matches(".svg");
        if !safe_name(pack) || !safe_name(id) {
            return Ok(json_resp(400, serde_json::json!({ "error": "bad sticker" })));
        }
        let p = srv.stickers.join("packs").join(pack).join(format!("{id}.svg"));
        return Ok(fs::read(&p).map(|b| (200, "image/svg+xml".to_string(), b)).unwrap_or_else(|_| json_resp(404, serde_json::json!({ "error": "no sticker" }))));
    }

    if get && path == "/api/me" {
        return Ok(json_resp(200, api_me(srv)));
    }
    if get && path == "/api/poll" {
        let events = poll_events(srv)?;
        return Ok(json_resp(200, serde_json::json!({ "events": events })));
    }
    if get && path == "/api/history" {
        let peer = query_get(query, "peer").unwrap_or_default();
        let entries = chatlog_read(srv)
            .into_iter()
            .filter(|e| e["peer"].as_str() == Some(peer.as_str()))
            .collect::<Vec<_>>();
        return Ok(json_resp(200, serde_json::json!({ "entries": entries })));
    }

    if post && path == "/api/init" {
        return Ok(json_resp(200, api_init(srv, body)?));
    }
    if post && path == "/api/profile" {
        return Ok(json_resp(200, api_profile(srv, body)?));
    }
    if post && path == "/api/bond/offer" {
        return Ok(json_resp(200, api_bond_offer(srv, body)?));
    }
    if post && path == "/api/bond/act" {
        return Ok(json_resp(200, api_bond_act(srv, body)?));
    }
    if post && path == "/api/send" {
        return Ok(json_resp(200, api_send(srv, body)?));
    }

    Ok(json_resp(404, serde_json::json!({ "error": format!("no route {method} {path}") })))
}

struct Server {
    dir: AgentDir,
    drop: PathBuf,
    web: PathBuf,
    stickers: PathBuf,
}

fn arg_val(args: &[String], name: &str) -> Option<String> {
    args.iter()
        .position(|a| a == name)
        .and_then(|i| args.get(i + 1).cloned())
}

fn main() {
    let argv: Vec<String> = std::env::args().collect();
    let home = std::env::var("HOME").unwrap_or_else(|_| ".".to_string());
    let root = PathBuf::from(arg_val(&argv, "--root").unwrap_or_else(|| format!("{home}/.quack-agent")));
    let drop = PathBuf::from(arg_val(&argv, "--drop").unwrap_or_else(|| root.join("mailbox").to_string_lossy().into_owned()));
    let port: u16 = arg_val(&argv, "--port")
        .and_then(|s| s.parse().ok())
        .unwrap_or(8787);
    let web = PathBuf::from(arg_val(&argv, "--web").unwrap_or_else(|| format!("{}/web", env!("CARGO_MANIFEST_DIR"))));
    let stickers = PathBuf::from(arg_val(&argv, "--stickers").unwrap_or_else(|| "/Users/duckets/messanger-app/stickers".into()));

    let dir = AgentDir::open(&root).expect("open agent dir");
    let srv = Server { dir, drop, web, stickers };

    let listener = TcpListener::bind(("127.0.0.1", port)).unwrap_or_else(|e| {
        eprintln!("quack-web: cannot bind 127.0.0.1:{port}: {e}");
        std::process::exit(1);
    });
    println!("quack-web listening on http://127.0.0.1:{port}");
    println!("  root   : {}", srv.dir.root.display());
    println!("  drop   : {}", srv.drop.display());
    println!("  web    : {}", srv.web.display());
    for conn in listener.incoming() {
        match conn {
            Ok(mut c) => handle(&mut c, &srv),
            Err(_) => {}
        }
    }
}
