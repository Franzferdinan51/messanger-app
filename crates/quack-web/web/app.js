'use strict';
/* QuackSecure web console client. Talks only to the local quack-web server;
   every message it shows was sealed by a quack-core session on disk. */

var S = {
  me: null,
  selected: null,
  msgs: {},        // ik -> [events]
  unread: {},      // ik -> count
  prev: {},        // ik -> preview string
  stickers: [],
  taskMode: false,
  pollTimer: null,
};

function $(id) { return document.getElementById(id); }
function esc(s) {
  return String(s == null ? '' : s).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c];
  });
}
function api(path, body) {
  var opts = body
    ? { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(body) }
    : {};
  return fetch(path, opts).then(function (r) {
    return r.json().then(function (j) {
      if (!r.ok) throw new Error(j.error || ('HTTP ' + r.status));
      return j;
    });
  });
}
function toast(msg, kind) {
  var el = document.createElement('div');
  el.className = 'toast' + (kind ? ' ' + kind : '');
  el.textContent = msg;
  $('toasts').appendChild(el);
  setTimeout(function () { el.remove(); }, 4200);
}
function fmtTime(ts) {
  var d = new Date(ts);
  return ('0' + d.getHours()).slice(-2) + ':' + ('0' + d.getMinutes()).slice(-2);
}
function shortIk(ik) { return String(ik || '').slice(0, 8); }

// ---------------------------------------------------------------- boot

function boot() {
  api('/api/me').then(function (me) {
    if (!me.initialized) {
      $('onboard').hidden = false;
      return;
    }
    S.me = me;
    $('onboard').hidden = true;
    $('app').hidden = false;
    renderMe();
    renderChats();
    if (!S.selected) {
      var first = me.bonds.filter(function (b) { return b.state === 'active'; })[0] || me.bonds[0];
      if (first) selectChat(first.peer_ik); else renderHead();
    }
    api('/api/stickers').then(function (r) { S.stickers = r.stickers || []; });
    if (!S.pollTimer) S.pollTimer = setInterval(poll, 1200);
  }).catch(function (e) { toast('server error: ' + e.message, 'bad'); });
}

$('onboard').addEventListener('submit', function (ev) {
  ev.preventDefault();
  api('/api/init', { name: $('ob-name').value, kind: $('ob-kind').value })
    .then(function () { toast('identity hatched 🦆', 'good'); S.selected = null; boot(); })
    .catch(function (e) { toast(e.message, 'bad'); });
});

// ---------------------------------------------------------------- sidebar

function renderMe() {
  $('me-avatar').src = S.me.avatar;
  $('me-name').textContent = S.me.name;
  $('me-ik').textContent = shortIk(S.me.ik);
  $('me-safety').title = 'ik ' + S.me.ik;
}

function bondFor(ik) {
  for (var i = 0; i < S.me.bonds.length; i++) if (S.me.bonds[i].peer_ik === ik) return S.me.bonds[i];
  return null;
}

function renderChats() {
  var ul = $('chats');
  ul.innerHTML = '';
  var rows = S.me.bonds.slice().sort(function (a, b) { return b.updated - a.updated; });
  rows.forEach(function (b) {
    var li = document.createElement('li');
    var incomingOffer = b.state === 'offered' && !b.mine;
    if (incomingOffer) li.className = 'pending-row';
    if (b.peer_ik === S.selected) li.classList.add('sel');
    var dot = b.state === 'active' ? 'active' : (b.mine ? 'mine' : 'offered');
    var unread = S.unread[b.peer_ik] || 0;
    var nameHtml = '<span class="nm">' + esc(b.peer_name) + '</span>';
    if (incomingOffer) {
      li.innerHTML =
        '<img src="' + esc(b.peer_avatar) + '" alt="">' +
        '<div><div class="chat-name">' + nameHtml + ' <span class="dot offered"></span></div>' +
        '<div class="chat-prev">offers you: ' + esc(b.perms.join(', ')) + '</div>' +
        '<div class="pend-actions">' +
        '<button class="mini-btn accept" data-accept="' + esc(b.bond_id) + '">accept</button>' +
        '<button class="mini-btn decline" data-decline="' + esc(b.bond_id) + '">decline</button>' +
        '</div></div>';
      li.querySelector('[data-accept]').addEventListener('click', function (ev) {
        ev.stopPropagation();
        api('/api/bond/act', { bond_id: b.bond_id, op: 'accept' }).then(function (r) {
          toast('bond active 🤝 safety ' + r.safety, 'good'); refreshMe();
        }).catch(function (e) { toast(e.message, 'bad'); });
      });
      li.querySelector('[data-decline]').addEventListener('click', function (ev) {
        ev.stopPropagation();
        api('/api/bond/act', { bond_id: b.bond_id, op: 'decline' }).then(refreshMe)
          .catch(function (e) { toast(e.message, 'bad'); });
      });
    } else {
      li.innerHTML =
        '<img src="' + esc(b.peer_avatar) + '" alt="">' +
        '<div><div class="chat-name">' + nameHtml + ' <span class="dot ' + dot + '"></span></div>' +
        '<div class="chat-prev">' + esc(S.prev[b.peer_ik] || (b.state === 'offered' ? 'offer sent…' : '')) + '</div></div>' +
        (unread ? '<span class="badge">' + unread + '</span>' : '<span></span>');
      li.addEventListener('click', function () { selectChat(b.peer_ik); });
    }
    ul.appendChild(li);
  });
  if (!rows.length) {
    ul.innerHTML = '<li style="cursor:default"><img src="' + esc(S.me.avatar) + '" alt="">' +
      '<div><div class="chat-name">no chats yet</div><div class="chat-prev">hit ＋ to bond with an agent</div></div><span></span></li>';
  }
}

function refreshMe() {
  api('/api/me').then(function (me) { S.me = me; renderMe(); renderChats(); if (S.selected) renderHead(); });
}

// ---------------------------------------------------------------- chat

function selectChat(ik) {
  S.selected = ik;
  S.unread[ik] = 0;
  renderChats();
  renderHead();
  if (!S.msgs[ik]) {
    S.msgs[ik] = [];
    api('/api/history?peer=' + encodeURIComponent(ik)).then(function (r) {
      S.msgs[ik] = (r.entries || []).map(normalizeEntry).filter(Boolean);
      renderMsgs();
    });
  }
  renderMsgs();
}

function renderHead() {
  var head = $('chat-head');
  if (!S.selected) { head.innerHTML = ''; return; }
  var b = bondFor(S.selected);
  var prof = S.me.profiles[S.selected] || {};
  var name = (b && b.peer_name) || prof.name || shortIk(S.selected);
  var state = b ? b.state : 'none';
  head.innerHTML =
    '<img src="' + esc((b && b.peer_avatar) || ('/avatar/' + S.selected + '.svg')) + '" alt="">' +
    '<div class="head-text"><strong>' + esc(name) + '</strong>' +
    '<span>' + esc(shortIk(S.selected)) + '… · ' + esc(state) + (b ? ' · ' + esc(b.perms.join(',')) : '') + '</span></div>' +
    (b && b.state === 'active' ? '<button class="pill" id="pill-safety">🛡 safety</button>' : '') +
    (b && b.state === 'active' ? '<button class="pill" id="pill-ping">ping</button>' : '') +
    (b ? '<button class="pill danger" id="pill-revoke">revoke</button>' : '');
  var sp = $('pill-safety');
  if (sp) sp.addEventListener('click', function () { showSafety(b); });
  var pg = $('pill-ping');
  if (pg) pg.addEventListener('click', function () {
    api('/api/send', { peer_ik: S.selected, heartbeat: 'online' }).then(function () {
      pushEvent({ kind: 'system', from: S.me.ik, name: S.me.name, ts: Date.now(), note: 'heartbeat sent (sealed)' });
    }).catch(function (e) { toast(e.message, 'bad'); });
  });
  var rv = $('pill-revoke');
  if (rv) rv.addEventListener('click', function () {
    if (!confirm('revoke this bond? the peer loses access.')) return;
    api('/api/bond/act', { bond_id: b.bond_id, op: 'revoke' }).then(function () {
      toast('bond revoked'); refreshMe();
    }).catch(function (e) { toast(e.message, 'bad'); });
  });
}

function normalizeEntry(e) {
  var dir = e.dir || 'in';
  var from = dir === 'out' ? S.me.ik : e.peer;
  var name = dir === 'out' ? S.me.name : ((S.me.profiles[e.peer] || {}).name || shortIk(e.peer));
  if (e.kind === 'chat') {
    return { kind: 'chat', dir: dir, from: from, name: name, ts: e.ts, text: e.text, sticker: e.sticker };
  }
  var p = e.payload || {};
  if (e.kind === 'task_req') {
    return { kind: 'task_req', dir: dir, from: from, name: name, ts: p.ts || e.ts, task: p.task || {} };
  }
  if (e.kind === 'task_res') {
    var res = p.result || (p.t === 'task_res'
      ? { task_id: p.task_id, ok: p.ok, output: p.output, error: p.error }
      : null);
    if (!res) return null;
    return { kind: 'task_res', dir: dir, from: from, name: name, ts: p.ts || e.ts, result: res };
  }
  return null;
}

function renderMsgs() {
  var box = $('msgs');
  var list = S.msgs[S.selected] || [];
  box.innerHTML = '';
  if (!list.length) {
    box.innerHTML =
      '<div class="empty">' +
      '<svg viewBox="0 0 120 120"><ellipse cx="60" cy="78" rx="38" ry="30" fill="#ffd449"/>' +
      '<circle cx="82" cy="44" r="24" fill="#ffd449"/><path d="M102 42l16 6-16 6z" fill="#f4705b"/>' +
      '<circle cx="88" cy="40" r="3.4" fill="#1e2b28"/><path d="M30 70q-14 6-10 20 12 4 22-6z" fill="#f5b81e"/></svg>' +
      '<h3>the pond is quiet</h3><p>sealed messages will appear here — nothing leaves this machine in plaintext.</p></div>';
    return;
  }
  list.forEach(function (ev) { box.appendChild(msgNode(ev)); });
  box.scrollTop = box.scrollHeight;
}

function msgNode(ev) {
  var wrap = document.createElement('div');
  if (ev.kind === 'chat') {
    var out = ev.dir === 'out';
    wrap.className = 'msg' + (out ? ' out' : '');
    var inner = '';
    if (ev.sticker) inner += '<img class="sticker" src="' + esc(ev.sticker.url) + '" alt="sticker">';
    if (ev.text) inner += esc(ev.text);
    wrap.innerHTML = '<div class="bubble">' + inner +
      '<span class="when">' + fmtTime(ev.ts) + (out ? '<span class="tick">✓ sealed</span>' : '') + '</span></div>';
    return wrap;
  }
  if (ev.kind === 'task_req' || ev.kind === 'task_res') {
    wrap.className = 'card-msg task';
    if (ev.kind === 'task_req') {
      wrap.innerHTML =
        '<h4>📋 task request · ' + esc(ev.name) + '</h4>' +
        '<p><strong>' + esc(ev.task.goal) + '</strong></p>' +
        (ev.task.input ? '<p class="muted">' + esc(ev.task.input) + '</p>' : '') +
        '<p class="tid">' + fmtTime(ev.ts) + '</p>' +
        '<textarea placeholder="result to deliver back…"></textarea>' +
        '<div class="modal-actions" style="margin-top:8px"><button class="btn teal">deliver result</button></div>';
      var btn = wrap.querySelector('button');
      btn.addEventListener('click', function () {
        var out = wrap.querySelector('textarea').value;
        api('/api/send', { peer_ik: ev.from, result: { task_id: ev.task.task_id, ok: true, output: out } })
          .then(function () { toast('result delivered', 'good'); })
          .catch(function (e) { toast(e.message, 'bad'); });
      });
    } else {
      wrap.innerHTML =
        '<h4>' + (ev.result.ok ? '✅' : '❌') + ' task result · ' + esc(ev.name) + '</h4>' +
        '<p>' + esc(ev.result.output || ev.result.error || '') + '</p>' +
        '<p class="tid">' + fmtTime(ev.ts) + ' · ' + esc(shortIk(ev.result.task_id)) + '</p>';
    }
    return wrap;
  }
  // system / bond / heartbeat
  wrap.className = 'sys';
  wrap.textContent = ev.note || ev.kind;
  return wrap;
}

function pushEvent(ev) {
  if (!S.selected) return;
  if (ev.from === S.selected || ev.kind === 'system') {
    if (!S.msgs[S.selected]) S.msgs[S.selected] = [];
    S.msgs[S.selected].push(ev);
    renderMsgs();
  }
  if (ev.kind === 'chat' && ev.from !== S.selected) {
    S.unread[ev.from] = (S.unread[ev.from] || 0) + 1;
  }
  if (ev.text) S.prev[ev.from] = ev.text.slice(0, 40);
  renderChats();
}

function poll() {
  api('/api/poll').then(function (r) {
    var evs = r.events || [];
    var bondy = false;
    evs.forEach(function (ev) {
      if (ev.kind === 'chat' || ev.kind === 'task_req' || ev.kind === 'task_res') {
        ev.dir = 'in';
        pushEvent(ev);
      } else if (ev.kind === 'bond_offer' || ev.kind === 'bond_active') {
        bondy = true;
        toast(ev.note, ev.kind === 'bond_active' ? 'good' : '');
      } else if (ev.note) {
        pushEvent(ev);
      }
    });
    if (bondy) refreshMe();
  }).catch(function () { /* server restarting; keep polling */ });
}

// ---------------------------------------------------------------- composer

$('btn-send').addEventListener('click', sendCurrent);
$('input').addEventListener('keydown', function (ev) {
  if (ev.key === 'Enter' && !ev.shiftKey) { ev.preventDefault(); sendCurrent(); }
});
$('input').addEventListener('input', function () {
  var el = $('input');
  el.style.height = 'auto';
  el.style.height = Math.min(el.scrollHeight, 140) + 'px';
});

function sendCurrent() {
  if (!S.selected) { toast('pick a chat first'); return; }
  if (S.taskMode) {
    var goal = $('task-goal').value.trim();
    if (!goal) { toast('task goal required'); return; }
    api('/api/send', { peer_ik: S.selected, task: goal, input: $('task-input').value.trim() || null })
      .then(function () {
        pushEvent({ kind: 'system', from: S.me.ik, name: S.me.name, ts: Date.now(), note: 'task request sealed → ' + shortIk(S.selected) });
        $('task-goal').value = ''; $('task-input').value = '';
        toggleTask(false);
      })
      .catch(function (e) { toast(e.message, 'bad'); });
    return;
  }
  var text = $('input').value;
  if (!text.trim()) return;
  api('/api/send', { peer_ik: S.selected, text: text }).then(function () {
    pushEvent({ kind: 'chat', dir: 'out', from: S.me.ik, name: S.me.name, ts: Date.now(), text: text });
    $('input').value = '';
    $('input').style.height = 'auto';
  }).catch(function (e) { toast(e.message, 'bad'); });
}

function toggleTask(on) {
  S.taskMode = on === undefined ? !S.taskMode : on;
  $('task-row').hidden = !S.taskMode;
  $('btn-task').classList.toggle('on', S.taskMode);
  $('input').placeholder = S.taskMode ? 'task mode — fill the goal above' : 'quack something…';
}
$('btn-task').addEventListener('click', function () { toggleTask(); });

$('btn-sticker').addEventListener('click', function () {
  var pop = $('sticker-pop');
  if (!pop.hidden) { pop.hidden = true; return; }
  pop.innerHTML = '';
  S.stickers.forEach(function (s) {
    var img = document.createElement('img');
    img.src = s.url;
    img.title = s.pack + '/' + s.id;
    img.addEventListener('click', function () {
      api('/api/send', { peer_ik: S.selected, text: '', sticker: [s.pack, s.id] }).then(function () {
        pushEvent({ kind: 'chat', dir: 'out', from: S.me.ik, name: S.me.name, ts: Date.now(), text: '', sticker: s });
        pop.hidden = true;
      }).catch(function (e) { toast(e.message, 'bad'); });
    });
    pop.appendChild(img);
  });
  pop.hidden = false;
});
document.addEventListener('click', function (ev) {
  if (!ev.target.closest('#sticker-pop') && ev.target.id !== 'btn-sticker') $('sticker-pop').hidden = true;
});

// ---------------------------------------------------------------- modals

function openModal(html) {
  $('modal').innerHTML = html;
  $('modal-back').hidden = false;
}
function closeModal() { $('modal-back').hidden = true; }
$('modal-back').addEventListener('click', function (ev) { if (ev.target === $('modal-back')) closeModal(); });

$('btn-new').addEventListener('click', function () {
  openModal(
    '<h3>New connection</h3>' +
    '<p class="muted">Paste the peer identity key (64 hex chars). The offer travels sealed inside a WireSpec envelope.</p>' +
    '<textarea id="nm-peer" placeholder="peer ik hex…" rows="2"></textarea>' +
    '<div class="perm-grid">' +
    ['chat', 'task', 'council', 'presence'].map(function (p) {
      return '<label><input type="checkbox" value="' + p + '"' + (p === 'chat' || p === 'task' ? ' checked' : '') + '>' + p + '</label>';
    }).join('') +
    '</div>' +
    '<div class="modal-actions"><button class="btn ghost" id="nm-cancel">cancel</button>' +
    '<button class="btn primary" id="nm-offer">send offer 🤝</button></div>'
  );
  $('nm-cancel').addEventListener('click', closeModal);
  $('nm-offer').addEventListener('click', function () {
    var peer = $('nm-peer').value.trim();
    if (!/^[0-9a-fA-F]{64}$/.test(peer)) { toast('peer ik must be 64 hex chars', 'bad'); return; }
    var perms = Array.prototype.slice.call(document.querySelectorAll('.perm-grid input:checked')).map(function (c) { return c.value; });
    api('/api/bond/offer', { peer_ik: peer.toLowerCase(), perms: perms }).then(function (r) {
      closeModal();
      toast('offer sent · safety ' + r.safety, 'good');
      refreshMe();
    }).catch(function (e) { toast(e.message, 'bad'); });
  });
});

function showSafety(b) {
  openModal(
    '<h3>🛡 Safety number</h3>' +
    '<p class="muted">Compare out-of-band with ' + esc(b.peer_name) + '. A match means no man-in-the-middle on the handshake.</p>' +
    '<div class="safety-box">' + esc(b.safety) + '</div>' +
    '<p class="muted">bond ' + esc(b.bond_id.slice(0, 16)) + ' · perms ' + esc(b.perms.join(', ')) + '</p>' +
    '<div class="modal-actions"><button class="btn ghost" id="sf-close">close</button></div>'
  );
  $('sf-close').addEventListener('click', closeModal);
}

$('me-safety').addEventListener('click', function () {
  openModal(
    '<h3>Your identity</h3>' +
    '<p class="muted">Private material never leaves this machine (identity.json is 0600).</p>' +
    '<div class="safety-box">' + esc(S.me.ik) + '</div>' +
    '<p class="muted">suite 0x' + ('0' + S.me.suite.toString(16)).slice(-2) + ' · ' + esc(S.me.name) + '</p>' +
    '<div class="modal-actions"><button class="btn ghost" id="id-close">close</button></div>'
  );
  $('id-close').addEventListener('click', closeModal);
});

boot();
