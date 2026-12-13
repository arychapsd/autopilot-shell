/* Autopilot mobile client: offline mirror + append-only outbox.
   Read-only for prospects, drafts and approvals. The only writes are the seven event types. */
(function () {
  'use strict';
  var D = window.AutosDB;
  var S = { prospects: [], channels: {}, drafts: [], touches: [], activity: [], outbox: [],
            conflicts: [], meta: {}, session: null, view: 'today', campaign: null,
            current: null, q: '', syncing: false };

  var $ = function (s) { return document.querySelector(s); };
  function esc(v) { return String(v == null ? '' : v).replace(/[&<>"']/g, function (c) {
    return { '&': '&amp;', '<': '&lt;', '>': '&gt;', '"': '&quot;', "'": '&#39;' }[c]; }); }
  function toast(msg, bad) {
    var t = $('#toast'); t.textContent = msg; t.className = 'toast' + (bad ? ' err' : '');
    t.hidden = false; clearTimeout(t._h); t._h = setTimeout(function () { t.hidden = true; }, 2600);
  }
  function fmt(s) { return s ? String(s).slice(0, 16).replace('T', ' ') : '—'; }
  function isOverdue(s) { return !!s && new Date(s) < new Date(); }

  /* ---------- credential wrapping (WebCrypto) ---------- */
  var PBKDF2_ITER = 310000;          /* raised from 120k; old blobs carry their own iter */
  var PBKDF2_ITER_LEGACY = 120000;
  function b64(buf) { return btoa(String.fromCharCode.apply(null, new Uint8Array(buf))); }
  function unb64(s) { return Uint8Array.from(atob(s), function (c) { return c.charCodeAt(0); }); }

  async function deriveKey(pass, salt, iter) {
    var base = await crypto.subtle.importKey('raw', new TextEncoder().encode(pass),
      'PBKDF2', false, ['deriveKey']);
    return crypto.subtle.deriveKey(
      { name: 'PBKDF2', salt: salt, iterations: iter, hash: 'SHA-256' },
      base, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }
  async function wrapToken(token, pass) {
    var salt = crypto.getRandomValues(new Uint8Array(16));
    var iv = crypto.getRandomValues(new Uint8Array(12));
    var key = await deriveKey(pass, salt, PBKDF2_ITER);
    var ct = await crypto.subtle.encrypt({ name: 'AES-GCM', iv: iv }, key,
      new TextEncoder().encode(token));
    return { v: 2, iter: PBKDF2_ITER, salt: b64(salt), iv: b64(iv), ct: b64(ct) };
  }
  async function unwrapToken(blob, pass) {
    /* blobs written by the 120k build carry iter=120000 and keep working unchanged */
    var key = await deriveKey(pass, unb64(blob.salt), blob.iter || PBKDF2_ITER_LEGACY);
    var pt = await crypto.subtle.decrypt({ name: 'AES-GCM', iv: unb64(blob.iv) }, key,
      unb64(blob.ct));
    return new TextDecoder().decode(pt);
  }

  /* ---------- http ---------- */
  function uuid() { return D.uuidv4(); }

  async function api(path, opts) {
    opts = opts || {};
    if (!S.session) throw new Error('locked');
    var headers = {
      'Authorization': 'Bearer ' + S.session.token,
      'X-Device-Id': S.session.device_id,
      'X-Timestamp': String(Math.floor(Date.now() / 1000)),
      'X-Nonce': uuid(),
      'Content-Type': 'application/json'
    };
    var r = await fetch(path, { method: opts.method || 'GET', headers: headers,
                                body: opts.body ? JSON.stringify(opts.body) : undefined,
                                cache: 'no-store' });
    var j = await r.json().catch(function () { return {}; });
    if (!r.ok) {
      var e = new Error(j.error || ('HTTP ' + r.status));
      e.status = r.status; throw e;
    }
    return j;
  }

  /* ---------- local storage ---------- */
  async function loadLocal() {
    S.prospects = await D.getAll('prospects');
    var chans = await D.getAll('channels');
    S.channels = {};
    chans.forEach(function (c) { (S.channels[c.prospect_id] = S.channels[c.prospect_id] || []).push(c); });
    S.drafts = await D.getAll('drafts');
    S.touches = await D.getAll('touches');
    S.activity = await D.getAll('activity');
    S.outbox = await D.getAll('outbox');
    S.conflicts = await D.getAll('conflicts');
    var m = await D.getAll('meta');
    S.meta = {}; m.forEach(function (r) { S.meta[r.key] = r.value; });
  }
  async function setMeta(k, v) { S.meta[k] = v; await D.put('meta', { key: k, value: v }); }

  /* ---------- sync ---------- */
  async function bootstrap() {
    var b = await api('/api/sync/bootstrap');
    await applySnapshot(b, 'http');
  }

  /* Replace the local mirror with a snapshot. Stores cleared: prospects, channels, drafts,
     touches, activity, conflicts. Never touched: outbox, meta.cred (a snapshot must not lose
     queued events or the paired credential). */
  async function applySnapshot(b, source) {
    var decision = decideSnapshotStatuses(
      b.prospects || [], S.prospects || [],
      S.outbox.filter(function (e) { return e.state !== 'done'; }));
    await D.clear('prospects'); await D.clear('channels'); await D.clear('drafts');
    await D.clear('touches'); await D.clear('activity'); await D.clear('conflicts');
    await D.putAll('prospects', (b.prospects || []).map(function (p) {
      var keep = decision.preserve[p.id];
      if (!keep) return p;                       /* PC value stands, any old flag drops away */
      return Object.assign({}, p, { status: keep.status, _optimistic: true,
                                    _optimistic_events: keep.events });
    }));
    await D.putAll('channels', (b.channels || []).map(function (c) {
      return Object.assign({}, c, { key: c.prospect_id + '|' + c.kind + '|' + c.value }); }));
    await D.putAll('drafts', b.drafts || []);
    await D.putAll('touches', b.touches || []);
    await D.putAll('activity', (b.activity || []).map(function (a) {
      return Object.assign({}, a, { uuid: a.uuid || ('pc-' + a.prospect_id + '-' + a.occurred_at) }); }));
    await D.putAll('conflicts', b.conflicts || []);
    await setMeta('cursor', b.seq);
    await setMeta('bootstrapped_at', new Date().toISOString());
    await setMeta('counts', b.counts);
    await setMeta('snapshot_source', source || 'http');
    await setMeta('needs_snapshot', false);
  }

  function applyChange(c) {
    var f = c.fields || {};
    if (c.entity === 'prospect') return D.put('prospects', Object.assign({ id: c.entity_id }, f,
      { id: f.prospect_id || c.entity_id }));
    if (c.entity === 'channel') {
      return D.put('channels', Object.assign({}, f, {
        key: (f.prospect_id || '') + '|' + (f.kind || '') + '|' + (f.value || '') }));
    }
    if (c.entity === 'draft') {
      var id = Number(String(c.entity_id).split(':')[1]);
      return D.put('drafts', Object.assign({ id: id }, f));
    }
    if (c.entity === 'touch') {
      var tid = Number(String(c.entity_id).split(':')[1]);
      return D.put('touches', Object.assign({ id: tid }, f));
    }
    if (c.entity === 'activity') {
      var aid = Number(String(c.entity_id).split(':')[1]);
      return D.put('activity', Object.assign({ id: aid }, f,
        { uuid: f.uuid || ('pc-' + aid) }));
    }
    return Promise.resolve();
  }

  async function pullAll() {
    var cursor = Number(S.meta.cursor || 0);
    for (var i = 0; i < 40; i++) {
      var p = await api('/api/sync/pull?since=' + cursor + '&limit=500');
      for (var k = 0; k < p.changes.length; k++) { await applyChange(p.changes[k]); }
      cursor = p.next_seq;
      await setMeta('cursor', cursor);
      if (!p.more) break;
    }
  }

  async function pushOutbox(force) {
    var queue = S.outbox.filter(function (e) {
      return e.state !== 'done' && (force || (e.attempts || 0) < 8);
    });
    if (!queue.length) return { pushed: 0 };
    var batch = queue.slice(0, 50).map(function (e) {
      return { event_uuid: e.event_uuid, type: e.type, prospect_id: e.prospect_id,
               payload: e.payload, hlc: e.hlc, base_seq: e.base_seq };
    });
    var res;
    try {
      res = await api('/api/sync/push', { method: 'POST', body: { events: batch } });
    } catch (e) {
      for (var i = 0; i < queue.length; i++) {
        queue[i].attempts = (queue[i].attempts || 0) + 1;
        queue[i].last_error = e.message;
        queue[i].state = 'error';
        await D.put('outbox', queue[i]);
      }
      throw e;
    }
    var byId = {};
    (res.results || []).forEach(function (r) { byId[r.event_uuid] = r; });
    for (var j = 0; j < queue.length; j++) {
      var ev = queue[j], r = byId[ev.event_uuid];
      if (!r) continue;
      if (r.status === 'applied' || r.status === 'duplicate') {
        ev.state = 'done'; ev.last_error = null;
        await D.del('outbox', ev.event_uuid);
        await clearOptimistic(ev.prospect_id);        /* acknowledged: stop showing it as pending */
      } else if (r.status === 'conflict') {
        ev.state = 'conflict'; ev.last_error = 'conflict ' + (r.conflict_id || '');
        await D.put('outbox', ev);
        await clearOptimistic(ev.prospect_id);        /* accepted with a conflict: PC has it */
      } else {
        ev.state = 'error'; ev.attempts = (ev.attempts || 0) + 1;
        ev.last_error = r.error || r.status;
        await D.put('outbox', ev);
        if (r.status === 'rejected') await clearOptimistic(ev.prospect_id);
      }
    }
    return { pushed: batch.length, results: res.results };
  }

  async function syncNow(silent, force) {
    if (!S.session) { toast('locked', true); return; }
    if (S.syncing) return;
    S.syncing = true; renderStatus();
    try {
      if (!S.meta.cursor) { await bootstrap(); }
      await pushOutbox(force);
      await pullAll();
      S.conflicts = await D.getAll('conflicts');
      await setMeta('last_sync', new Date().toISOString());
      await loadLocal();
      if (!silent) toast('synced');
    } catch (e) {
      if (e.status === 401 || e.status === 403) { lock('Session rejected: ' + e.message); }
      else { toast('sync failed: ' + e.message, true); }
    } finally {
      S.syncing = false; renderAll();
    }
  }

  /* Static hosting (GitHub Pages, Cloudflare Pages) has no /api or /pair endpoints. Anything that
     talks to the sync server must disappear there, while the package workflow stays available.
     Loopback, RFC1918 and .local hosts are treated as "there is a server behind this page". */
  function isStaticHost(hostname) {
    var h = String(hostname === undefined ? (typeof location !== 'undefined' ? location.hostname : '')
                                          : hostname).toLowerCase();
    if (h === 'localhost' || h === '127.0.0.1' || h === '::1' || h === '[::1]' || h === '') return false;
    if (/^10\./.test(h) || /^192\.168\./.test(h) || /^172\.(1[6-9]|2[0-9]|3[01])\./.test(h)) return false;
    if (/\.(local|localhost)$/.test(h)) return false;
    return true;
  }
  var STATIC = isStaticHost();

  /* ---------- .apkg packages (KDE Connect store-and-forward path) ---------- */

  function PKG() {
    if (!window.AutopilotApkg) throw new Error('package module not loaded');
    if (!window.crypto || !window.crypto.subtle) {
      throw new Error('this page must be served over HTTPS: the browser exposes no crypto here');
    }
    return window.AutopilotApkg;
  }

  function pkgSecret() {
    var el = $('#pkg-secret');
    var v = el ? el.value.trim() : '';
    if (v.length < 16) throw new Error('package secret must be at least 16 characters');
    S.pkgSecret = v;                       /* memory only; cleared by lock() */
    return v;
  }

  /* First 6 hex of SHA-256(secret). Enough to compare with the PC without revealing anything. */
  async function secretFingerprint(secret) {
    if (!secret || secret.trim().length === 0) return '';
    var buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(secret.trim()));
    var b = new Uint8Array(buf).slice(0, 3);
    return Array.prototype.map.call(b, function (x) {
      return ('0' + x.toString(16)).slice(-2);
    }).join('');
  }

  /* Snapshot import replaces the prospect mirror, which would quietly undo an optimistic status
     the phone set from an event that has not reached the PC yet. This decides, without touching
     anything, which statuses may be kept:
       - only prospects with a pending, unacknowledged outbox event are candidates
       - only when the PC's own status is still a pre-action baseline; anything else means the PC
         has moved on and its value wins
     Acked events are gone from the outbox, so they never appear here. */
  var BASELINE_STATUS = { 'new': 1, 'draft_ready': 1, 'approved': 1 };

  function decideSnapshotStatuses(snapshotProspects, localProspects, pendingEvents) {
    var byId = {};
    (localProspects || []).forEach(function (p) { byId[p.id] = p; });
    var pendingFor = {};
    (pendingEvents || []).forEach(function (e) {
      if (!e || !e.prospect_id) return;
      (pendingFor[e.prospect_id] = pendingFor[e.prospect_id] || []).push(e.event_uuid);
    });
    var preserve = {}, cleared = [];
    (snapshotProspects || []).forEach(function (p) {
      var uuids = pendingFor[p.id];
      var local = byId[p.id];
      if (!uuids || !local || !local._optimistic) return;      /* nothing to carry over */
      if (!BASELINE_STATUS[p.status]) { cleared.push(p.id); return; }  /* PC is newer: PC wins */
      preserve[p.id] = { status: local.status, events: uuids.slice() };
    });
    return { preserve: preserve, cleared: cleared };
  }

  /* Decide whether a bootstrap package may enrol this phone. Pure: takes the parsed package pieces
     and the existing credential, returns a verdict, touches nothing. */
  function validateEnrollment(header, body, existingCred) {
    var id = body && body.identity;
    if (!header || header.kind !== 'bootstrap') return { ok: false, reason: 'not a bootstrap package' };
    if (!id || !id.device_id || !id.token) return { ok: false, reason: 'package carries no device identity' };
    if (id.device_id !== body.device_id) return { ok: false, reason: 'identity does not match the package device' };
    if (String(id.token).length < 20) return { ok: false, reason: 'identity token looks malformed' };
    if (existingCred && existingCred.device_id && existingCred.device_id !== id.device_id) {
      return { ok: false, reason: 'this phone is enrolled to a different device; transfer the credential first' };
    }
    if (existingCred && existingCred.device_id === id.device_id) return { ok: true, already: true };
    return { ok: true, already: false };
  }

  function stripOptimistic(p) {
    if (!p || !p._optimistic) return false;
    p._optimistic = false;
    delete p._optimistic_events;
    return true;
  }

  async function clearOptimistic(pid) {
    if (!pid) return;
    var p = (S.prospects || []).filter(function (x) { return x.id === pid; })[0];
    if (!stripOptimistic(p)) return;
    await D.put('prospects', p);
  }
  /* PC change_log rows are an audit log, not a state stream: an "insert" row carries the values
     that existed at insert time, so replaying it onto a newer mirror would silently revert a
     status the phone has since recorded. Rule: "update" rows merge; "insert" rows are never
     applied, they only mark the record stale and ask for a fresh snapshot. */
  var CHANGE_STORE = { prospect: 'prospects', draft: 'drafts' };

  function changeId(entityId) {
    var s = String(entityId || '');
    return s.indexOf(':') >= 0 ? s.slice(s.indexOf(':') + 1) : s;
  }

  async function applyChanges(header, body) {
    var db = await D.open();
    var patches = new Map();
    var staleIds = [];
    var ignored = 0;
    (body.items || []).forEach(function (row) {
      var store = CHANGE_STORE[row.entity];
      var id = changeId(row.entity_id);
      if (!store || !id || !row.fields) { ignored++; return; }
      if (row.op === 'update') {
        var k = store + '|' + id;
        patches.set(k, Object.assign(patches.get(k) || {}, row.fields));
      } else {
        ignored++;
        if (store === 'prospects') staleIds.push(id);
      }
    });
    var cursor = Math.max(Number(S.meta.cursor || 0), Number(header.seq_to || 0));
    var res = await new Promise(function (resolve, reject) {
      var tx = db.transaction(['prospects', 'drafts', 'meta'], 'readwrite');
      var meta = tx.objectStore('meta');
      var probe = meta.get('apkg:' + header.package_id);
      probe.onsuccess = function () {
        if (probe.result) return;                       /* replay: apply nothing */
        patches.forEach(function (fields, k) {
          var storeName = k.split('|')[0];
          var id = k.slice(k.indexOf('|') + 1);
          var st = tx.objectStore(storeName);
          var g = st.get(id);
          g.onsuccess = function () {
            var cur = g.result;
            if (!cur) return;                           /* never invent a record */
            st.put(Object.assign({}, cur, fields));
          };
        });
        var pst = tx.objectStore('prospects');
        staleIds.forEach(function (id) {
          var g2 = pst.get(id);
          g2.onsuccess = function () {
            var cur = g2.result;
            if (cur) pst.put(Object.assign({}, cur, { _stale: true }));
          };
        });
        meta.put({ key: 'apkg:' + header.package_id, value: new Date().toISOString() });
        meta.put({ key: 'cursor', value: cursor });
        meta.put({ key: 'last_package', value: new Date().toISOString() });
        if (ignored) meta.put({ key: 'needs_snapshot', value: true });
      };
      tx.oncomplete = function () {
        resolve({ already: !!probe.result, applied: patches.size, ignored: ignored });
      };
      tx.onerror = function () { reject(tx.error || new Error('import failed')); };
      tx.onabort = function () { reject(tx.error || new Error('import aborted')); };
    });
    if (res.already) return { status: 'already imported' };
    await loadLocal();
    return { status: 'applied ' + res.applied + ', ' + res.ignored + ' advisory' };
  }

  async function importPackageFile(file) {
    try {
      var secret = pkgSecret();
      var bytes = new Uint8Array(await file.arrayBuffer());
      var out = await PKG().parsePackage(bytes, secret);
      var kind = out.header.kind;

      if (kind === 'events') {
        toast('events packages are imported on the PC', true); return;
      }
      var seen = await D.getOne('meta', 'apkg:' + out.header.package_id);
      if (seen) { toast('already imported'); return; }

      if (out.body.identity) {
        var verdict = validateEnrollment(out.header, out.body, S.meta.cred);
        if (!verdict.ok) throw new Error(verdict.reason);
        /* verdict.already means it is the same device: apply the snapshot, ignore the identity */
      }

      if (kind === 'bootstrap') {
        var snap = (out.body.items || [])[0];
        if (!snap || !snap.prospects) throw new Error('snapshot payload missing');
        await applySnapshot(snap, 'package');
        await setMeta('apkg:' + out.header.package_id, new Date().toISOString());
        toast('snapshot: ' + snap.prospects.length + ' prospects, ' + snap.drafts.length + ' drafts');
      } else if (kind === 'changes') {
        toast('changes: ' + (await applyChanges(out.header, out.body)).status);
      } else {
        throw new Error('unsupported package kind ' + kind);
      }
      await loadLocal();
      renderAll();
    } catch (e) {
      toast('import failed: ' + e.message, true);
    }
  }

  function stamp() {
    return new Date().toISOString().replace(/[-:]/g, '').replace(/\..+/, '');
  }

  function downloadBytes(bytes, name) {
    var url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }));
    var a = document.createElement('a');
    a.href = url; a.download = name;
    document.body.appendChild(a); a.click(); a.remove();
    setTimeout(function () { URL.revokeObjectURL(url); }, 5000);
  }

  /* Export pending events as a package. They are marked "exported", never "done": only a
     confirmed PC push or import may retire them, so a file that never arrives loses nothing. */
  async function exportOutbox() {
    try {
      if (!S.session) throw new Error('unlock first');
      var secret = pkgSecret();
      var rows = S.outbox.filter(function (e) { return e.state !== 'done'; });
      if (!rows.length) { toast('nothing to export'); return; }
      var items = rows.map(function (e) {
        return { event_uuid: e.event_uuid, type: e.type, prospect_id: e.prospect_id,
                 payload: e.payload, hlc: e.hlc, base_seq: e.base_seq || 0 };
      });
      var top = items.reduce(function (m, i) { return Math.max(m, i.base_seq || 0); }, 0);
      var built = await PKG().buildPackage(items, 'events', S.meta.cred.device_id, 0, top, secret,
        { auth: { device_id: S.meta.cred.device_id, token: S.session.token } });
      downloadBytes(built.blob, 'autopilot-events-' + stamp() + '.apkg');
      for (var i = 0; i < rows.length; i++) {
        rows[i].state = 'exported';
        rows[i].exported_at = new Date().toISOString();
        await D.put('outbox', rows[i]);
      }
      await setMeta('last_export', new Date().toISOString());
      toast('exported ' + items.length + ' event(s)');
      renderAll();
    } catch (e) {
      toast('export failed: ' + e.message, true);
    }
  }

  /* ---------- actions ---------- */
  async function record(type, payload) {
    if (!S.current) return;
    var ev = D.makeEvent(type, S.current.id, payload, Number(S.meta.cursor || 0));
    ev.attempts = 0; ev.last_error = null;
    S.outbox.push(ev);
    await D.put('outbox', ev);
    if (type === 'contacted' || type === 'call_outcome') { S.current.status = 'sent'; }
    if (type === 'interest' && payload.status) { S.current.status = payload.status; }
    if (type === 'opt_out') { S.current.status = 'opted_out'; }
    await D.put('prospects', S.current);
    toast('saved offline');
    renderAll();
    if (S.session) syncNow(true);
  }

  /* ---------- gate ---------- */
  function gate(mode) {
    var g = $('#gate'); g.hidden = false;
    var t = $('#gate-title'), sub = $('#gate-sub'), f = $('#gate-fields'), err = $('#gate-error');
    err.textContent = ''; f.innerHTML = '';
    if (mode === 'setup') {
      if (STATIC) { gateEnroll(); return; }
      $('#gate-submit').hidden = false;
      t.textContent = 'Pair this phone';
      sub.textContent = 'Ask the PC for a pairing code, then choose a passcode that encrypts the device token on this phone.';
      f.innerHTML =
        '<label>Pairing code</label><input id="g-code" autocomplete="off" placeholder="ABC1-DEF2-3456">' +
        '<label>Passphrase (8+ characters, letters and numbers)</label>' +
        '<input id="g-pass" type="password" autocomplete="new-password">' +
        '<label>Confirm passphrase</label>' +
        '<input id="g-pass2" type="password" autocomplete="new-password">' +
        '<p class="muted small" style="margin-top:8px">This passphrase encrypts the device token on ' +
        'this phone. A short phrase is far stronger than a 6 digit pin; there is no recovery, ' +
        'only re-pairing.</p>' +
        '<p class="muted small" style="margin-top:12px"><button class="btn" id="g-enrol">' +
        'no server? enrol from package instead</button></p>';
      $('#gate-submit').textContent = 'Pair';
      $('#gate-submit').onclick = doPair;
      $('#gate-submit').dataset.mode = 'setup';
      var enrolBtn = $('#g-enrol');
      if (enrolBtn) enrolBtn.onclick = function () { gateEnroll(); };
    } else {
      $('#gate-submit').hidden = false;
      t.textContent = 'Locked';
      sub.textContent = 'Enter your passcode to unlock sync on this phone.';
      f.innerHTML = '<label>Passcode</label><input id="g-pass" type="password" inputmode="numeric">';
      $('#gate-submit').textContent = 'Unlock';
      $('#gate-submit').onclick = doUnlock;
      $('#gate-submit').dataset.mode = 'unlock';
    }
  }

  /* ---------- offline enrolment ---------- */

  function gateEnroll() {
    var t = $('#gate-title'), sub = $('#gate-sub'), f = $('#gate-fields'), err = $('#gate-error');
    err.textContent = ''; f.innerHTML = '';
    t.textContent = 'Enrol from package';
    sub.textContent = 'Pick the .apkg the PC exported for this phone, then choose a passphrase. ' +
      'Nothing here touches the network.';
    f.innerHTML =
      '<label>Enrolment package (.apkg)</label>' +
      '<input id="g-file" type="file" accept=".apkg,application/octet-stream">' +
      '<label>Package secret</label><input id="g-sec" type="password" autocomplete="off">' +
      '<div class="muted small" id="g-fp"></div>' +
      '<label>Passphrase (8+ characters)</label>' +
      '<input id="g-pass" type="password" autocomplete="new-password">' +
      '<label>Confirm passphrase</label>' +
      '<input id="g-pass2" type="password" autocomplete="new-password">' +
      '<p class="muted small" style="margin-top:8px">The passphrase encrypts the device credential on ' +
      'this phone. There is no recovery: if it is lost you enrol again with a fresh package.</p>';
    var submit = $('#gate-submit');
    submit.hidden = false;
    submit.textContent = 'Enrol';
    submit.onclick = doEnroll;
    submit.dataset.mode = 'setup';
    var sec = $('#g-sec');
    if (sec) {
      sec.oninput = function () {
        secretFingerprint(sec.value).then(function (x) {
          var fp = $('#g-fp');
          if (fp) fp.textContent = x ? 'secret fingerprint ' + x : '';
        }).catch(function () {});
      };
    }
    if (!STATIC) {
      var back = document.createElement('p');
      back.className = 'muted small';
      back.style.marginTop = '12px';
      back.innerHTML = '<button class="btn" id="g-pair-instead">pair with a code instead</button>';
      f.appendChild(back);
      var pb = $('#g-pair-instead');
      if (pb) pb.onclick = function () { gate('setup'); };
    }
  }

  async function doEnroll() {
    var err = $('#gate-error');
    err.textContent = '';
    try {
      var fileEl = $('#g-file');
      var file = fileEl && fileEl.files && fileEl.files[0];
      if (!file) throw new Error('choose the enrolment package first');
      var secEl = $('#g-sec');
      var secret = secEl ? secEl.value.trim() : '';
      if (secret.length < 16) throw new Error('package secret must be at least 16 characters');
      var p1 = $('#g-pass').value, p2 = $('#g-pass2').value;
      if (p1.length < 8) throw new Error('passphrase must be at least 8 characters');
      if (p1 !== p2) throw new Error('passphrases do not match');

      var out = await PKG().parsePackage(new Uint8Array(await file.arrayBuffer()), secret);
      var verdict = validateEnrollment(out.header, out.body, S.meta.cred);
      if (!verdict.ok) throw new Error(verdict.reason);
      if (verdict.already) throw new Error('this phone is already enrolled; import it as a snapshot instead');

      var snap = (out.body.items || [])[0];
      if (!snap) throw new Error('package carries no snapshot');
      await applySnapshot(snap, 'enrolment');

      var blob = await wrapToken(out.body.identity.token, p1);
      await setMeta('cred', { device_id: out.body.identity.device_id, blob: blob });
      await setMeta('apkg:' + out.header.package_id, new Date().toISOString());
      await setMeta('enrolled_at', new Date().toISOString());
      await setMeta('last_package', new Date().toISOString());
      await loadLocal();
      lock('enrolled. unlock with your passphrase.');
    } catch (e) {
      err.textContent = e.message;
    }
  }

  async function doPair() {
    var code = $('#g-code').value.trim(), p1 = $('#g-pass').value, p2 = $('#g-pass2').value;
    if (p1.length < 8) return ($('#gate-error').textContent = 'passphrase must be at least 8 characters');
    if (p1 !== p2) return ($('#gate-error').textContent = 'passphrases do not match');
    try {
      var r = await fetch('/pair/claim', { method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ code: code, device_name: 'Pixel 8a', platform: 'android' }) });
      var j = await r.json();
      if (!r.ok || !j.ok) throw new Error(j.error || 'pairing failed');
      var blob = await wrapToken(j.token, p1);
      await setMeta('cred', { device_id: j.device_id, blob: blob });
      S.session = { device_id: j.device_id, token: j.token };
      $('#gate').hidden = true;
      await syncNow(true);
      toast('paired');
    } catch (e) { $('#gate-error').textContent = e.message; }
  }

  async function doUnlock() {
    var pass = $('#g-pass').value;
    try {
      var cred = S.meta.cred;
      var token = await unwrapToken(cred.blob, pass);
      /* transparent upgrade: a blob written by the 120k build is re-wrapped at 310k on first
         successful unlock, so existing paired devices keep working and get the stronger KDF */
      if ((cred.blob.iter || PBKDF2_ITER_LEGACY) < PBKDF2_ITER) {
        try {
          var upgraded = await wrapToken(token, pass);
          await setMeta('cred', { device_id: cred.device_id, blob: upgraded });
        } catch (e) { /* keep the old blob; unlocking already succeeded */ }
      }
      S.session = { device_id: cred.device_id, token: token };
      $('#gate').hidden = true;
      renderAll();
      if (!S.meta.cursor) await syncNow(true);
    } catch (e) { $('#gate-error').textContent = 'wrong passphrase'; }
  }

  function lock(reason) {
    S.session = null;
    S.pkgSecret = null;
    var s = $('#pkg-secret'); if (s) s.value = '';   /* secret never survives a lock */
    renderAll();
    gate('unlock');
    if (reason) $('#gate-error').textContent = reason;
  }

  /* ---------- render ---------- */
  function statusOf(p) {
    if (p.status === 'sent') return 'sent';
    if (p.status === 'approved') return 'approved';
    if (p.status === 'interested') return 'interested';
    if (['opted_out', 'not_interested', 'lost'].indexOf(p.status) >= 0) return 'bad';
    return '';
  }

  function renderStatus() {
    var pending = S.outbox.filter(function (e) { return e.state !== 'done'; }).length;
    $('#pending-chip').textContent = pending + ' pending';
    var sb = $('#sync-btn');
    if (sb && STATIC) sb.hidden = true;          /* no server to sync with on static hosting */
    var dot = $('#dot');
    dot.className = 'dot ' + (S.session ? (pending ? 'off' : 'ok') : 'bad');
    var last = S.meta.last_sync ? fmt(S.meta.last_sync) : 'never';
    $('#subline').textContent = (S.session ? 'unlocked' : 'locked') + ' · last sync ' + last +
      (S.conflicts.length ? ' · ' + S.conflicts.length + ' conflict(s)' : '');
  }

  function renderAll() {
    renderStatus();
    renderToday(); renderCampaigns(); renderList(); renderProspect(); renderActivity();
    renderSyncPanel();
  }

  function renderToday() {
    var due = S.prospects.filter(function (p) { return p.next_action && isOverdue(p.next_action); })
      .sort(function (a, b) { return String(a.next_action).localeCompare(String(b.next_action)); })
      .slice(0, 8);
    $('#today-due').innerHTML = due.length ? due.map(function (p) {
      return '<button class="row" data-open="' + esc(p.id) + '">' +
        '<span><span class="nm">' + esc(p.name) + '</span><div class="meta">' +
        esc(p.campaign) + ' · due ' + fmt(p.next_action) + '</div></span>' +
        '<span class="badge">' + esc(p.status) + '</span></button>';
    }).join('') : '<p class="muted small">nothing overdue</p>';

    var feed = S.activity.slice().sort(function (a, b) {
      return String(b.occurred_at).localeCompare(String(a.occurred_at)); }).slice(0, 6);
    $('#today-feed').innerHTML = feed.length ? feed.map(function (a) {
      var p = S.prospects.filter(function (x) { return x.id === a.prospect_id; })[0];
      return '<div class="item"><span class="who">' + esc(p ? p.name : a.prospect_id) + '</span>' +
        '<div class="meta2">' + esc(a.kind) + (a.outcome ? ' · ' + esc(a.outcome) : '') +
        ' · ' + fmt(a.occurred_at) + '</div></div>';
    }).join('') : '<p class="muted small">no activity yet</p>';
  }

  function renderCampaigns() {
    $('#count-apparel').textContent = S.prospects.filter(function (p) { return p.campaign === 'apparel'; }).length + ' prospects';
    $('#count-ulwe').textContent = S.prospects.filter(function (p) { return p.campaign === 'ulwe'; }).length + ' prospects';
  }

  function renderList() {
    if (S.view !== 'list' || !S.campaign) return;
    var rows = S.prospects.filter(function (p) {
      return p.campaign === S.campaign && D.matches(p, S.q) &&
        (!$('#f-status').value || p.status === $('#f-status').value);
    }).slice(0, 400);
    $('#rows').innerHTML = rows.map(function (p) {
      return '<button class="row" data-open="' + esc(p.id) + '">' +
        '<span><span class="nm">' + esc(p.name) + '</span>' +
        '<div class="meta">' + esc(p.country || p.region || '') +
        (p.fit != null ? ' · fit ' + p.fit : '') + '</div></span>' +
        '<span class="badge ' + statusOf(p) + '">' + esc(p.status) + '</span>' +
        (p._optimistic ? '<span class="badge" title="waiting for PC">waiting</span>' : '') + '</button>';
    }).join('') || '<p class="muted small">no matches</p>';
    var sel = $('#f-status');
    if (!sel.dataset.filled) {
      var st = {}; S.prospects.forEach(function (p) { st[p.status] = 1; });
      sel.innerHTML = '<option value="">all statuses</option>' +
        Object.keys(st).map(function (s) { return '<option>' + esc(s) + '</option>'; }).join('');
      sel.dataset.filled = '1';
    }
  }

  function renderProspect() {
    if (S.view !== 'prospect' || !S.current) return;
    var p = S.current;
    var chans = S.channels[p.id] || [];
    var drafts = S.drafts.filter(function (d) { return d.prospect_id === p.id; });
    var acts = S.activity.filter(function (a) { return a.prospect_id === p.id; });

    var links = chans.map(function (c) {
      if (c.kind === 'email') return '<button class="btn" data-copy="' + esc(c.value) + '">copy email</button>' +
        '<a class="btn" href="https://mail.google.com/mail/?view=cm&fs=1&to=' + encodeURIComponent(c.value) + '">gmail</a>';
      if (c.kind === 'phone') return '<a class="btn" href="tel:' + esc(c.e164 || c.value) + '">call</a>' +
        '<button class="btn" data-copy="' + esc(c.value) + '">copy number</button>';
      if (c.kind === 'instagram') return '<a class="btn" href="' + esc(c.value) + '" target="_blank" rel="noopener">instagram</a>';
      if (c.kind === 'website_form' || c.kind === 'contact_page') return '<a class="btn" href="' + esc(c.value) + '" target="_blank" rel="noopener">site</a>';
      return '';
    }).join('');

    var draftHtml = drafts.map(function (d) {
      var label = d.kind === 'email' ? 'Email' : 'Instagram DM';
      var mail = '';
      if (d.kind === 'email') {
        var addr = (chans.filter(function (c) { return c.kind === 'email'; })[0] || {}).value || '';
        if (addr) {
          mail = '<a class="btn primary" href="https://mail.google.com/mail/?view=cm&fs=1&to=' +
            encodeURIComponent(addr) + '&su=' + encodeURIComponent(d.subject || '') + '">open in gmail</a>';
        }
      } else {
        var ig = (chans.filter(function (c) { return c.kind === 'instagram'; })[0] || {}).value || '';
        if (ig) mail = '<a class="btn primary" href="' + esc(ig) + '" target="_blank" rel="noopener">open profile</a>';
      }
      return '<div class="draft"><header><span>' + label +
        (d.approval_state ? ' · <b>' + esc(d.approval_state) + '</b>' : '') + '</span>' +
        '<span class="pill">read only</span></header>' +
        '<pre>' + esc(d.body) + '</pre>' +
        '<footer><button class="btn" data-copy="' + esc(d.body) + '">copy draft</button>' + mail + '</footer></div>';
    }).join('');

    var status = '<div class="card"><h3>' + esc(p.name) + '</h3>' +
      '<div class="meta2 muted">' + esc(p.campaign) + (p.country ? ' · ' + esc(p.country) : '') +
      (p.fit != null ? ' · fit ' + esc(p.fit) : '') + '</div>' +
      '<div class="kv"><span class="k">status</span><span>' + esc(p.status) +
        (p._optimistic ? ' · waiting for PC' : '') + '</span></div>' +
      '<div class="kv"><span class="k">follow up</span><span>' + fmt(p.next_action) + '</span></div>' +
      '<div class="kv"><span class="k">last touch</span><span>' + fmt(p.last_touch) + '</span></div>' +
      (p.fit_reason ? '<div class="kv"><span class="k">why</span><span>' + esc(p.fit_reason) + '</span></div>' : '') +
      '<div class="actions">' + links + '</div></div>';

    var actionButtons =
      '<div class="card"><h3>Record</h3><div class="actions">' +
      '<button class="btn ok" data-act="contacted">contacted</button>' +
      (p.campaign === 'ulwe' ? '<button class="btn" data-act="call">call outcome</button>' : '') +
      '<button class="btn" data-act="reply">reply</button>' +
      '<button class="btn" data-act="interest">interested</button>' +
      '<button class="btn" data-act="not_interested">not interested</button>' +
      '<button class="btn" data-act="followup">follow-up</button>' +
      '<button class="btn" data-act="note">note</button>' +
      '<button class="btn bad" data-act="optout">opt out</button>' +
      '</div></div>';

    var hist = acts.slice(0, 12).map(function (a) {
      return '<div class="kv"><span class="k">' + fmt(a.occurred_at) + '</span><span>' +
        esc(a.kind) + (a.outcome ? ' · ' + esc(a.outcome) : '') +
        (a.notes ? ' · ' + esc(a.notes) : '') + '</span></div>';
    }).join('') || '<p class="muted small">no history</p>';

    $('#prospect-detail').innerHTML = status + draftHtml + actionButtons +
      '<div class="card"><h3>History</h3>' + hist + '</div>';
  }

  function renderActivity() {
    var q = ($('#q-activity') && $('#q-activity').value || '').toLowerCase();
    var list = S.activity.slice().sort(function (a, b) {
      return String(b.occurred_at).localeCompare(String(a.occurred_at)); }).slice(0, 300)
      .filter(function (a) {
        var p = S.prospects.filter(function (x) { return x.id === a.prospect_id; })[0];
        return !q || ((p ? p.name : '') + a.kind + (a.notes || '')).toLowerCase().indexOf(q) >= 0;
      });
    $('#activity-list').innerHTML = list.map(function (a) {
      var p = S.prospects.filter(function (x) { return x.id === a.prospect_id; })[0];
      return '<div class="item"><span class="who">' + esc(p ? p.name : a.prospect_id) + '</span>' +
        '<div class="meta2">' + esc(a.kind) + (a.outcome ? ' · ' + esc(a.outcome) : '') +
        (a.notes ? ' · ' + esc(a.notes) : '') + ' · ' + fmt(a.occurred_at) + '</div></div>';
    }).join('') || '<p class="muted small">nothing yet</p>';
  }

  function renderSyncPanel() {
    var pending = S.outbox.filter(function (e) { return e.state !== 'done'; });
    var keepSecret = ($('#pkg-secret') || {}).value || '';
    var counts = S.meta.counts || {};
    var persist = S.meta.persisted === true ? 'granted' : (S.meta.persisted === false ? 'not granted' : 'unknown');
    var ob = pending.slice(0, 20).map(function (e) {
      return '<div class="outbox-item"><span>' + esc(e.type) + ' · ' +
        esc((S.prospects.filter(function (p) { return p.id === e.prospect_id; })[0] || {}).name || e.prospect_id) +
        '</span><span class="pill' + (e.state === 'error' ? ' bad' : (e.state === 'conflict' ? ' warn' : '')) +
        '">' + esc(e.state) + (e.attempts ? ' ' + e.attempts : '') + '</span></div>';
    }).join('') || '<p class="muted small">outbox empty</p>';

    var conf = S.conflicts.map(function (c) {
      return '<div class="outbox-item"><span>' + esc(c.kind) + ' · ' + esc(c.field) +
        '<div class="meta2 muted">phone ' + esc(c.device_value) + ' / pc ' + esc(c.pc_value) + '</div></span>' +
        '<span class="pill warn">resolve on PC</span></div>';
    }).join('') || '<p class="muted small">no conflicts</p>';

    $('#sync-panel').innerHTML =
      '<div class="card"><h3>Device</h3>' +
      '<div class="kv"><span class="k">device id</span><span>' + esc((S.meta.cred || {}).device_id || '—') + '</span></div>' +
      '<div class="kv"><span class="k">cursor</span><span>' + esc(S.meta.cursor || 0) + '</span></div>' +
      (STATIC ? '<div class="kv"><span class="k">transport</span><span>package (.apkg)</span></div>'
              : '<div class="kv"><span class="k">last sync</span><span>' + fmt(S.meta.last_sync) + '</span></div>') +
      '<div class="kv"><span class="k">bootstrap</span><span>' + fmt(S.meta.bootstrapped_at) + '</span></div>' +
      '<div class="kv"><span class="k">storage</span><span>' + esc(persist) + '</span></div>' +
      '<div class="kv"><span class="k">cached</span><span>' + (counts.prospects || 0) + ' prospects · ' +
      (counts.drafts || 0) + ' drafts</span></div>' +
      '<div class="actions">' +
      (STATIC ? '' : '<button class="btn primary" id="p-sync">sync now</button>' +
                    '<button class="btn" id="p-retry">retry all</button>') +
      '<button class="btn" id="p-lock">lock</button>' +
      '<button class="btn" id="p-persist">request storage</button></div></div>' +
      '<div class="card"><h3>Packages · KDE Connect</h3>' +
      '<label class="muted small">package secret (16+ chars, memory only, never stored)</label>' +
      '<input id="pkg-secret" type="password" autocomplete="off" placeholder="shared package secret">' +
      '<div class="muted small" id="pkg-fp"></div>' +
      '<div class="actions"><button class="btn primary" id="p-import">import package</button>' +
      '<button class="btn" id="p-export">export events</button></div>' +
      '<input id="pkg-file" type="file" accept=".apkg,application/octet-stream" hidden>' +
      '<div class="kv"><span class="k">last package</span><span>' + fmt(S.meta.last_package) + '</span></div>' +
      '<div class="kv"><span class="k">last export</span><span>' + fmt(S.meta.last_export) + '</span></div>' +
      '<div class="kv"><span class="k">snapshot</span><span>' + esc(S.meta.snapshot_source || '—') + '</span></div>' +
      (S.meta.needs_snapshot ? '<p class="muted small">PC has changes this phone cannot merge. ' +
        'Import a fresh snapshot package.</p>' : '') +
      '<p class="muted small">Snapshot and changes packages come from the PC. Exported events open ' +
      'on the PC with sync_package.py import. Exporting never marks events as done.</p></div>' +
      '<div class="card"><h3>Outbox · ' + pending.length + '</h3>' + ob + '</div>' +
      '<div class="card"><h3>Conflicts · ' + S.conflicts.length + '</h3>' + conf +
      '<p class="muted small">Conflicts are resolved on the PC. The phone never overwrites master data.</p></div>';

    var secretEl = $('#pkg-secret');
    if (secretEl) {
      if (keepSecret) secretEl.value = keepSecret;
      var fpEl = $('#pkg-fp');
      var showFp = function () {
        secretFingerprint(secretEl.value).then(function (f) {
          if (fpEl) fpEl.textContent = f ? 'secret fingerprint ' + f : '';
        });
      };
      secretEl.oninput = showFp;
      showFp();
    }
    var fileEl = $('#pkg-file');
    if (fileEl) fileEl.onchange = function () {
      var f = fileEl.files && fileEl.files[0];
      if (f) importPackageFile(f);
      fileEl.value = '';
    };
  }

  /* ---------- navigation ---------- */
  function show(view) {
    S.view = view;
    ['today', 'campaigns', 'list', 'prospect', 'activity', 'sync'].forEach(function (v) {
      var el = document.getElementById('view-' + v);
      if (el) el.hidden = (v !== view);
    });
    document.querySelectorAll('.tab').forEach(function (b) {
      b.classList.toggle('active', b.dataset.view === view ||
        (view === 'list' || view === 'prospect') && b.dataset.view === 'campaigns');
    });
    renderAll();
  }

  document.addEventListener('click', function (e) {
    var t = e.target;
    if (t.dataset && t.dataset.view) { show(t.dataset.view); return; }
    if (t.dataset && t.dataset.camp) { S.campaign = t.dataset.camp; S.q = ''; show('list'); return; }
    if (t.id === 'back-to-campaigns') { show('campaigns'); return; }
    if (t.id === 'back-to-list') { show('list'); return; }
    if (t.id === 'sync-btn' || t.id === 'p-sync') { syncNow(); return; }
    if (t.id === 'p-retry') {
      Promise.all(S.outbox.filter(function (e) { return e.state !== 'done'; }).map(function (e) {
        e.attempts = 0; e.state = 'queued'; e.last_error = null; return D.put('outbox', e);
      })).then(function () { toast('retrying all queued events'); syncNow(false, true); });
      return;
    }
    if (t.id === 'p-lock') { lock(); return; }
    if (t.id === 'p-import') {
      var fi = $('#pkg-file');
      if (fi) fi.click(); else toast('open the sync tab first', true);
      return;
    }
    if (t.id === 'p-export') { exportOutbox(); return; }
    if (t.id === 'p-persist') {
      if (navigator.storage && navigator.storage.persist) {
        navigator.storage.persist().then(function (ok) { setMeta('persisted', !!ok); renderAll();
          toast(ok ? 'storage persisted' : 'storage not granted', !ok); });
      }
      return;
    }
    if (t.dataset && t.dataset.open) {
      S.current = S.prospects.filter(function (p) { return p.id === t.dataset.open; })[0];
      show('prospect'); return;
    }
    if (t.dataset && t.dataset.copy) {
      var txt = t.dataset.copy;
      if (navigator.clipboard) navigator.clipboard.writeText(txt).then(function () { toast('copied'); });
      else toast('copy not available', true);
      return;
    }
    if (t.dataset && t.dataset.act) { doAction(t.dataset.act); return; }
  });

  document.addEventListener('input', function (e) {
    if (e.target.id === 'q') { S.q = e.target.value; renderList(); }
    if (e.target.id === 'q-activity') { renderActivity(); }
  });
  document.addEventListener('change', function (e) {
    if (e.target.id === 'f-status') { renderList(); }
  });

  function doAction(act) {
    if (!S.current) return;
    var p = S.current;
    if (act === 'contacted') {
      var chans = S.channels[p.id] || [];
      var kind = (chans.filter(function (c) { return c.kind === 'email'; })[0]) ? 'email'
        : (p.campaign === 'ulwe' ? 'phone' : 'instagram');
      return record('contacted', { channel: kind });
    }
    if (act === 'call') {
      var out = prompt('call outcome: connected / no answer / busy / callback / wrong number', 'connected');
      if (!out) return;
      return record('call_outcome', { outcome: out });
    }
    if (act === 'reply') {
      var r = prompt('reply: replied / interested / not_interested', 'replied');
      if (!r) return;
      return record('reply', { channel: 'email', outcome: r });
    }
    if (act === 'interest') return record('interest', { status: 'interested' });
    if (act === 'not_interested') return record('interest', { status: 'not_interested' });
    if (act === 'followup') {
      var d = prompt('follow-up date (YYYY-MM-DD)', new Date(Date.now() + 3 * 864e5)
        .toISOString().slice(0, 10));
      if (!d) return;
      return record('followup', { date: d + 'T10:00:00+05:30' });
    }
    if (act === 'note') {
      var n = prompt('note');
      if (!n) return;
      return record('note', { notes: n });
    }
    if (act === 'optout') return record('opt_out', { notes: 'requested on phone' });
  }

  /* ---------- boot ---------- */
  (async function boot() {
    try {
      await D.open();
      await loadLocal();
      $('#boot').remove();
      if (!S.meta.cred) { gate('setup'); } else { gate('unlock'); }
      renderAll();
      if (navigator.storage && navigator.storage.persisted) {
        navigator.storage.persisted().then(function (ok) { setMeta('persisted', !!ok); });
      }
      if ('serviceWorker' in navigator) {
        navigator.serviceWorker.register('sw.js', { scope: './' }).catch(function () {});
      }
    } catch (e) {
      $('#boot').textContent = 'failed to start: ' + e.message;
    }
  })();

  window.__autopilot = { state: S, syncNow: syncNow, lock: lock,
                         crypto: { wrapToken: wrapToken, unwrapToken: unwrapToken,
                                   iterations: PBKDF2_ITER },
                         testables: { decideSnapshotStatuses: decideSnapshotStatuses,
                                      stripOptimistic: stripOptimistic,
                                      validateEnrollment: validateEnrollment,
                                      secretFingerprint: secretFingerprint,
                                      isStaticHost: isStaticHost,
                                      BASELINE_STATUS: BASELINE_STATUS } };
})();
