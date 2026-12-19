/* Autopilot mobile client: offline mirror + append-only outbox.
   Read-only for prospects, drafts and approvals. The only writes are the eight event types. */
(function () {
  'use strict';
  var D = window.AutosDB;
  var S = { prospects: [], channels: {}, drafts: [], touches: [], activity: [], outbox: [],
            conceptRequests: [],
            conflicts: [], meta: {}, current: null, view: 'today', campaign: null, q: '',
            syncing: false, session: null, pkgSecret: null, pkgSecretFp: null,
            pkgSecretProblem: null, conceptBusy: false };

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
    S.conceptRequests = await D.getAll('concept_requests');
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
    var conceptDecision = decideConceptStatuses(
      b.concept_requests || [], S.conceptRequests || [],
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
    if (Array.isArray(b.concept_requests)) {
      var mergedConcepts = b.concept_requests.map(function (r) {
        var keep = conceptDecision.preserve[r.request_id];
        if (!keep) return Object.assign({}, r, { _optimistic: false });
        return Object.assign({}, r, {
          status: keep.status,
          contacted_at: r.contacted_at || keep.contacted_at,
          completed_at: r.completed_at || keep.completed_at,
          _optimistic: keep._optimistic
        });
      });
      await D.clear('concept_requests');
      await D.putAll('concept_requests', mergedConcepts);
      S.conceptRequests = mergedConcepts.slice();
    }
    await setMeta('cursor', b.seq);
    await setMeta('bootstrapped_at', new Date().toISOString());
    await setMeta('counts', b.counts);
    await setMeta('snapshot_source', source || 'http');
    await setMeta('needs_snapshot', false);
  }

  var CONCEPT_STATUS_RANK = { pending: 0, generating: 0, failed: 0, ready: 1,
                              contacted: 2, completed: 3 };

  function conceptStatusRank(status) {
    return CONCEPT_STATUS_RANK[status] !== undefined ? CONCEPT_STATUS_RANK[status] : 0;
  }

  /* Pure: preserve a locally marked contacted/completed request when an older snapshot still
     carries a pre-action status. Once the PC snapshot reaches the same or a later status the PC
     value wins. Pending concept_status events also mark the preserved value as optimistic. */
  function decideConceptStatuses(snapshotList, localList, pendingEvents) {
    var localById = {}, pendingIds = {};
    (localList || []).forEach(function (r) {
      if (r && r.request_id) localById[r.request_id] = r;
    });
    (pendingEvents || []).forEach(function (e) {
      if (e && e.type === 'concept_status' && e.payload && e.payload.request_id) {
        pendingIds[e.payload.request_id] = 1;
      }
    });
    var preserve = {};
    (snapshotList || []).forEach(function (inc) {
      if (!inc || !inc.request_id) return;
      var loc = localById[inc.request_id];
      if (!loc) return;
      if ((loc.status === 'contacted' || loc.status === 'completed') &&
          conceptStatusRank(loc.status) > conceptStatusRank(inc.status)) {
        preserve[inc.request_id] = {
          status: loc.status, contacted_at: loc.contacted_at || null,
          completed_at: loc.completed_at || null,
          _optimistic: !!pendingIds[inc.request_id]
        };
      }
    });
    return { preserve: preserve };
  }

  /* Safe repair for a snapshot already marked imported (for example one consumed by an older
     cached shell before concept support existed): upsert concept requests that are missing or
     newer, without touching outbox, credentials, meta import history or creating a second ack. */
  function conceptSnapshotIsNewer(incoming, local) {
    if (!local) return true;
    if ((local.status === 'contacted' || local.status === 'completed') &&
        conceptStatusRank(local.status) > conceptStatusRank(incoming.status)) return false;
    if (conceptStatusRank(incoming.status) > conceptStatusRank(local.status)) return true;
    if ((!local.concepts || !local.concepts.length) && incoming.concepts && incoming.concepts.length) return true;
    if ((!local.summaries || !local.summaries.length) && incoming.summaries && incoming.summaries.length) return true;
    if (incoming.generated_at && local.generated_at &&
        String(incoming.generated_at) > String(local.generated_at)) return true;
    if (incoming.latest_version && (!local.latest_version ||
        Number(incoming.latest_version) > Number(local.latest_version))) return true;
    return false;
  }

  async function mergeConceptSnapshot(list) {
    if (!Array.isArray(list) || !list.length) {
      return { updated: 0, total: (S.conceptRequests || []).length };
    }
    var local = await D.getAll('concept_requests');
    var byId = {};
    local.forEach(function (r) { byId[r.request_id] = r; });
    var updated = 0;
    for (var i = 0; i < list.length; i++) {
      var inc = list[i];
      if (!inc || !inc.request_id) continue;
      if (conceptSnapshotIsNewer(inc, byId[inc.request_id])) {
        await D.put('concept_requests', inc);
        byId[inc.request_id] = inc;
        updated++;
      }
    }
    return { updated: updated, total: Object.keys(byId).length };
  }

  async function repairDuplicateSnapshot(out) {
    var kind = out && out.header && out.header.kind;
    if (kind !== 'bootstrap') return { status: 'not_bootstrap', refreshed: 0 };
    var snap = out.body && out.body.items ? out.body.items[0] : null;
    var list = snap ? snap.concept_requests : null;
    if (!Array.isArray(list) || !list.length) return { status: 'no_concepts', refreshed: 0 };
    var res = await mergeConceptSnapshot(list);
    if (res.updated > 0) {
      await loadLocal();
      renderAll();
    }
    return { status: res.updated > 0 ? 'repaired' : 'up_to_date', refreshed: res.updated,
             total: res.total };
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

  /* First 6 hex of SHA-256(secret). Enough to compare with the PC without revealing anything. */
  async function secretFingerprint(secret) {
    if (!secret || String(secret).trim().length === 0) return '';
    var buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(String(secret).trim()));
    var b = new Uint8Array(buf).slice(0, 3);
    return Array.prototype.map.call(b, function (x) {
      return ('0' + x.toString(16)).slice(-2);
    }).join('');
  }

  /* Fingerprint of the PC package secret (SHA-256 of apkg.key, first 6 hex). A typo here would
     produce packages the PC rejects with "integrity check failed", so v8 validates this before
     saving or using a secret. It is a typo guard, not the security boundary: the package HMAC on
     the PC remains the authority. */
  var EXPECTED_SECRET_FP = 'fe4c73';

  function normaliseFp(fp) { return String(fp == null ? '' : fp).trim().toLowerCase(); }

  function secretMatchesExpected(fp, expected) {
    return normaliseFp(fp) === normaliseFp(expected || EXPECTED_SECRET_FP);
  }

  async function checkSecretFingerprint(secret, expected) {
    var exp = normaliseFp(expected || EXPECTED_SECRET_FP);
    var fp = await secretFingerprint(secret);
    if (!fp || fp !== exp) {
      var err = new Error('secret fingerprint mismatch: expected ' + exp + ', got ' + (fp || 'none') +
        '. Nothing was saved. Check the package secret on the PC.');
      err.code = 'SECRET_FINGERPRINT_MISMATCH';
      err.fingerprint = fp || null;
      err.expected = exp;
      throw err;
    }
    return fp;
  }

  function currentSecret() {
    if (S.pkgSecret && String(S.pkgSecret).trim().length >= 16) return String(S.pkgSecret).trim();
    var el = $('#pkg-secret');
    var v = el ? el.value.trim() : '';
    if (v.length >= 16) return v;
    return null;
  }

  /* Any path that encrypts or decrypts a package goes through this: no secret is used unless its
     fingerprint matches the expected PC secret. */
  async function requireVerifiedSecret() {
    var v = currentSecret();
    if (!v) throw new Error('package secret is not set on this phone yet');
    var fp = await checkSecretFingerprint(v);
    S.pkgSecret = v;                       /* memory only; cleared by lock() */
    S.pkgSecretFp = fp;
    S.pkgSecretProblem = null;
    return v;
  }

  /* Save the package secret wrapped with the user's passphrase, only after its fingerprint
     matches the expected one. The passphrase is proven by unwrapping the existing credential
     blob first; nothing plaintext is written anywhere. */
  async function saveSecretOnPhone(secret, pass) {
    var s = (secret || '').trim();
    if (s.length < 16) throw new Error('package secret must be at least 16 characters');
    if (!S.meta.cred) throw new Error('this phone is not enrolled yet');
    var fp = await checkSecretFingerprint(s);
    try { await unwrapToken(S.meta.cred.blob, pass); }
    catch (e) { throw new Error('passphrase is wrong'); }
    var blob = await wrapToken(s, pass);
    await setMeta('pkgsec', blob);
    S.pkgSecret = s;
    S.pkgSecretFp = fp;
    S.pkgSecretProblem = null;
    return true;
  }

  async function forgetSavedSecret() {
    S.pkgSecret = null;
    S.pkgSecretFp = null;
    S.pkgSecretProblem = null;
    delete S.meta.pkgsec;
    await D.del('meta', 'pkgsec');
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
    var p = await D.getOne('prospects', pid);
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
      var secret = await requireVerifiedSecret();
      var bytes = new Uint8Array(await file.arrayBuffer());
      var out = await PKG().parsePackage(bytes, secret);
      var kind = out.header.kind;

      if (kind === 'events') {
        toast('events packages are imported on the PC', true); return;
      }
      var seen = await D.getOne('meta', 'apkg:' + out.header.package_id);
      if (seen) {
        /* Duplicate package: never re-ack or touch outbox/meta history, but a previously imported
           bootstrap snapshot may carry concept requests missing locally (old cached shell import).
           Re-select the same snapshot file to run the safe concept repair. */
        try {
          var rep = await repairDuplicateSnapshot(out);
          if (rep.status === 'repaired') {
            toast('already imported · concepts restored from snapshot (' + rep.refreshed + ')');
          } else {
            toast('already imported');
          }
        } catch (e) {
          toast('already imported (concept repair failed: ' + e.message + ')', true);
        }
        return;
      }

      if (out.body.identity) {
        var verdict = validateEnrollment(out.header, out.body, S.meta.cred);
        if (!verdict.ok) throw new Error(verdict.reason);
        /* verdict.already means it is the same device: apply the snapshot, ignore the identity */
      }

      if (kind === 'bootstrap') {
        var snap = (out.body.items || [])[0];
        if (!snap || !snap.prospects) throw new Error('snapshot payload missing');
        var jb = S.meta.sync_job;
        if (jb && jb.state !== 'completed' && jb.state !== 'conflict') {
          jb.state = 'applying'; await saveJob(jb); renderAll();
        }
        await applySnapshot(snap, 'package');
        await setMeta('apkg:' + out.header.package_id, new Date().toISOString());
        var summary = await finishJobFromSnapshot(out.header, out.body);
        /* Acknowledgement is created ONLY after the snapshot validated and applied. A duplicate
           import exits above at the seen check and never creates a second acknowledgement. */
        var ackResult = null;
        try {
          ackResult = await createAndShareAck(out.header, out.body, bytes, secret);
          var ja = S.meta.sync_job || jb;
          if (ja) {
            ja.ack = { ack_id: ackResult.ack_id, snapshot_package_id: ackResult.snapshot_package_id,
                       snapshot_seq: ackResult.snapshot_seq, filename: ackResult.filename,
                       how: ackResult.how, status: ackResult.status, at: ackResult.at };
            await saveJob(ja);
          }
        } catch (ackErr) {
          ackResult = { status: 'failed', error: ackErr.message, at: new Date().toISOString(),
                        snapshot_package_id: out.header.package_id };
          await setMeta('last_ack', ackResult);
        }
        await loadLocal();
        renderAll();
        toast('snapshot applied' + (summary
          ? ': ' + summary.applied + ' applied, ' + summary.duplicate + ' already on PC' +
            (summary.conflict ? ', ' + summary.conflict + ' conflict(s)' : '')
          : '') + (ackResult && ackResult.status === 'shared' ? ' · ack shared' :
                   ackResult && ackResult.status === 'saved' ? ' · ack saved to Downloads' :
                   ackResult && ackResult.status === 'failed' ? ' · ack failed' : ''));
      } else if (kind === 'changes') {
        toast('changes: ' + (await applyChanges(out.header, out.body)).status);
        await loadLocal();
        renderAll();
      } else {
        throw new Error('unsupported package kind ' + kind);
      }
    } catch (e) {
      var jf = S.meta.sync_job;
      if (jf && jf.state === 'applying') {
        jf.state = 'failed'; jf.error = e.message; jf.retry_available = true;
        try { await saveJob(jf); } catch (e2) { /* keep the toast */ }
        renderAll();
      }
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

  /* ---------- snapshot acknowledgement (phone -> PC) ----------
     After a PC snapshot is validated and applied, build an authenticated encrypted .apkg
     acknowledgement carrying the snapshot package id, its raw-file SHA-256, sequence, device id,
     a unique ack id and timestamp. Same APKG v1 container, same device credential, same KDE
     Connect share/download path as events. Never created on download/selection alone. */
  async function sha256Hex(bytes) {
    var buf = await crypto.subtle.digest('SHA-256', bytes);
    return Array.prototype.map.call(new Uint8Array(buf), function (b) {
      return ('0' + b.toString(16)).slice(-2);
    }).join('');
  }

  function snapshotSeqOf(header, body) {
    var snap = (body && body.items && body.items[0]) || {};
    if (snap.seq !== undefined && snap.seq !== null && !isNaN(Number(snap.seq))) {
      return Number(snap.seq);
    }
    if (header && header.seq_to !== undefined && !isNaN(Number(header.seq_to))) {
      return Number(header.seq_to);
    }
    return 0;
  }

  function buildAckItem(header, opts, deviceId, ackId, at) {
    opts = opts || {};
    var seq = opts.snapshot_seq !== undefined ? Number(opts.snapshot_seq)
      : (header && header.seq_to !== undefined ? Number(header.seq_to) : 0);
    return {
      ack_id: ackId || uuid(),
      snapshot_package_id: opts.snapshot_package_id || (header && header.package_id) || '',
      snapshot_sha256: String(opts.snapshot_sha256 || '').toLowerCase(),
      snapshot_seq: isNaN(seq) ? 0 : seq,
      device_id: deviceId || (header && header.device_id) || '',
      acknowledged_at: at || new Date().toISOString()
    };
  }

  async function sharePackageBytes(bytes, filename, title) {
    try {
      var file = new File([bytes], filename, { type: 'application/octet-stream' });
      if (navigator.share && navigator.canShare && navigator.canShare({ files: [file] })) {
        await navigator.share({ files: [file], title: title || 'Autopilot' });
        return 'share';
      }
    } catch (e) {
      /* cancelled or unsupported share still falls back to a saved file so the ack is not lost */
    }
    downloadBytes(bytes, filename);
    return 'download';
  }

  async function createAndShareAck(header, body, bytes, secret) {
    if (!secret) throw new Error('package secret is not set on this phone yet');
    if (!S.session || !S.session.token) throw new Error('unlock first');
    var deviceId = (S.meta.cred || {}).device_id || header.device_id;
    var sha = await sha256Hex(bytes);
    var seq = snapshotSeqOf(header, body);
    var item = buildAckItem(header, { snapshot_package_id: header.package_id,
                                      snapshot_sha256: sha, snapshot_seq: seq }, deviceId);
    var built = await PKG().buildPackage([item], 'ack', deviceId, 0, seq, secret,
      { auth: { device_id: deviceId, token: S.session.token } });
    var filename = 'autopilot-ack-' + stamp() + '.apkg';
    var rec = { at: new Date().toISOString(), acknowledged_at: item.acknowledged_at,
                ack_id: item.ack_id, snapshot_package_id: item.snapshot_package_id,
                snapshot_sha256: item.snapshot_sha256, snapshot_seq: item.snapshot_seq,
                device_id: deviceId, filename: filename, ack_package_id: built.header.package_id,
                bytes: built.blob.length, blob_b64: b64(built.blob),
                how: 'pending', status: 'created' };
    await setMeta('last_ack', rec);
    var how = await sharePackageBytes(built.blob, filename, 'Autopilot acknowledgement');
    rec.how = how;
    rec.status = how === 'share' ? 'shared' : 'saved';
    await setMeta('last_ack', rec);
    await setMeta('last_ack_verified', { at: rec.at, ack_id: rec.ack_id,
                                          snapshot_package_id: rec.snapshot_package_id });
    return rec;
  }

  async function resendLastAck() {
    var la = S.meta.last_ack;
    if (!la || !la.blob_b64) throw new Error('no saved acknowledgement to share');
    var bytes = unb64(la.blob_b64);
    var how = await sharePackageBytes(bytes, la.filename || ('autopilot-ack-' + stamp() + '.apkg'),
                                      'Autopilot acknowledgement');
    la.how = how;
    la.status = how === 'share' ? 'shared' : 'saved';
    await setMeta('last_ack', la);
    await loadLocal();
    renderAll();
    toast(how === 'share' ? 'acknowledgement shared' : 'acknowledgement saved to Downloads');
    return la;
  }

  /* Export pending events as a package. They are marked "exported", never "done": only a
     confirmed PC push or import may retire them, so a file that never arrives loses nothing. */
  async function exportOutbox() {
    try {
      if (!S.session) throw new Error('unlock first');
      var secret = await requireVerifiedSecret();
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

  /* ---------- one-tap sync (phone side) ----------
     Tap Sync: build an authenticated encrypted events package carrying the job id, hand it to the
     share sheet (KDE Connect) or save it to Downloads, then receive the PC snapshot (a
     bootstrap package with a sealed receipt) and reconcile the outbox from that receipt. */

  async function saveJob(job) {
    S.meta.sync_job = job;
    await D.put('meta', { key: 'sync_job', value: job });
  }

  /* Pure: what the sealed receipt says should happen to the local outbox. Unit tested. */
  function planReceipt(receipt, outboxRows) {
    var byUuid = {};
    ((receipt && receipt.results) || []).forEach(function (r) {
      if (r && r.event_uuid) byUuid[r.event_uuid] = r;
    });
    var plan = { remove: [], conflict: [], error: [],
                 summary: { applied: 0, duplicate: 0, conflict: 0, rejected: 0 } };
    (outboxRows || []).forEach(function (e) {
      var r = byUuid[e.event_uuid];
      if (!r) return;
      if (r.status === 'applied' || r.status === 'duplicate') {
        plan.remove.push(e.event_uuid); plan.summary[r.status]++;
      } else if (r.status === 'conflict') {
        plan.conflict.push({ event_uuid: e.event_uuid, prospect_id: e.prospect_id,
                             conflict_id: r.conflict_id || null });
        plan.summary.conflict++;
      } else if (r.status === 'rejected') {
        plan.error.push({ event_uuid: e.event_uuid, prospect_id: e.prospect_id,
                          error: r.error || 'rejected' });
        plan.summary.rejected++;
      }
    });
    return plan;
  }

  /* Apply a PC receipt to the outbox. Only applied/duplicate events are retired; rejected events
     stay for retry, conflicts stay flagged. Never runs on transfer alone. */
  async function applyReceipt(receipt) {
    var rows = S.outbox.slice();
    var plan = planReceipt(receipt, rows);
    var byUuid = {}; rows.forEach(function (e) { byUuid[e.event_uuid] = e; });
    var touched = {};
    for (var i = 0; i < plan.remove.length; i++) {
      var rem = byUuid[plan.remove[i]];
      touched[rem.prospect_id] = 1;
      if (rem.type === 'concept_request') {
        var cm = S.meta['concept_req:' + rem.prospect_id];
        if (cm && cm.event_uuid === rem.event_uuid) {
          cm.status = 'synced';
          S.meta['concept_req:' + rem.prospect_id] = cm;
          await D.put('meta', { key: 'concept_req:' + rem.prospect_id, value: cm });
        }
      }
      await D.del('outbox', plan.remove[i]);
    }
    for (var j = 0; j < plan.conflict.length; j++) {
      var c = plan.conflict[j];
      touched[c.prospect_id] = 1;
      var evc = byUuid[c.event_uuid];
      evc.state = 'conflict'; evc.last_error = 'conflict ' + (c.conflict_id || '');
      await D.put('outbox', evc);
    }
    for (var k = 0; k < plan.error.length; k++) {
      var er = plan.error[k];
      touched[er.prospect_id] = 1;
      var eve = byUuid[er.event_uuid];
      eve.state = 'error'; eve.attempts = (eve.attempts || 0) + 1; eve.last_error = er.error;
      await D.put('outbox', eve);
    }
    for (var pid in touched) await clearOptimistic(pid);
    return plan.summary;
  }

  async function finishJobFromSnapshot(header, body) {
    var receipt = body && body.receipt;
    var job = S.meta.sync_job || null;
    var summary = null;
    if (receipt) {
      summary = await applyReceipt(receipt);
      if (job) {
        job.state = summary.conflict ? 'conflict' : 'completed';
        job.completed_at = new Date().toISOString();
        job.retry_available = false;
        job.error = null;
        job.receipt_summary = summary;
        job.pc_job_id = receipt.job_id || null;
        job.matched = !!(receipt.phone_job_id && job.job_id &&
                         receipt.phone_job_id === job.job_id);
        await saveJob(job);
      }
      await setMeta('last_receipt', {
        at: new Date().toISOString(), summary: summary,
        events_received: receipt.events_received,
        counts: receipt.counts || {},
        phone_job_id: receipt.phone_job_id || null,
        pc_job_id: receipt.job_id || null,
        matched: !!(job && job.matched)
      });
    } else if (job && (job.state === 'waiting_transfer' || job.state === 'waiting_snapshot' ||
                       job.state === 'sent' || job.state === 'applying')) {
      job.state = 'completed';
      job.completed_at = new Date().toISOString();
      job.retry_available = false;
      job.warning = 'snapshot carried no receipt; pending events were kept';
      await saveJob(job);
      await setMeta('last_receipt', {
        at: new Date().toISOString(),
        summary: { applied: 0, duplicate: 0, conflict: 0, rejected: 0 },
        warning: 'snapshot carried no receipt; pending events were kept'
      });
    }
    return summary;
  }

  async function oneTapSync() {
    if (!S.session) { toast('unlock first', true); return; }
    if (!S.meta.cred) { toast('this phone is not enrolled', true); return; }
    if (S.syncing) return;
    var secret;
    try { secret = await requireVerifiedSecret(); }
    catch (e) { toast(e.message, true); show('sync'); return; }
    S.syncing = true; renderAll();
    var job = null;
    try {
      job = { job_id: uuid(), state: 'preparing', started_at: new Date().toISOString(),
              events: 0, retry_available: false, error: null };
      await saveJob(job);
      var rows = S.outbox.filter(function (e) { return e.state !== 'done'; });
      var items = rows.map(function (e) {
        return { event_uuid: e.event_uuid, type: e.type, prospect_id: e.prospect_id,
                 payload: e.payload, hlc: e.hlc, base_seq: e.base_seq || 0 };
      });
      var top = items.reduce(function (m, i) { return Math.max(m, i.base_seq || 0); }, 0);
      var built = await PKG().buildPackage(items, 'events', S.meta.cred.device_id, 0, top, secret,
        { auth: { device_id: S.meta.cred.device_id, token: S.session.token }, job_id: job.job_id });
      var filename = 'autopilot-events-' + stamp() + '.apkg';
      job.events = items.length;
      job.filename = filename;
      job.state = 'waiting_transfer';
      await saveJob(job);
      for (var i = 0; i < rows.length; i++) {
        rows[i].state = 'exported';
        rows[i].exported_at = new Date().toISOString();
        rows[i].job_id = job.job_id;
        await D.put('outbox', rows[i]);
      }
      await setMeta('last_export', new Date().toISOString());

      var how = 'download', shared = false;
      try {
        var file = new File([built.blob], filename, { type: 'application/octet-stream' });
        if (navigator.share && navigator.canShare && navigator.canShare({ files: [file] })) {
          await navigator.share({ files: [file], title: 'Autopilot sync' });
          shared = true; how = 'share';
        }
      } catch (e) {
        if (e && e.name === 'AbortError') {
          job.state = 'failed'; job.error = 'share cancelled'; job.retry_available = true;
          await saveJob(job); await loadLocal(); renderAll();
          toast('cancelled - tap Sync to retry', true);
          return;
        }
        shared = false; how = 'download';
      }
      if (!shared) downloadBytes(built.blob, filename);
      job.how = how;
      job.state = shared ? 'waiting_snapshot' : 'waiting_transfer';
      job.sent_at = new Date().toISOString();
      await saveJob(job);
      await loadLocal();
      renderAll();
      toast(shared ? 'sent - tap Receive snapshot when the PC replies'
                   : 'saved to Downloads - share it with KDE Connect, then Receive snapshot');
    } catch (e) {
      if (job) {
        job.state = 'failed'; job.error = e.message; job.retry_available = true;
        try { await saveJob(job); } catch (e2) { /* keep the toast */ }
      }
      toast('sync failed: ' + e.message, true);
    } finally {
      S.syncing = false;
      renderAll();
    }
  }

  function jobSummaryLine(job) {
    if (!job) return 'no sync yet';
    var parts = [String(job.state || '').replace(/_/g, ' ')];
    if (job.events != null) parts.push(job.events + ' event(s)');
    if (job.sent_at) parts.push('sent ' + fmt(job.sent_at));
    if (job.completed_at) parts.push('done ' + fmt(job.completed_at));
    return parts.join(' · ');
  }

  /* ---------- actions ---------- */

  var CONCEPT_TOAST = '2 concepts requested — will generate after PC sync.';

  /* Pure: any not-yet-acknowledged concept request for this prospect blocks an accidental
     duplicate tap. Older acknowledged requests do not block an intentional new request. */
  function conceptRequestPending(outbox, prospectId) {
    return (outbox || []).filter(function (e) {
      return e && e.type === 'concept_request' && e.prospect_id === prospectId &&
             e.state !== 'done';
    });
  }

  var CONCEPT_STATUS_LABELS = { pending: 'Pending', generating: 'Generating', ready: 'Ready',
                                failed: 'Failed', contacted: 'Contacted', completed: 'Completed' };

  /* Pure: what the prospect detail should show for concept requests, read only from the local
     IndexedDB mirror (S.conceptRequests) plus the local outbox/meta. No network reads. */
  function conceptDisplayFor(prospectId) {
    var rows = (S.conceptRequests || []).filter(function (r) {
      return r && r.prospect_id === prospectId;
    });
    rows.sort(function (a, b) {
      return String(b.requested_at || '').localeCompare(String(a.requested_at || ''));
    });
    var rec = rows[0] || null;
    var pending = conceptRequestPending(S.outbox, prospectId);
    var pendingAt = pending.length
      ? ((pending[0].payload && pending[0].payload.requested_at) || pending[0].created_at || null)
      : null;
    var localOnly = pending.length && (!rec || (pendingAt && String(pendingAt) > String(rec.requested_at || '')));
    if (localOnly) {
      return { status: 'pending', status_label: 'Pending', source: 'local', requested_at: pendingAt,
               concepts: [], summaries: [], followup: '', error: null, record: null,
               has_pending: true };
    }
    if (rec) {
      var status = rec.status || 'pending';
      return { status: status, status_label: CONCEPT_STATUS_LABELS[status] || status,
               source: 'pc', requested_at: rec.requested_at || null,
               concepts: rec.concepts || [], summaries: rec.summaries || [],
               followup: rec.followup_draft || '', error: rec.error || null, record: rec,
               has_pending: !!pending.length };
    }
    var meta = S.meta && S.meta['concept_req:' + prospectId];
    if (meta) {
      return { status: 'pending', status_label: 'Pending', source: 'local',
               requested_at: meta.at || null, concepts: [], summaries: [], followup: '',
               error: null, record: null, has_pending: !!pending.length };
    }
    return null;
  }

  function copyTextOut(text, okMsg) {
    if (!text) { toast('nothing to copy', true); return; }
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(function () { toast(okMsg || 'copied'); })
        .catch(function () { toast('copy failed', true); });
      return;
    }
    try {
      var ta = document.createElement('textarea');
      ta.value = text; ta.style.position = 'fixed'; ta.style.opacity = '0';
      document.body.appendChild(ta); ta.select();
      var ok = document.execCommand('copy');
      ta.remove();
      toast(ok ? (okMsg || 'copied') : 'copy not available', !ok);
    } catch (e) { toast('copy not available', true); }
  }

  function renderConceptRequestCard(p) {
    var cd = conceptDisplayFor(p.id);
    var pending = conceptRequestPending(S.outbox, p.id);
    var html = '<div class="card"><h3>Client concepts</h3>';
    if (cd) {
      html += '<div class="kv"><span class="k">status</span><span class="concept-status st-' +
        esc(cd.status) + '">' + esc(cd.status_label) + '</span></div>' +
        '<div class="kv"><span class="k">requested</span><span>' + fmt(cd.requested_at) + '</span></div>';
      if (cd.status === 'failed' && cd.error) {
        html += '<p class="muted small">generation failed: ' + esc(cd.error) + '</p>';
      }
      if (cd.concepts && cd.concepts.length) {
        for (var i = 0; i < cd.concepts.length; i++) {
          var c = cd.concepts[i] || {};
          var sum = (cd.summaries || [])[i] || '';
          html += '<div class="concept-sum">' +
            '<div class="concept-sum-head"><strong>' + esc(c.name || ('Concept ' + (i + 1))) + '</strong>' +
            (sum ? '<button class="btn" data-act="concept-copy-summary" data-idx="' + i + '">Copy summary</button>' : '') +
            '</div>' +
            (sum ? '<pre class="concept-summary-text">' + esc(sum) + '</pre>'
                 : '<p class="muted small">summary not generated for this earlier version</p>') +
            '</div>';
        }
        if (cd.followup) {
          html += '<div class="concept-sum"><div class="concept-sum-head"><strong>follow-up message</strong>' +
            '<button class="btn" data-act="concept-copy-followup">Copy follow-up message</button></div>' +
            '<pre class="concept-summary-text">' + esc(cd.followup) + '</pre></div>';
        }
        var briefs = '';
        for (var j = 0; j < cd.concepts.length; j++) {
          var cc = cd.concepts[j] || {};
          briefs += '<div class="brief"><strong>' + esc(cc.name || ('Concept ' + (j + 1))) + '</strong>' +
            '<div class="kv"><span class="k">idea</span><span>' + esc(cc.core_idea || '') + '</span></div>' +
            '<div class="kv"><span class="k">layout</span><span>' + esc(cc.composition || '') + '</span></div>' +
            '<div class="kv"><span class="k">type</span><span>' + esc(cc.typography || '') + '</span></div>' +
            '<div class="kv"><span class="k">colour</span><span>' + esc(cc.palette || '') + '</span></div>' +
            '<div class="kv"><span class="k">imagery</span><span>' + esc(cc.imagery || '') + '</span></div>' +
            '<div class="kv"><span class="k">print</span><span>' + esc(cc.texture_treatment || '') + '</span></div>' +
            '<div class="kv"><span class="k">garment</span><span>' + esc(cc.garment || '') + '</span></div>' +
            '<div class="kv"><span class="k">why</span><span>' + esc(cc.why_it_fits || '') + '</span></div></div>';
        }
        html += '<details class="concept-briefs"><summary>Detailed creative briefs</summary>' + briefs + '</details>';
      } else if (cd.status === 'pending' || cd.status === 'generating') {
        html += '<p class="muted small">concepts will appear here after the PC generates them and the next snapshot syncs.</p>';
      }
    } else if (!pending.length) {
      html += '<p class="muted small">no concept request yet</p>';
    }
    if (pending.length && !(cd && cd.concepts && cd.concepts.length)) {
      html += '<p class="muted small">2 concepts requested ' + fmt(pending[0].created_at) +
        ' · waiting for PC sync</p>';
    }
    html += '<button class="btn primary wide" data-act="concept-request"' +
      (pending.length ? ' disabled' : '') + '>Request 2 Concepts</button>' +
      '<p class="muted small">saved offline in the outbox. concepts generate on the PC after sync. nothing is sent to the client.</p></div>';
    return html;
  }

  async function requestConcepts() {
    if (!S.current) return;
    var p = S.current;
    if (S.conceptBusy) return;
    var pending = conceptRequestPending(S.outbox, p.id);
    if (pending.length) {
      toast('2 concepts already requested — waiting for PC sync');
      return;
    }
    var last = S.meta['concept_req:' + p.id];
    if (last && last.at) {
      var ok = confirm('Request 2 new concepts for ' + p.name + '? Last requested ' + fmt(last.at) + '.');
      if (!ok) return;
    }
    S.conceptBusy = true;
    try {
      var now = new Date().toISOString();
      var deviceId = (S.meta.cred && S.meta.cred.device_id) || '';
      var payload = { requested_at: now, status: 'requested' };
      if (deviceId) payload.device_id = deviceId;
      var ev = D.makeEvent('concept_request', p.id, payload, Number(S.meta.cursor || 0));
      ev.attempts = 0; ev.last_error = null;
      S.outbox.push(ev);
      await D.put('outbox', ev);
      await setMeta('concept_req:' + p.id, { at: now, status: 'requested',
                                             event_uuid: ev.event_uuid, device_id: deviceId });
      toast(CONCEPT_TOAST);
      renderAll();
      if (S.session && !STATIC) syncNow(true);   /* sync pushes it; static host waits for one-tap */
    } catch (e) {
      toast('concept request failed: ' + e.message, true);
    } finally {
      S.conceptBusy = false;
    }
  }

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
    if (S.session && !STATIC) syncNow(true);      /* on a static host, one-tap Sync sends the package */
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
      var secBlob = await wrapToken(secret, p1);
      await setMeta('pkgsec', secBlob);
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
      S.pkgSecret = null;
      S.pkgSecretFp = null;
      S.pkgSecretProblem = null;
      if (S.meta.pkgsec) {
        try {
          var saved = await unwrapToken(S.meta.pkgsec, pass);
          var sfp = await secretFingerprint(saved);
          S.pkgSecretFp = sfp;
          if (secretMatchesExpected(sfp)) {
            S.pkgSecret = saved;
          } else {
            S.pkgSecretProblem = 'saved package secret has fingerprint ' + (sfp || 'unknown') +
              ', expected ' + EXPECTED_SECRET_FP +
              '. Enter the correct secret in Package secret below.';
          }
        } catch (e) {
          /* old blob or different pass: manual entry */
          S.pkgSecretProblem = 'saved package secret could not be decrypted; enter it again.';
        }
      }
      $('#gate').hidden = true;
      renderAll();
      if (!STATIC && !S.meta.cursor) await syncNow(true);
    } catch (e) { $('#gate-error').textContent = 'wrong passphrase'; }
  }

  function lock(reason) {
    S.session = null;
    S.pkgSecret = null;
    S.pkgSecretFp = null;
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

  /* Outreach overview: the same six funnel rows and status mapping the PC dashboard uses
     (app/static/app.js funnel() and render.build_state by_campaign: prospect.campaign +
     prospect.status). A prospect has exactly one status, so it lands in exactly one bucket.
     Drafts and pending approvals are not sent; only status='sent' is counted as sent. */
  var OVERVIEW_STATUSES = ['new', 'approved', 'sent', 'replied', 'interested', 'won'];
  var OVERVIEW_CAMPAIGNS = [{ key: 'apparel', label: 'Apparel' },
                            { key: 'ulwe', label: 'Ulwe Calls' }];

  function overviewCounts(prospects) {
    var out = {};
    OVERVIEW_CAMPAIGNS.forEach(function (c) {
      var row = {};
      OVERVIEW_STATUSES.forEach(function (s) { row[s] = 0; });
      out[c.key] = row;
    });
    (prospects || []).forEach(function (p) {
      if (!p || !p.campaign || !Object.prototype.hasOwnProperty.call(out, p.campaign)) return;
      if (OVERVIEW_STATUSES.indexOf(p.status) < 0) return;
      out[p.campaign][p.status] += 1;
    });
    return out;
  }

  function overviewUpdatedText() {
    var boot = S.meta && S.meta.bootstrapped_at;
    var pending = (S.outbox || []).filter(function (e) { return e.state !== 'done'; }).length;
    var text = boot ? 'updated ' + fmt(boot) + ' · offline copy' : 'not synced yet · local data';
    if (pending) text += ' · ' + pending + ' change' + (pending === 1 ? '' : 's') + ' pending sync';
    return text;
  }

  function renderOverview() {
    var root = document.getElementById('today-overview');
    if (!root) return;
    var counts = overviewCounts(S.prospects || []);
    root.innerHTML = '<div class="ov-updated" id="overview-updated">' + esc(overviewUpdatedText()) +
      '</div>' + OVERVIEW_CAMPAIGNS.map(function (c) {
        var row = counts[c.key];
        return '<div class="ov-card ov-' + c.key + '" data-ov-campaign="' + c.key + '">' +
          '<div class="ov-title">' + esc(c.label) + '</div>' +
          '<div class="ov-grid">' + OVERVIEW_STATUSES.map(function (st) {
            return '<button type="button" class="ov-stat" data-ov-camp="' + c.key +
              '" data-ov-status="' + st + '"><span class="ov-val">' + row[st] +
              '</span><span class="ov-lbl">' + esc(st.charAt(0).toUpperCase() + st.slice(1)) +
              '</span></button>';
          }).join('') + '</div></div>';
      }).join('');
  }

  function openCampaignStatus(campaign, status) {
    if (!campaign || OVERVIEW_STATUSES.indexOf(status) < 0) return;
    S.campaign = campaign;
    S.q = '';
    var qel = $('#q');
    if (qel) qel.value = '';
    fillStatusOptions(true);
    var sel = $('#f-status');
    if (sel) sel.value = status;
    show('list');
  }

  function renderStatus() {
    var pending = S.outbox.filter(function (e) { return e.state !== 'done'; }).length;
    $('#pending-chip').textContent = pending + ' pending';
    var sb = $('#sync-btn');
    if (sb) { sb.hidden = false; sb.textContent = STATIC ? 'Sync' : 'Sync now'; }
    var dot = $('#dot');
    dot.className = 'dot ' + (S.session ? (pending ? 'off' : 'ok') : 'bad');
    var job = S.meta.sync_job;
    var last = S.meta.last_sync ? fmt(S.meta.last_sync)
      : (S.meta.last_receipt && S.meta.last_receipt.at ? fmt(S.meta.last_receipt.at) : 'never');
    $('#subline').textContent = (S.session ? 'unlocked' : 'locked') + ' · last sync ' + last +
      (STATIC && job ? ' · ' + String(job.state || '').replace(/_/g, ' ') : '') +
      (S.conflicts.length ? ' · ' + S.conflicts.length + ' conflict(s)' : '');
  }

  function renderAll() {
    renderStatus();
    renderToday(); renderCampaigns(); renderList(); renderProspect(); renderActivity();
    renderSyncPanel();
  }

  function prospectNameFor(prospectId) {
    var p = (S.prospects || []).filter(function (x) { return x.id === prospectId; })[0];
    return p ? p.name : (prospectId || 'Unknown');
  }

  function openProspectConcept(prospectId) {
    if (!prospectId) return;
    var p = (S.prospects || []).filter(function (x) { return x.id === prospectId; })[0] ||
      { id: prospectId, name: prospectNameFor(prospectId), campaign: 'apparel', status: 'new' };
    S.current = p;
    show('prospect');
  }

  function istTodayStr() {
    return new Date(Date.now() + 19800000).toISOString().slice(0, 10);
  }

  /* Pure: ready concept requests sorted overdue -> due today -> future; pending/generating/failed
     kept in a separate list so they remain visible. Never hides past original request dates. */
  function todayConceptGroups() {
    var today = istTodayStr();
    function groupOf(r) {
      if (!r.contact_date) return 2;
      if (r.contact_date < today) return 0;
      if (r.contact_date === today) return 1;
      return 2;
    }
    var ready = (S.conceptRequests || []).filter(function (r) {
      return r && r.status === 'ready' && ((r.concepts && r.concepts.length) || (r.summaries && r.summaries.length));
    });
    ready.sort(function (a, b) {
      var ga = groupOf(a), gb = groupOf(b);
      if (ga !== gb) return ga - gb;
      var da = String(a.contact_date || '9999-12-31'), db = String(b.contact_date || '9999-12-31');
      if (da !== db) return da.localeCompare(db);
      var pa = (a.priority === 'HIGH' ? 0 : 1), pb = (b.priority === 'HIGH' ? 0 : 1);
      if (pa !== pb) return pa - pb;
      return String(b.requested_at || '').localeCompare(String(a.requested_at || ''));
    });
    var others = (S.conceptRequests || []).filter(function (r) {
      return r && (r.status === 'pending' || r.status === 'generating' || r.status === 'failed');
    }).slice();
    var seenProspect = {};
    (S.conceptRequests || []).forEach(function (r) {
      if (r && r.prospect_id && (r.status === 'pending' || r.status === 'generating' ||
                                 r.status === 'failed' || r.status === 'ready')) {
        seenProspect[r.prospect_id] = 1;
      }
    });
    (S.outbox || []).forEach(function (e) {
      if (!e || e.type !== 'concept_request' || e.state === 'done') return;
      if (seenProspect[e.prospect_id]) return;
      seenProspect[e.prospect_id] = 1;
      others.push({ request_id: e.event_uuid, prospect_id: e.prospect_id, status: 'pending',
                    priority: 'HIGH', local_only: true,
                    requested_at: (e.payload && e.payload.requested_at) || e.created_at });
    });
    others.sort(function (a, b) {
      return (conceptStatusRank(a.status) - conceptStatusRank(b.status)) ||
        String(b.requested_at || '').localeCompare(String(a.requested_at || ''));
    });
    return {
      today: today, ready: ready, others: others,
      overdue: ready.filter(function (r) { return groupOf(r) === 0; }),
      dueToday: ready.filter(function (r) { return groupOf(r) === 1; }),
      future: ready.filter(function (r) { return groupOf(r) === 2; })
    };
  }

  function todayConceptCard(r) {
    var name = prospectNameFor(r.prospect_id);
    var today = istTodayStr();
    var due = r.contact_date || '';
    var dueLabel = !due ? 'no due date' :
      due + (due < today ? ' · OVERDUE' : due === today ? ' · DUE TODAY' : '');
    var count = (r.concepts && r.concepts.length) || (r.summaries && r.summaries.length) || 0;
    var sums = r.summaries || [];
    return '<div class="card today-concept-card" data-request="' + esc(r.request_id) + '">' +
      '<div class="tc-head"><strong>' + esc(name) + '</strong>' +
      '<span class="badge prio">PRIORITY ' + esc(r.priority || 'HIGH') + '</span>' +
      '<span class="badge st-' + esc(r.status) + '">' + esc(CONCEPT_STATUS_LABELS[r.status] || r.status) + '</span></div>' +
      '<div class="meta2 muted">' + count + ' concept' + (count === 1 ? '' : 's') + ' ready · due ' +
      esc(dueLabel) + ' (IST) · status ' + esc(CONCEPT_STATUS_LABELS[r.status] || r.status) + '</div>' +
      '<div class="actions">' +
      '<button class="btn primary" data-act="today-view-concepts" data-id="' + esc(r.prospect_id) + '">View Concepts</button>' +
      (sums[0] ? '<button class="btn" data-act="today-copy-summary" data-id="' + esc(r.request_id) + '" data-idx="0">Copy Concept 1 Summary</button>' : '') +
      (sums[1] ? '<button class="btn" data-act="today-copy-summary" data-id="' + esc(r.request_id) + '" data-idx="1">Copy Concept 2 Summary</button>' : '') +
      (r.followup_draft ? '<button class="btn" data-act="today-copy-followup" data-id="' + esc(r.request_id) + '">Copy Follow-up Message</button>' : '') +
      '<button class="btn" data-act="today-open-prospect" data-id="' + esc(r.prospect_id) + '">Open Prospect</button>' +
      '<button class="btn ok" data-act="today-mark-contacted" data-id="' + esc(r.request_id) + '">Mark as Contacted</button>' +
      '<button class="btn" data-act="today-mark-completed" data-id="' + esc(r.request_id) + '">Mark as Completed</button>' +
      '</div></div>';
  }

  function todayOtherCard(r) {
    var name = prospectNameFor(r.prospect_id);
    return '<div class="card today-concept-card other st-' + esc(r.status) + '">' +
      '<div class="tc-head"><strong>' + esc(name) + '</strong>' +
      '<span class="badge prio">PRIORITY ' + esc(r.priority || 'HIGH') + '</span>' +
      '<span class="badge">' + esc(CONCEPT_STATUS_LABELS[r.status] || r.status) + '</span></div>' +
      '<div class="meta2 muted">' + (r.local_only ? 'waiting for PC sync' : 'requested ' + fmt(r.requested_at)) +
      ' · status ' + esc(CONCEPT_STATUS_LABELS[r.status] || r.status) +
      (r.error ? ' · ' + esc(r.error) : '') + '</div>' +
      '<div class="actions"><button class="btn" data-act="today-open-prospect" data-id="' +
      esc(r.prospect_id) + '">Open Prospect</button></div></div>';
  }

  function renderTodayConcepts() {
    var box = document.getElementById('today-concepts-ready');
    var other = document.getElementById('today-concepts-other');
    if (!box || !other) return;
    var g = todayConceptGroups();
    box.innerHTML = g.ready.length ? g.ready.map(todayConceptCard).join('') :
      '<p class="muted small">no concepts waiting to send</p>';
    other.innerHTML = g.others.length ? g.others.map(todayOtherCard).join('') :
      '<p class="muted small">no pending or failed concept requests</p>';
  }

  async function markConceptStatus(requestId, status) {
    if (!requestId || (status !== 'contacted' && status !== 'completed')) return null;
    if (!S.conceptStatusBusy) S.conceptStatusBusy = {};
    if (S.conceptStatusBusy[requestId]) return null;
    var rec = (S.conceptRequests || []).filter(function (r) { return r && r.request_id === requestId; })[0];
    if (!rec) { toast('concept request not found', true); return null; }
    if (rec.status === 'completed' || (rec.status === 'contacted' && status === 'contacted')) {
      toast('already ' + rec.status); return null;
    }
    if (status === 'contacted' && rec.status !== 'ready') {
      toast('concepts are not ready yet', true); return null;
    }
    if (status === 'completed' && rec.status !== 'ready' && rec.status !== 'contacted') {
      toast('only ready or contacted requests can be completed', true); return null;
    }
    S.conceptStatusBusy[requestId] = true;
    try {
      var now = new Date().toISOString();
      var updated = Object.assign({}, rec, { status: status, updated_at: now, _optimistic: true });
      if (status === 'contacted') updated.contacted_at = updated.contacted_at || now;
      if (status === 'completed') updated.completed_at = updated.completed_at || now;
      var ev = D.makeEvent('concept_status', rec.prospect_id,
        { request_id: requestId, status: status, occurred_at: now }, Number(S.meta.cursor || 0));
      ev.attempts = 0; ev.last_error = null;
      await D.put('concept_requests', updated);
      await D.put('outbox', ev);
      S.conceptRequests = (S.conceptRequests || []).map(function (r) {
        return r && r.request_id === requestId ? updated : r;
      });
      S.outbox.push(ev);
      toast((status === 'contacted' ? 'marked contacted' : 'marked completed') +
            ' · will sync to PC');
      renderAll();
      if (S.session && !STATIC) syncNow(true);
      return { record: updated, event: ev };
    } finally {
      delete S.conceptStatusBusy[requestId];
    }
  }

  function renderToday() {
    renderOverview();
    renderTodayConcepts();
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

  function fillStatusOptions(force) {
    var sel = $('#f-status');
    if (!sel || (sel.dataset.filled && !force)) return;
    var st = {};
    S.prospects.forEach(function (p) { if (p.status) st[p.status] = 1; });
    OVERVIEW_STATUSES.forEach(function (s) { st[s] = 1; });
    var current = sel.value || '';
    sel.innerHTML = '<option value="">all statuses</option>' +
      Object.keys(st).map(function (s) {
        return '<option value="' + esc(s) + '">' + esc(s) + '</option>';
      }).join('');
    if (current) sel.value = current;
    sel.dataset.filled = '1';
  }

  function renderList() {
    if (S.view !== 'list' || !S.campaign) return;
    fillStatusOptions(false);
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

    var conceptPending = conceptRequestPending(S.outbox, p.id);
    var conceptHtml = renderConceptRequestCard(p);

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

    $('#prospect-detail').innerHTML = status + conceptHtml + draftHtml + actionButtons +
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

  function receiptHtml(r) {
    var s = r.summary || {};
    return '<div class="receipt" id="sync-receipt">' +
      '<h3>Receipt</h3>' +
      (r.warning ? '<p class="muted small">' + esc(r.warning) + '</p>' : '') +
      '<div class="kv"><span class="k">events</span><span>' +
      esc(String(r.events_received != null ? r.events_received : '—')) + '</span></div>' +
      '<div class="kv"><span class="k">applied</span><span>' + esc(s.applied || 0) + '</span></div>' +
      '<div class="kv"><span class="k">already on PC</span><span>' + esc(s.duplicate || 0) + '</span></div>' +
      '<div class="kv"><span class="k">conflicts</span><span>' + esc(s.conflict || 0) +
      (s.conflict ? ' · resolve on PC' : '') + '</span></div>' +
      '<div class="kv"><span class="k">rejected</span><span>' + esc(s.rejected || 0) + '</span></div>' +
      '<div class="kv"><span class="k">when</span><span>' + fmt(r.at) + '</span></div>' +
      '</div>';
  }

  function renderSyncPanel() {
    var pending = S.outbox.filter(function (e) { return e.state !== 'done'; });
    var job = S.meta.sync_job || null;
    var savedSecret = !!(S.meta.pkgsec && S.pkgSecret && S.pkgSecretFp &&
                         secretMatchesExpected(S.pkgSecretFp));
    var secretProblem = S.pkgSecretProblem || (S.meta.pkgsec && !savedSecret
      ? 'saved package secret does not match the expected fingerprint ' + EXPECTED_SECRET_FP +
        '. Enter the correct secret below.' : '');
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

    var jobCard =
      '<div class="card"><h3>Sync</h3>' +
      '<p class="muted small">' + (STATIC
        ? 'Tap Sync: this phone packages your pending events, hands them to KDE Connect, and the ' +
          'PC imports them and sends a fresh encrypted snapshot back. When it lands in Downloads, ' +
          'tap Receive snapshot and pick the autopilot-snapshot .apkg file.'
        : 'Package sync works here too: build an encrypted events package and hand it to KDE ' +
          'Connect, then receive the snapshot the PC sends back.') + '</p>' +
      '<div class="kv"><span class="k">status</span><span id="job-state">' + esc(jobSummaryLine(job)) +
      (job && job.retry_available ? ' · retry available' : '') + '</span></div>' +
      (job && job.error ? '<div class="kv"><span class="k">last error</span><span>' +
        esc(job.error) + '</span></div>' : '') +
      (job && job.matched === false ? '<p class="muted small">The last receipt was for a ' +
        'different sync job.</p>' : '') +
      '<div class="actions">' +
      '<button class="btn primary" id="p-onetap"' + (S.syncing ? ' disabled' : '') + '>' +
      (job && job.retry_available ? 'Retry sync' : 'Sync') + '</button>' +
      '<button class="btn" id="p-receive">Receive snapshot</button>' +
      '</div>' +
      '<input id="pkg-file" type="file" accept=".apkg,application/octet-stream" hidden>' +
      (S.meta.last_receipt ? receiptHtml(S.meta.last_receipt) : '') +
      (S.meta.last_ack ? (function () {
        var la = S.meta.last_ack;
        return '<div class="receipt" id="sync-ack">' +
          '<h3>Acknowledgement</h3>' +
          '<div class="kv"><span class="k">status</span><span>' + esc(la.status || 'unknown') +
            (la.error ? ' · ' + esc(la.error) : '') + '</span></div>' +
          '<div class="kv"><span class="k">snapshot</span><span>' +
            esc(String(la.snapshot_package_id || '').slice(0, 8) || '—') +
            ' · seq ' + esc(String(la.snapshot_seq != null ? la.snapshot_seq : '—')) + '</span></div>' +
          '<div class="kv"><span class="k">ack id</span><span>' +
            esc(String(la.ack_id || '').slice(0, 8) || '—') + '</span></div>' +
          '<div class="kv"><span class="k">when</span><span>' + fmt(la.at) + '</span></div>' +
          '<div class="kv"><span class="k">delivery</span><span>' + esc(la.how || '—') +
            (la.filename ? ' · ' + esc(la.filename) : '') + '</span></div>' +
          ((la.blob_b64 && la.status !== 'shared')
            ? '<div class="actions"><button class="btn" id="p-ack-share">share acknowledgement</button></div>'
            : '') +
          '</div>';
      })() : '') +
      '</div>';

    var secretCard = '<div class="card"><h3>Package secret</h3>' + (savedSecret
      ? '<p class="muted small">Saved on this phone, encrypted with your passphrase. Decrypted ' +
        'only while unlocked and cleared on lock.</p>' +
        '<div class="muted small" id="pkg-fp">saved secret fingerprint ' +
        esc(S.pkgSecretFp || '—') + ' · expected ' + esc(EXPECTED_SECRET_FP) + ' · match</div>' +
        '<div class="actions"><button class="btn" id="p-forget-secret">forget saved secret</button></div>'
      : (secretProblem ? '<p class="muted small" id="pkg-problem" style="color:#e5a3a3">' +
        esc(secretProblem) + '</p>' : '') +
        '<p class="muted small">Enter the package secret once. The fingerprint shown below must ' +
        'read ' + esc(EXPECTED_SECRET_FP) + ' before it can be saved. It is wrapped with your ' +
        'passphrase only after the fingerprint matches, and never stored in plaintext.</p>' +
        '<input id="pkg-secret" type="password" autocomplete="off" placeholder="shared package secret">' +
        '<div class="muted small" id="pkg-fp">expected fingerprint ' + esc(EXPECTED_SECRET_FP) + '</div>' +
        '<label class="muted small">passphrase (confirms it is you)</label>' +
        '<input id="pkg-pass" type="password" autocomplete="off">' +
        '<div class="actions"><button class="btn primary" id="p-save-secret">' +
        'save secret on this phone</button></div>') +
      '</div>';

    var deviceCard =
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
      '<button class="btn" id="p-persist">request storage</button></div></div>';

    var manualCard =
      '<div class="card"><h3>Manual package fallback</h3>' +
      '<p class="muted small">If sharing is unavailable: export events to Downloads and send the ' +
      'file with KDE Connect from Files. Importing a snapshot stays the same.</p>' +
      '<div class="actions"><button class="btn" id="p-import">import package</button>' +
      '<button class="btn" id="p-export">export events</button></div>' +
      '<div class="kv"><span class="k">last package</span><span>' + fmt(S.meta.last_package) + '</span></div>' +
      '<div class="kv"><span class="k">last export</span><span>' + fmt(S.meta.last_export) + '</span></div>' +
      '<div class="kv"><span class="k">snapshot</span><span>' + esc(S.meta.snapshot_source || '—') + '</span></div>' +
      (S.meta.needs_snapshot ? '<p class="muted small">PC has changes this phone cannot merge. ' +
        'Import a fresh snapshot package.</p>' : '') +
      '</div>';

    $('#sync-panel').innerHTML = jobCard + secretCard + deviceCard + manualCard +
      '<div class="card"><h3>Outbox · ' + pending.length + '</h3>' + ob + '</div>' +
      '<div class="card"><h3>Conflicts · ' + S.conflicts.length + '</h3>' + conf +
      '<p class="muted small">Conflicts are resolved on the PC. The phone never overwrites master data.</p></div>';

    var fpEl = $('#pkg-fp');
    if (!savedSecret) {
      var secEl = $('#pkg-secret');
      var saveBtn = $('#p-save-secret');
      if (secEl) {
        var showFp = function () {
          secretFingerprint(secEl.value).then(function (f) {
            var ok = !!(f && secretMatchesExpected(f));
            if (fpEl) {
              if (!f) {
                fpEl.textContent = 'expected fingerprint ' + EXPECTED_SECRET_FP;
                fpEl.style.color = '';
              } else {
                fpEl.textContent = 'entered ' + f + ' · expected ' + EXPECTED_SECRET_FP +
                  (ok ? ' · match' : ' · MISMATCH — will not save');
                fpEl.style.color = ok ? '' : '#e5a3a3';
              }
            }
            if (saveBtn) saveBtn.disabled = !ok;
          }).catch(function () {});
        };
        secEl.oninput = showFp;
        showFp();
      }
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
    if (t.dataset && t.dataset.ovCamp) {
      openCampaignStatus(t.dataset.ovCamp, t.dataset.ovStatus); return;
    }
    if (t.dataset && t.dataset.camp) { S.campaign = t.dataset.camp; S.q = ''; show('list'); return; }
    if (t.id === 'back-to-campaigns') { show('campaigns'); return; }
    if (t.id === 'back-to-list') { show('list'); return; }
    if (t.id === 'sync-btn') { if (STATIC) oneTapSync(); else syncNow(); return; }
    if (t.id === 'p-sync') { syncNow(); return; }
    if (t.id === 'p-onetap') { oneTapSync(); return; }
    if (t.id === 'p-ack-share') {
      resendLastAck().catch(function (e) { toast('ack share failed: ' + e.message, true); });
      return;
    }
    if (t.id === 'p-retry') {
      Promise.all(S.outbox.filter(function (e) { return e.state !== 'done'; }).map(function (e) {
        e.attempts = 0; e.state = 'queued'; e.last_error = null; return D.put('outbox', e);
      })).then(function () { toast('retrying all queued events'); syncNow(false, true); });
      return;
    }
    if (t.id === 'p-lock') { lock(); return; }
    if (t.id === 'p-receive' || t.id === 'p-import') {
      var fi = $('#pkg-file');
      if (fi) fi.click(); else toast('open the sync tab first', true);
      return;
    }
    if (t.id === 'p-save-secret') {
      var sEl = $('#pkg-secret'), pEl = $('#pkg-pass');
      var sec = sEl ? sEl.value.trim() : '', pass = pEl ? pEl.value : '';
      saveSecretOnPhone(sec, pass).then(function () {
        if (sEl) sEl.value = '';
        if (pEl) pEl.value = '';
        toast('secret saved on this phone');
        return loadLocal();
      }).then(function () { renderAll(); })
        .catch(function (e) { toast('could not save secret: ' + e.message, true); });
      return;
    }
    if (t.id === 'p-forget-secret') {
      forgetSavedSecret().then(function () { toast('saved secret removed'); return loadLocal(); })
        .then(function () { renderAll(); });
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
    if (t.dataset && t.dataset.act === 'concept-copy-summary') {
      var cds = S.current ? conceptDisplayFor(S.current.id) : null;
      var sidx = Number(t.dataset.idx || 0);
      copyTextOut(cds && cds.summaries ? cds.summaries[sidx] : '', 'summary copied');
      return;
    }
    if (t.dataset && t.dataset.act === 'concept-copy-followup') {
      var cdf = S.current ? conceptDisplayFor(S.current.id) : null;
      copyTextOut(cdf && cdf.followup ? cdf.followup : '', 'follow-up copied');
      return;
    }
    if (t.dataset && t.dataset.act) { doAction(t.dataset.act, t); return; }
  });

  document.addEventListener('input', function (e) {
    if (e.target.id === 'q') { S.q = e.target.value; renderList(); }
    if (e.target.id === 'q-activity') { renderActivity(); }
  });
  document.addEventListener('change', function (e) {
    if (e.target.id === 'f-status') { renderList(); }
  });

  function doAction(act, el) {
    if (act === 'today-view-concepts' || act === 'today-open-prospect') {
      return openProspectConcept(el && el.dataset ? el.dataset.id : null);
    }
    if (act === 'today-copy-summary') {
      var rid = el && el.dataset ? el.dataset.id : null;
      var idx = Number(el && el.dataset ? el.dataset.idx : 0);
      var rec = (S.conceptRequests || []).filter(function (r) { return r && r.request_id === rid; })[0];
      copyTextOut(rec && rec.summaries ? rec.summaries[idx] : '', 'summary copied');
      return;
    }
    if (act === 'today-copy-followup') {
      var frid = el && el.dataset ? el.dataset.id : null;
      var frec = (S.conceptRequests || []).filter(function (r) { return r && r.request_id === frid; })[0];
      copyTextOut(frec && frec.followup_draft ? frec.followup_draft : '', 'follow-up copied');
      return;
    }
    if (act === 'today-mark-contacted') {
      return markConceptStatus(el && el.dataset ? el.dataset.id : null, 'contacted');
    }
    if (act === 'today-mark-completed') {
      return markConceptStatus(el && el.dataset ? el.dataset.id : null, 'completed');
    }
    if (!S.current) return;
    var p = S.current;
    if (act === 'concept-request') return requestConcepts();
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
        var hadController = !!navigator.serviceWorker.controller;
        var reloading = false;
        navigator.serviceWorker.addEventListener('controllerchange', function () {
          /* a new worker took over while the page still runs old code: reload once */
          if (hadController && !reloading) {
            reloading = true;
            location.reload();
          }
        });
        navigator.serviceWorker.register('sw.js', { scope: './' }).then(function (reg) {
          if (reg && reg.update) reg.update().catch(function () {});
        }).catch(function () {});
      }
    } catch (e) {
      $('#boot').textContent = 'failed to start: ' + e.message;
    }
  })();

  window.__autopilot = { state: S, syncNow: syncNow, oneTapSync: oneTapSync, lock: lock,
                         saveSecretOnPhone: saveSecretOnPhone, requestConcepts: requestConcepts,
                         applySnapshot: applySnapshot, renderProspect: renderProspect,
                         renderToday: renderToday, renderTodayConcepts: renderTodayConcepts,
                         renderOverview: renderOverview, openCampaignStatus: openCampaignStatus,
                         markConceptStatus: markConceptStatus, openProspectConcept: openProspectConcept,
                         loadLocal: loadLocal,
                         repairDuplicateSnapshot: repairDuplicateSnapshot,
                         crypto: { wrapToken: wrapToken, unwrapToken: unwrapToken,
                                   iterations: PBKDF2_ITER },
                         testables: { decideSnapshotStatuses: decideSnapshotStatuses,
                                      stripOptimistic: stripOptimistic,
                                      validateEnrollment: validateEnrollment,
                                      secretFingerprint: secretFingerprint,
                                      checkSecretFingerprint: checkSecretFingerprint,
                                      secretMatchesExpected: secretMatchesExpected,
                                      EXPECTED_SECRET_FP: EXPECTED_SECRET_FP,
                                      requireVerifiedSecret: requireVerifiedSecret,
                                      isStaticHost: isStaticHost,
                                      planReceipt: planReceipt,
                                      buildAckItem: buildAckItem,
                                      snapshotSeqOf: snapshotSeqOf,
                                      sha256Hex: sha256Hex,
                                      BASELINE_STATUS: BASELINE_STATUS,
                                      conceptRequestPending: conceptRequestPending,
                                      conceptDisplayFor: conceptDisplayFor,
                                      CONCEPT_STATUS_LABELS: CONCEPT_STATUS_LABELS,
                                      mergeConceptSnapshot: mergeConceptSnapshot,
                                      conceptSnapshotIsNewer: conceptSnapshotIsNewer,
                                      decideConceptStatuses: decideConceptStatuses,
                                      conceptStatusRank: conceptStatusRank,
                                      todayConceptGroups: todayConceptGroups,
                                      CONCEPT_TOAST: CONCEPT_TOAST,
                                      overviewCounts: overviewCounts,
                                      overviewUpdatedText: overviewUpdatedText,
                                      OVERVIEW_STATUSES: OVERVIEW_STATUSES,
                                      OVERVIEW_CAMPAIGNS: OVERVIEW_CAMPAIGNS } };
})();
