/* Autopilot mobile client: offline mirror + append-only outbox.
   Read-only for prospects, drafts and approvals. The only writes are the eight event types. */
(function () {
  'use strict';
  var D = window.AutosDB;
  var S = { prospects: [], channels: {}, drafts: [], touches: [], activity: [], outbox: [],
            conceptRequests: [], outreachEvents: [], followups: [],
            conflicts: [], meta: {}, current: null, view: 'today', campaign: null, q: '',
            stageFilter: null, funnelPeriod: 'all',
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
    S.outreachEvents = await D.getAll('outreach_events');
    S.followups = await D.getAll('followups');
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
    var pendingOutbox = {};
    S.outbox.filter(function (e) { return e.state !== 'done'; }).forEach(function (e) {
      pendingOutbox[e.event_uuid] = 1;
    });
    var localEvents = (S.outreachEvents || []).filter(function (e) {
      return e && e._local && e._outbox_uuid && pendingOutbox[e._outbox_uuid];
    });
    var localFollowups = (S.followups || []).filter(function (f) {
      return f && f._local;
    });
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
    if (Array.isArray(b.outreach_events)) {
      var incomingEvents = {};
      b.outreach_events.forEach(function (e) { incomingEvents[e.event_uuid] = 1; });
      var mergedEvents = b.outreach_events.slice();
      localEvents.forEach(function (e) {
        if (!incomingEvents[e.event_uuid]) mergedEvents.push(e);
      });
      await D.clear('outreach_events');
      await D.putAll('outreach_events', mergedEvents);
      S.outreachEvents = mergedEvents.slice();
    }
    if (Array.isArray(b.followups)) {
      var incomingFu = {};
      var mergedFu = b.followups.map(function (f) { incomingFu[f.followup_id] = 1; return f; });
      localFollowups.forEach(function (lf) {
        var inc = mergedFu.filter(function (x) { return x.followup_id === lf.followup_id; })[0];
        if (!inc) {
          mergedFu.push(lf);
        } else if (!inc.draft_text && lf.draft_text) {
          inc.draft_text = lf.draft_text;
          inc.status = lf.status || inc.status;
          inc.generated_at = lf.generated_at || inc.generated_at;
        } else if ((lf.status === 'sent' || lf.status === 'skipped') &&
                   ['sent', 'skipped'].indexOf(inc.status) < 0) {
          inc.status = lf.status; inc.sent_at = lf.sent_at || inc.sent_at;
        }
      });
      await D.clear('followups');
      await D.putAll('followups', mergedFu);
      S.followups = mergedFu.slice();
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
    if (cd && cd.record && cd.record.request_id) {
      var crid = cd.record.request_id;
      if (cd.status === 'ready') {
        html += '<div class="actions">' +
          '<button class="btn ok" data-act="concept-mark-sent" data-id="' + esc(crid) +
          '">Mark concepts sent</button>' +
          '<button class="btn" data-act="snooze">Snooze</button></div>';
      } else if (cd.status === 'contacted' || cd.status === 'completed') {
        html += '<div class="actions">' +
          '<button class="btn" data-act="copy-followup" data-seq="concept" data-step="1">Copy concept follow-up 1</button>' +
          '<button class="btn" data-act="copy-followup" data-seq="concept" data-step="2">Copy concept follow-up 2</button>' +
          '<button class="btn" data-act="log-feedback" data-id="' + esc(crid) + '">Log feedback</button>' +
          '<button class="btn" data-act="snooze">Snooze</button></div>';
      }
    }
    html += '<button class="btn primary wide" data-act="concept-request"' +
      (pending.length ? ' disabled' : '') + '>Request 2 Concepts</button>' +
      '<p class="muted small">saved offline in the outbox. concepts generate on the PC after sync. nothing is sent to the client.</p></div>';
    return html;
  }

  async function requestConcepts(pArg) {
    var p = pArg || S.current;
    if (!p) return;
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
      await appendLocalOutreachEvent(ev.event_uuid, ev.event_uuid, 'concept_requested', p, {
        occurred_at: now, notes: 'requested on device ' + (deviceId || 'mobile'),
        metadata: { priority: 'HIGH', source: 'concept_request' }
      });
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
    var p = S.current;
    var now = new Date().toISOString();
    var ev = D.makeEvent(type, p.id, payload, Number(S.meta.cursor || 0));
    ev.attempts = 0; ev.last_error = null;
    S.outbox.push(ev);
    await D.put('outbox', ev);
    var channel = payload.channel || preferredChannelFor(p);
    var logs = [];
    if (type === 'contacted') {
      p.status = 'sent'; p.touch_count = (Number(p.touch_count) || 0) + 1; p.last_touch = now;
      logs.push({ type: 'initial_message_sent', fields: {
        channel: channel, occurred_at: payload.occurred_at || now,
        notes: payload.notes || '', metadata: { outcome: payload.outcome || 'sent_manually' } } });
    } else if (type === 'call_outcome') {
      p.status = 'sent'; p.touch_count = (Number(p.touch_count) || 0) + 1; p.last_touch = now;
      logs.push({ type: 'initial_message_sent', fields: {
        channel: 'phone', occurred_at: payload.occurred_at || now,
        metadata: { outcome: payload.outcome || 'call_logged' } } });
    } else if (type === 'reply') {
      p.reply_state = 'replied';
      var rtarget = { replied: 'replied', interested: 'interested',
        not_interested: 'not_interested', optout: 'opted_out', bounced: 'not_interested' }[payload.outcome || 'replied'] || 'replied';
      p.status = rtarget;
      logs.push({ type: 'reply_logged', fields: {
        channel: channel, occurred_at: payload.occurred_at || now, notes: payload.notes || '',
        metadata: { outcome: payload.outcome || 'replied' } } });
    } else if (type === 'interest' && payload.status) {
      p.status = payload.status;
      logs.push({ type: payload.status === 'not_interested' ? 'not_interested' : payload.status,
        fields: { channel: channel, occurred_at: now, notes: payload.notes || '',
          metadata: { status: payload.status } } });
    } else if (type === 'opt_out') {
      p.status = 'opted_out'; p.reply_state = 'optout';
      logs.push({ type: 'opt_out', fields: { channel: channel, occurred_at: now,
        notes: payload.notes || 'opted out', metadata: {} } });
    } else if (type === 'followup') {
      logs.push({ type: 'followup_scheduled', fields: {
        channel: channel, occurred_at: now, notes: payload.notes || '',
        metadata: { due_date: payload.date, sequence: payload.sequence || null,
                    step: payload.step || null } } });
    }
    if (type === 'followup' && payload.date) { p.next_action = payload.date; }
    p._optimistic = true;
    await D.put('prospects', p);
    for (var li = 0; li < logs.length; li++) {
      await appendLocalOutreachEvent(ev.event_uuid, ev.event_uuid, logs[li].type, p, logs[li].fields || {});
    }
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

  /* ---------- v15 outreach engine (mirrors app/outreach_engine.py) ---------- */
  var OUTREACH_EVENTS = ['prospect_added', 'initial_draft_generated', 'initial_draft_copied',
    'initial_message_sent', 'reply_logged', 'concept_requested', 'concepts_generated',
    'concepts_copied', 'concepts_sent', 'followup_draft_generated', 'followup_copied',
    'followup_sent', 'snoozed', 'interested', 'won', 'lost', 'no_response', 'stage_changed',
    'followup_scheduled', 'followup_skipped', 'concept_feedback', 'concept_completed',
    'concept_status_updated', 'not_interested', 'opt_out'];
  var OUTREACH_LABELS = {
    prospect_added: 'Prospect added', initial_draft_generated: 'Initial draft generated',
    initial_draft_copied: 'Initial draft copied',
    initial_message_sent: 'Initial message marked sent', reply_logged: 'Reply logged',
    concept_requested: 'Concept request created', concepts_generated: 'Concepts generated',
    concepts_copied: 'Concepts copied', concepts_sent: 'Concepts marked sent',
    followup_draft_generated: 'Follow-up draft generated', followup_copied: 'Follow-up copied',
    followup_sent: 'Follow-up marked sent', snoozed: 'Snoozed',
    interested: 'Marked interested', won: 'Marked won', lost: 'Marked lost',
    no_response: 'Marked no response', stage_changed: 'Stage changed',
    followup_scheduled: 'Follow-up scheduled', followup_skipped: 'Follow-up skipped',
    concept_feedback: 'Concept feedback logged', concept_completed: 'Concept request completed',
    concept_status_updated: 'Concept status updated', not_interested: 'Marked not interested',
    opt_out: 'Opted out'
  };
  var INITIAL_STEPS = [[1, 3], [2, 7]];
  var CONCEPT_STEPS = [[1, 2], [2, 5]];
  var NO_RESPONSE_DAY = 10;
  var CONCEPT_DECISION_DAY = 10;
  var FUNNEL_STAGES = [
    ['all_prospects', 'All prospects'], ['contacted', 'Contacted'], ['replied', 'Replied'],
    ['concepts_requested', 'Concepts requested'], ['concepts_generated', 'Concepts generated'],
    ['concepts_sent', 'Concepts sent'], ['interested', 'Interested'], ['won', 'Won']
  ];
  var CONVERSION_PAIRS = [['contacted', 'all_prospects'], ['replied', 'contacted'],
    ['concepts_requested', 'replied'], ['concepts_generated', 'concepts_requested'],
    ['concepts_sent', 'concepts_generated'], ['interested', 'concepts_sent'],
    ['won', 'interested']];
  var FUNNEL_CAMPAIGNS = { apparel: 'Apparel / Tees', ulwe: 'Ulwe Calls' };
  var CONTACTED_STATUSES = ['sent', 'replied', 'follow_up_due', 'interested', 'won', 'lost',
                            'not_interested', 'opted_out'];
  var OUTREACH_TERMINAL = ['won', 'lost', 'not_interested', 'opted_out'];

  function parseMs(v) {
    if (!v) return NaN;
    var t = Date.parse(String(v));
    return isNaN(t) ? NaN : t;
  }
  function localDayKey(ms) {
    var d = new Date(ms);
    return d.getFullYear() + '-' + (d.getMonth() + 1) + '-' + d.getDate();
  }
  function localDayStartMs(ms) {
    var d = new Date(ms);
    return new Date(d.getFullYear(), d.getMonth(), d.getDate()).getTime();
  }
  function pctVal(num, den) {
    if (!den) return null;
    return Math.round((num / den) * 1000) / 10;
  }
  function prospectById(pid) {
    return (S.prospects || []).filter(function (p) { return p.id === pid; })[0] || null;
  }
  function outreachEventsFor(pid) {
    return (S.outreachEvents || []).filter(function (e) { return e && e.prospect_id === pid; });
  }
  function eventTypesOf(events) {
    var t = {};
    (events || []).forEach(function (e) {
      if (!e) return;
      (t[e.event_type] = t[e.event_type] || []).push(e);
    });
    return t;
  }
  function sortedEventsByTime(events) {
    return (events || []).slice().sort(function (a, b) {
      var am = parseMs(a.occurred_at), bm = parseMs(b.occurred_at);
      if (isNaN(am) || isNaN(bm)) return String(a.occurred_at || '').localeCompare(String(b.occurred_at || ''));
      return am - bm;
    });
  }
  function preferredChannelFor(p) {
    var chans = (S.channels && S.channels[p.id]) || [];
    var kinds = chans.map(function (c) { return c.kind; });
    for (var i = 0; i < ['instagram', 'email', 'phone'].length; i++) {
      if (kinds.indexOf(['instagram', 'email', 'phone'][i]) >= 0) return ['instagram', 'email', 'phone'][i];
    }
    return 'email';
  }
  function deterministicDraft(p, sequence, step) {
    var name = (p && p.name || 'there').trim();
    var category = (p && p.category || '').trim();
    if (sequence === 'initial') {
      if (Number(step) === 1) {
        return 'hey ' + name + ' team, just following up on the note i sent a few days ' +
          'back. if the timing works id love to hear what you think about working on ' +
          'something for the brand. happy to share a couple of ideas whenever you are ready.';
      }
      return 'hey, quick bump in case my earlier note got buried. no pressure at all, just let ' +
        'me know if you would like me to put together a couple of direction ideas for ' + name + '.';
    }
    if (Number(step) === 1) {
      return 'hey, just checking if you had a look at the two directions i shared earlier for ' +
        name + '. curious which one feels closer to what you have in mind.';
    }
    var tail = category ? ' for ' + category : '';
    return 'hey, quick nudge on those two directions' + tail + '. if neither feels quite right, ' +
      'tell me what you would want different and i can take another pass. happy to talk it ' +
      'through on a quick call if that is easier.';
  }
  function followupIdFor(pid, sequence, step) {
    return 'fu:' + pid + ':' + sequence + ':' + Number(step);
  }
  function followupRowFor(pid, sequence, step) {
    var fid = followupIdFor(pid, sequence, step);
    return (S.followups || []).filter(function (f) { return f && f.followup_id === fid; })[0] || null;
  }

  function latestOutcomeNoResponse(events) {
    var last = null;
    sortedEventsByTime(events).forEach(function (e) {
      if (['no_response', 'reply_logged', 'interested', 'won', 'lost', 'not_interested',
           'opt_out'].indexOf(e.event_type) >= 0) last = e.event_type;
    });
    return last === 'no_response';
  }
  function scheduleFor(p, nowMs) {
    var now = nowMs || Date.now();
    var pid = p.id;
    var events = sortedEventsByTime(outreachEventsFor(pid));
    var types = eventTypesOf(events);
    var status = p.status || 'new';
    var replied = !!(types.reply_logged && types.reply_logged.length);
    var interestEv = !!(types.interested && types.interested.length);
    var noResp = latestOutcomeNoResponse(events);
    var terminalOutcome = OUTREACH_TERMINAL.indexOf(status) >= 0 ||
      !!(types.won && types.won.length) || !!(types.lost && types.lost.length) ||
      !!(types.not_interested && types.not_interested.length) ||
      !!(types.opt_out && types.opt_out.length) || noResp;
    var stopInitial = terminalOutcome || status === 'interested' || interestEv || replied;
    var csEvs = types.concepts_sent || [];
    var csTrigger = csEvs.length ? parseMs(csEvs[0].occurred_at) : NaN;
    var repliedAfterConcepts = false;
    if (!isNaN(csTrigger)) {
      repliedAfterConcepts = (types.reply_logged || []).some(function (e) {
        return parseMs(e.occurred_at) > parseMs(csEvs[0].occurred_at);
      });
    }
    var stopConcept = terminalOutcome || repliedAfterConcepts;
    var stop = stopInitial;
    var fmap = {};
    (S.followups || []).filter(function (f) { return f && f.prospect_id === pid; })
      .forEach(function (f) { fmap[f.sequence + ':' + Number(f.step)] = f; });
    var sentSkip = {};
    events.forEach(function (e) {
      if (e.event_type !== 'followup_sent' && e.event_type !== 'followup_skipped') return;
      var meta = e.metadata || {};
      var seq = meta.sequence;
      var step = Number(meta.step || e.sequence_no || 0);
      if (seq && step) sentSkip[seq + ':' + step] = parseMs(e.occurred_at);
    });
    Object.keys(fmap).forEach(function (k) {
      var f = fmap[k];
      if ((f.status === 'sent' || f.status === 'skipped') && sentSkip[k] === undefined) {
        var ts = parseMs(f.sent_at) || parseMs(f.updated_at);
        if (!isNaN(ts)) sentSkip[k] = ts;
      }
    });
    function snoozeOverride(seq, triggerMs, lastDoneMs) {
      var floor = Math.max(triggerMs || 0, lastDoneMs || 0);
      var best = null;
      events.forEach(function (e) {
        if (e.event_type !== 'snoozed' && e.event_type !== 'followup_scheduled') return;
        var meta = e.metadata || {};
        if (meta.sequence && meta.sequence !== seq) return;
        var due = parseMs(meta.due_date), occ = parseMs(e.occurred_at);
        if (isNaN(due) || isNaN(occ)) return;
        if (floor && occ < floor) return;
        if (!best || occ >= best[0]) best = [occ, due];
      });
      return best ? best[1] : null;
    }
    function dueState(dueMs, nowVal) {
      var dd = localDayKey(dueMs), nd = localDayKey(nowVal);
      if (dueMs <= nowVal) return dd < nd ? 'overdue' : (dd === nd ? 'due_today' : 'overdue');
      return dd === nd ? 'due_today' : 'upcoming';
    }
    function itemFor(kind, seq, step, triggerMs, days, lastDone) {
      var due = triggerMs + days * 86400000;
      var ov = snoozeOverride(seq, triggerMs, lastDone);
      if (ov !== null) due = ov;
      var f = fmap[seq + ':' + step];
      return { kind: kind, prospect_id: pid, campaign: p.campaign, name: p.name,
               status: status, sequence: seq, step: step,
               due_at: new Date(due).toISOString(), state: dueState(due, now),
               followup_id: followupIdFor(pid, seq, step),
               draft_ready: !!(f && f.draft_text), draft_text: (f && f.draft_text) || '',
               channel: (f && f.channel) || null };
    }
    var items = [];
    var initEvs = types.initial_message_sent || [];
    var trigger = initEvs.length ? parseMs(initEvs[0].occurred_at) : NaN;
    if (isNaN(trigger) && ((p.touch_count || 0) > 0 || CONTACTED_STATUSES.indexOf(status) >= 0) &&
        p.last_touch) trigger = parseMs(p.last_touch);
    if (!isNaN(trigger) && !stopInitial) {
      var lastDone = trigger;
      Object.keys(sentSkip).forEach(function (k) {
        if (k.indexOf('initial:') === 0 && !isNaN(sentSkip[k]) && sentSkip[k] > lastDone) lastDone = sentSkip[k];
      });
      var next = null;
      for (var i = 0; i < INITIAL_STEPS.length; i++) {
        if (sentSkip['initial:' + INITIAL_STEPS[i][0]] !== undefined) continue;
        next = INITIAL_STEPS[i]; break;
      }
      if (next) items.push(itemFor('initial_followup', 'initial', next[0], trigger, next[1], lastDone));
      var nrDue = trigger + NO_RESPONSE_DAY * 86400000;
      if (localDayKey(now) >= localDayKey(nrDue)) {
        items.push({ kind: 'no_response_due', prospect_id: pid, campaign: p.campaign,
          name: p.name, status: status, sequence: 'initial', step: null,
          due_at: new Date(nrDue).toISOString(), state: dueState(nrDue, now),
          followup_id: null, draft_ready: false, channel: null });
      }
    }
    if (!isNaN(csTrigger) && !stopConcept) {
      var lastDoneC = csTrigger;
      Object.keys(sentSkip).forEach(function (k) {
        if (k.indexOf('concept:') === 0 && !isNaN(sentSkip[k]) && sentSkip[k] > lastDoneC) lastDoneC = sentSkip[k];
      });
      var nextC = null;
      for (var j = 0; j < CONCEPT_STEPS.length; j++) {
        if (sentSkip['concept:' + CONCEPT_STEPS[j][0]] !== undefined) continue;
        nextC = CONCEPT_STEPS[j]; break;
      }
      if (nextC) items.push(itemFor('concept_followup', 'concept', nextC[0], csTrigger, nextC[1], lastDoneC));
      var decisionDue = csTrigger + CONCEPT_DECISION_DAY * 86400000;
      if (localDayKey(now) >= localDayKey(decisionDue)) {
        items.push({ kind: 'concept_decision', prospect_id: pid, campaign: p.campaign,
          name: p.name, status: status, sequence: 'concept', step: null,
          due_at: new Date(decisionDue).toISOString(), state: dueState(decisionDue, now),
          followup_id: null, draft_ready: false, channel: null });
      }
    }
    return { items: items, cancelled: stop, no_response: noResp, replied: replied,
             terminal: terminalOutcome };
  }

  function outreachStageOf(p) {
    var events = outreachEventsFor(p.id);
    var types = eventTypesOf(events);
    var reqs = (S.conceptRequests || []).filter(function (r) { return r && r.prospect_id === p.id; });
    var req = reqs.slice().sort(function (a, b) {
      return parseMs(b.requested_at) - parseMs(a.requested_at);
    })[0];
    if (p.status === 'won' || (types.won && types.won.length)) return 'won';
    if (p.status === 'lost' || p.status === 'not_interested' || p.status === 'opted_out' ||
        types.lost || types.not_interested || types.opt_out) return 'lost';
    if (latestOutcomeNoResponse(events)) return 'no_response';
    if (p.status === 'interested' || (types.interested && types.interested.length)) return 'interested';
    if (req && req.status === 'ready') return 'concepts_ready';
    if (req && (req.status === 'contacted' || req.status === 'completed')) return 'concepts_sent';
    if (types.concepts_sent && types.concepts_sent.length) return 'concepts_sent';
    if (req && (req.status === 'pending' || req.status === 'generating' || req.status === 'failed')) return 'concepts_pending';
    if (p.status === 'replied' || (types.reply_logged && types.reply_logged.length)) return 'replied';
    if (p.status === 'sent' || CONTACTED_STATUSES.indexOf(p.status) >= 0 || (p.touch_count || 0) > 0 ||
        (types.initial_message_sent && types.initial_message_sent.length)) return 'contacted';
    return 'new';
  }
  var STAGE_LABELS = { new: 'New', contacted: 'Contacted', replied: 'Replied',
    concepts_pending: 'Concepts pending', concepts_ready: 'Concepts ready',
    concepts_sent: 'Concepts sent', interested: 'Interested', won: 'Won', lost: 'Lost',
    no_response: 'No response' };

  function buildFunnelData(nowMs) {
    var now = nowMs || Date.now();
    var events = S.outreachEvents || [];
    var evBy = {}, actBy = {}, reqBy = {};
    events.forEach(function (e) { if (e && e.prospect_id) (evBy[e.prospect_id] = evBy[e.prospect_id] || []).push(e); });
    (S.activity || []).forEach(function (a) { if (a && a.prospect_id) (actBy[a.prospect_id] = actBy[a.prospect_id] || []).push(a); });
    (S.conceptRequests || []).forEach(function (r) { if (r && r.prospect_id) (reqBy[r.prospect_id] = reqBy[r.prospect_id] || []).push(r); });
    var nrMap = {};
    Object.keys(evBy).forEach(function (pid) {
      var last = null;
      sortedEventsByTime(evBy[pid]).forEach(function (e) {
        if (['no_response', 'reply_logged', 'interested', 'won', 'lost', 'not_interested',
             'opt_out'].indexOf(e.event_type) >= 0) last = e.event_type;
      });
      if (last === 'no_response') nrMap[pid] = true;
    });
    function setsFor(p) {
      var pid = p.id;
      var evs = evBy[pid] || [];
      var types = eventTypesOf(evs);
      var acts = actBy[pid] || [];
      var actKinds = acts.map(function (a) { return a.kind; });
      var reqs = reqBy[pid] || [];
      var status = p.status || 'new';
      var contacted = !!((types.initial_message_sent && types.initial_message_sent.length) ||
        (types.concepts_sent && types.concepts_sent.length) || actKinds.indexOf('contacted') >= 0 ||
        CONTACTED_STATUSES.indexOf(status) >= 0 || (p.touch_count || 0) > 0 || p.last_touch);
      var replied = !!((types.reply_logged && types.reply_logged.length) ||
        actKinds.indexOf('reply') >= 0 || status === 'replied');
      var conceptsReq = !!(reqs.length || (types.concept_requested && types.concept_requested.length));
      var conceptsGen = !!((types.concepts_generated && types.concepts_generated.length) ||
        reqs.some(function (r) { return (Number(r.latest_version) || 0) > 0 ||
          (r.concepts && r.concepts.length > 0); }));
      var conceptsSent = !!((types.concepts_sent && types.concepts_sent.length) ||
        reqs.some(function (r) { return r.status === 'contacted' || !!r.contacted_at; }));
      var interested = !!((types.interested && types.interested.length) ||
        status === 'interested' || status === 'won' || actKinds.indexOf('interested') >= 0 ||
        (types.won && types.won.length));
      var won = !!((types.won && types.won.length) || status === 'won');
      var lost = !!((types.lost && types.lost.length) ||
        (types.not_interested && types.not_interested.length) ||
        (types.opt_out && types.opt_out.length) ||
        ['lost', 'not_interested', 'opted_out'].indexOf(status) >= 0);
      return { all_prospects: true, contacted: contacted, replied: replied,
        concepts_requested: conceptsReq, concepts_generated: conceptsGen,
        concepts_sent: conceptsSent, interested: interested, won: won, lost: lost,
        no_response: !!nrMap[pid] };
    }
    var funnels = {}, metricsBy = {}, stagePass = {};
    Object.keys(FUNNEL_CAMPAIGNS).forEach(function (camp) {
      var plist = (S.prospects || []).filter(function (p) { return p.campaign === camp; });
      var counts = {}, pass = {}, lost = 0, nr = 0;
      FUNNEL_STAGES.forEach(function (st) { counts[st[0]] = 0; pass[st[0]] = {}; });
      plist.forEach(function (p) {
        var s = setsFor(p);
        FUNNEL_STAGES.forEach(function (st) { if (s[st[0]]) { counts[st[0]] += 1; pass[st[0]][p.id] = 1; } });
        if (s.lost) lost += 1;
        if (s.no_response) nr += 1;
      });
      stagePass[camp] = pass;
      var conversions = {};
      CONVERSION_PAIRS.forEach(function (pair) {
        conversions[pair[0]] = pctVal(counts[pair[0]], counts[pair[1]]);
      });
      funnels[camp] = { campaign: camp, label: FUNNEL_CAMPAIGNS[camp],
        stages: FUNNEL_STAGES.map(function (st) { return { key: st[0], label: st[1], count: counts[st[0]] }; }),
        counts: counts, conversions: conversions,
        overall_conversion_pct: pctVal(counts.won, counts.all_prospects),
        outcomes: { lost: lost, no_response: nr } };
      var campEvents = events.filter(function (e) { return e.campaign === camp; });
      var sched = [];
      plist.forEach(function (p) { sched = sched.concat(scheduleFor(p, now).items); });
      metricsBy[camp] = metricsFor(plist.length, campEvents, counts, conversions, sched, lost, nr);
    });
    var allCounts = {}, allPl = S.prospects || [], allSched = [];
    FUNNEL_STAGES.forEach(function (st) {
      allCounts[st[0]] = (funnels.apparel ? funnels.apparel.counts[st[0]] : 0) +
        (funnels.ulwe ? funnels.ulwe.counts[st[0]] : 0);
    });
    allPl.forEach(function (p) { allSched = allSched.concat(scheduleFor(p, now).items); });
    var allOutcomes = { lost: (funnels.apparel ? funnels.apparel.outcomes.lost : 0) +
      (funnels.ulwe ? funnels.ulwe.outcomes.lost : 0),
      no_response: (funnels.apparel ? funnels.apparel.outcomes.no_response : 0) +
      (funnels.ulwe ? funnels.ulwe.outcomes.no_response : 0) };
    var allConv = {};
    CONVERSION_PAIRS.forEach(function (pair) { allConv[pair[0]] = pctVal(allCounts[pair[0]], allCounts[pair[1]]); });
    var metrics = metricsFor(allPl.length, events, allCounts, allConv, allSched,
      allOutcomes.lost, allOutcomes.no_response);
    metrics.by_campaign = metricsBy;
    var periods = {};
    var dayStart = localDayStartMs(now);
    [['today', 0], ['7d', 7], ['30d', 30], ['all', null]].forEach(function (per) {
      var start = per[1] === null ? null : (per[1] === 0 ? dayStart : now - per[1] * 86400000);
      var rows = events.filter(function (e) {
        var ms = parseMs(e.occurred_at);
        if (isNaN(ms)) return false;
        if (start !== null && (ms < start || ms > now)) return false;
        return true;
      });
      periods[per[0]] = periodCounts(rows, start, now);
    });
    return { generated_at: new Date(now).toISOString(), funnels: funnels, metrics: metrics,
      metrics_by_campaign: metricsBy, periods: periods, schedule: allSched,
      daily_queue: buildDailyQueueJS(now), _stagePass: stagePass,
      counts: { outreach_events: events.length, followups: (S.followups || []).length } };
  }
  function metricsFor(total, events, counts, conversions, sched, lost, nr) {
    var evCount = {};
    (events || []).forEach(function (e) { evCount[e.event_type] = (evCount[e.event_type] || 0) + 1; });
    var follow = (sched || []).filter(function (s) { return s.kind === 'initial_followup' || s.kind === 'concept_followup'; });
    return {
      total_prospects: total,
      contacted_unique: counts.contacted,
      initial_messages_sent: evCount.initial_message_sent || 0,
      replies_received: evCount.reply_logged || 0,
      reply_rate_pct: pctVal(counts.replied, counts.contacted),
      concepts_requested: counts.concepts_requested,
      concepts_requested_events: evCount.concept_requested || 0,
      concepts_generated: counts.concepts_generated,
      concepts_generated_events: evCount.concepts_generated || 0,
      concepts_sent: counts.concepts_sent,
      concepts_sent_events: evCount.concepts_sent || 0,
      interested: counts.interested, won: counts.won, lost: lost, no_response: nr,
      followups_sent: evCount.followup_sent || 0,
      followups_overdue: follow.filter(function (s) { return s.state === 'overdue'; }).length,
      followups_due_today: follow.filter(function (s) { return s.state === 'due_today'; }).length,
      reply_rate_conversion_pct: conversions.replied === undefined ? null : conversions.replied,
      won_conversion_pct: pctVal(counts.won, total),
      event_counts: evCount
    };
  }
  function periodCounts(rows, start, now) {
    var c = {}, byCamp = { apparel: {}, ulwe: {} };
    rows.forEach(function (e) {
      c[e.event_type] = (c[e.event_type] || 0) + 1;
      if (byCamp[e.campaign]) byCamp[e.campaign][e.event_type] = (byCamp[e.campaign][e.event_type] || 0) + 1;
    });
    return { start: start === null ? null : new Date(start).toISOString(),
      end: new Date(now).toISOString(), events_total: rows.length,
      initial_messages_sent: c.initial_message_sent || 0, replies_received: c.reply_logged || 0,
      concepts_requested: c.concept_requested || 0, concepts_generated: c.concepts_generated || 0,
      concepts_copied: c.concepts_copied || 0, concepts_sent: c.concepts_sent || 0,
      followups_sent: c.followup_sent || 0, followups_copied: c.followup_copied || 0,
      initial_drafts_copied: c.initial_draft_copied || 0, interested: c.interested || 0,
      won: c.won || 0, lost: c.lost || 0, no_response: c.no_response || 0,
      by_type: c, by_campaign: byCamp };
  }
  function buildDailyQueueJS(nowMs) {
    var now = nowMs || Date.now();
    var sections = { initial_outreach: [], followups_overdue: [], followups_due_today: [],
      replies_awaiting: [], concepts_ready: [], concept_followups_due: [], snoozed_upcoming: [] };
    var rank = { overdue: 0, due_today: 1, upcoming: 2 };
    var reqBy = {};
    (S.conceptRequests || []).forEach(function (r) {
      if (r && r.prospect_id) (reqBy[r.prospect_id] = reqBy[r.prospect_id] || []).push(r);
    });
    (S.prospects || []).forEach(function (p) {
      var pid = p.id, events = outreachEventsFor(pid), types = eventTypesOf(events);
      var status = p.status || 'new';
      var contacted = !!((types.initial_message_sent && types.initial_message_sent.length) ||
        (types.concepts_sent && types.concepts_sent.length) ||
        CONTACTED_STATUSES.indexOf(status) >= 0 || (p.touch_count || 0) > 0 || p.last_touch);
      var terminal = OUTREACH_TERMINAL.indexOf(status) >= 0 || status === 'interested' ||
        !!(types.won && types.won.length) || !!(types.lost && types.lost.length) ||
        !!(types.no_response && types.no_response.length) ||
        !!(types.interested && types.interested.length) ||
        !!(types.not_interested && types.not_interested.length) ||
        !!(types.opt_out && types.opt_out.length) || latestOutcomeNoResponse(events);
      if (!contacted && !terminal) {
        sections.initial_outreach.push({ prospect_id: pid, campaign: p.campaign, name: p.name,
          stage: 'new', next_action: 'send initial outreach', due_at: null, state: 'due_today', channel: null });
      }
      if (types.reply_logged && types.reply_logged.length && !terminal &&
          !(reqBy[pid] || []).length && !conceptRequestPending(S.outbox, pid).length) {
        var lr = types.reply_logged[types.reply_logged.length - 1];
        sections.replies_awaiting.push({ prospect_id: pid, campaign: p.campaign, name: p.name,
          stage: 'replied', next_action: 'process reply / request concepts', due_at: lr.occurred_at,
          state: 'due_today', channel: lr.channel, outcome: (lr.metadata || {}).outcome || '' });
      }
      var ready = (reqBy[pid] || []).filter(function (r) { return r.status === 'ready'; });
      if (ready.length) {
        var r = ready[ready.length - 1];
        sections.concepts_ready.push({ prospect_id: pid, campaign: p.campaign, name: p.name,
          stage: 'concepts_ready', next_action: 'deliver concepts',
          due_at: r.contact_date || r.generated_at, state: 'due_today', channel: null, request_id: r.request_id });
      }
      var sched = scheduleFor(p, now);
      sched.items.forEach(function (it) {
        var item = Object.assign({}, it);
        item.next_action = { initial_followup: 'follow-up ' + it.step,
          concept_followup: 'concept follow-up ' + it.step,
          no_response_due: 'mark no response', concept_decision: 'decision after concepts'
        }[it.kind] || it.kind;
        if (it.kind === 'initial_followup' || it.kind === 'concept_followup') {
          if (it.sequence === 'concept') {
            if (it.state === 'overdue' || it.state === 'due_today') sections.concept_followups_due.push(item);
            else sections.snoozed_upcoming.push(item);
          } else if (it.state === 'overdue') sections.followups_overdue.push(item);
          else if (it.state === 'due_today') sections.followups_due_today.push(item);
          else sections.snoozed_upcoming.push(item);
        } else if (it.state === 'upcoming') sections.snoozed_upcoming.push(item);
        else if (it.state === 'overdue') sections.followups_overdue.push(item);
        else sections.followups_due_today.push(item);
      });
      var na = parseMs(p.next_action);
      if (!isNaN(na) && na > now && !terminal &&
          !sections.snoozed_upcoming.some(function (x) { return x.prospect_id === pid; })) {
        sections.snoozed_upcoming.push({ prospect_id: pid, campaign: p.campaign, name: p.name,
          stage: 'snoozed', next_action: 'custom follow-up date', due_at: p.next_action,
          state: na <= now ? 'overdue' : (localDayKey(na) === localDayKey(now) ? 'due_today' : 'upcoming'),
          channel: null, kind: 'custom_followup' });
      }
    });
    ['followups_overdue', 'followups_due_today', 'concept_followups_due', 'snoozed_upcoming']
      .forEach(function (k) {
        sections[k].sort(function (a, b) {
          var r = (rank[a.state] || 3) - (rank[b.state] || 3);
          if (r) return r;
          return String(a.due_at || '').localeCompare(String(b.due_at || '')) ||
            String(a.name || '').localeCompare(String(b.name || ''));
        });
      });
    return sections;
  }

  function timelineForProspect(p) {
    var events = outreachEventsFor(p.id);
    var mirrored = {};
    events.forEach(function (e) {
      var lid = (e.metadata || {}).legacy_activity_id;
      if (lid !== undefined && lid !== null) mirrored[String(lid)] = 1;
    });
    var out = events.map(function (e) {
      var meta = e.metadata || {};
      var detail = [];
      if (e.channel) detail.push('channel: ' + e.channel);
      if (meta.sequence && meta.step) detail.push('follow-up ' + meta.sequence + ' step ' + meta.step);
      if (meta.due_date) detail.push('due ' + meta.due_date);
      if (e.notes) detail.push(e.notes);
      return { id: e.event_uuid, type: e.event_type,
        label: OUTREACH_LABELS[e.event_type] || String(e.event_type).replace(/_/g, ' '),
        occurred_at: e.occurred_at, channel: e.channel, notes: e.notes,
        detail: detail.join(' · ') };
    });
    (S.activity || []).filter(function (a) {
      return a && a.prospect_id === p.id && !mirrored[String(a.id)];
    }).forEach(function (a) {
      var lab = { note: 'Note added', approved: 'Draft approved', correction: 'Correction',
        followup_scheduled: 'Follow-up scheduled', call_outcome: 'Call outcome' }[a.kind] ||
        String(a.kind || '').replace(/_/g, ' ');
      var detail = [];
      if (a.channel_kind) detail.push('channel: ' + a.channel_kind);
      if (a.outcome) detail.push(a.outcome);
      if (a.notes) detail.push(a.notes);
      out.push({ id: 'activity-' + a.id, type: a.kind, label: lab,
        occurred_at: a.occurred_at, channel: a.channel_kind, notes: a.notes,
        detail: detail.join(' · ') });
    });
    out.sort(function (a, b) {
      var am = parseMs(a.occurred_at), bm = parseMs(b.occurred_at);
      if (isNaN(am) || isNaN(bm)) return String(a.occurred_at || '').localeCompare(String(b.occurred_at || ''));
      return am - bm;
    });
    return out;
  }

  function appendLocalOutreachEvent(outboxUuid, uid, evType, p, fields) {
    fields = fields || {};
    var now = fields.occurred_at || new Date().toISOString();
    var row = {
      event_uuid: uid, prospect_id: p.id, campaign: p.campaign, event_type: evType,
      occurred_at: now, recorded_at: new Date().toISOString(), channel: fields.channel || null,
      draft_ref: fields.draft_ref || null, request_id: fields.request_id || null,
      sequence_no: fields.sequence_no === undefined ? null : fields.sequence_no,
      origin: 'mobile', device_id: (S.meta.cred && S.meta.cred.device_id) || null,
      notes: fields.notes || null, metadata: fields.metadata || {},
      _local: true, _outbox_uuid: outboxUuid
    };
    S.outreachEvents = (S.outreachEvents || []).filter(function (e) { return e.event_uuid !== uid; });
    S.outreachEvents.push(row);
    return D.put('outreach_events', row).then(function () { return row; });
  }
  async function queueOutreachEvent(type, p, payload, localEvents) {
    var ev = D.makeEvent(type, p.id, payload, Number(S.meta.cursor || 0));
    ev.attempts = 0; ev.last_error = null;
    S.outbox.push(ev);
    await D.put('outbox', ev);
    for (var i = 0; i < (localEvents || []).length; i++) {
      var le = localEvents[i];
      var uid = le.uid || (le.suffix ? ev.event_uuid + le.suffix : ev.event_uuid);
      await appendLocalOutreachEvent(ev.event_uuid, uid, le.type, p, le.fields || {});
    }
    return ev;
  }
  function localFollowupRowSync(p, sequence, step) {
    var fid = followupIdFor(p.id, sequence, step);
    var existing = (S.followups || []).filter(function (f) { return f && f.followup_id === fid; })[0];
    if (existing && existing.draft_text) return { row: existing, created: false };
    var now = new Date().toISOString();
    var row = existing || { followup_id: fid, prospect_id: p.id, campaign: p.campaign,
      sequence: sequence, step: Number(step), channel: preferredChannelFor(p),
      draft_text: '', status: 'pending', due_at: null, generated_at: null, copied_at: null,
      sent_at: null, origin: 'mobile', device_id: (S.meta.cred && S.meta.cred.device_id) || null,
      notes: null, updated_at: now, _local: true };
    row.draft_text = deterministicDraft(p, sequence, step);
    row.channel = row.channel || preferredChannelFor(p);
    row.status = 'draft_ready';
    row.generated_at = row.generated_at || now;
    row.updated_at = now;
    row._local = true;
    S.followups = (S.followups || []).filter(function (f) { return f.followup_id !== fid; });
    S.followups.push(row);
    return { row: row, created: !existing || !existing.draft_text };
  }

  /* ---------- v15 phone actions ---------- */
  async function copyInitialDraft(draft) {
    if (!draft || !S.current) return;
    var p = S.current;
    var channel = draft.kind === 'email' ? 'email' : 'instagram';
    copyTextOut(draft.body, 'draft copied');
    await queueOutreachEvent('initial_draft_copied', p, {
      draft_id: String(draft.id), channel: channel, occurred_at: new Date().toISOString()
    }, [{ type: 'initial_draft_copied', fields: {
      channel: channel, draft_ref: 'draft:' + draft.id, notes: '',
      metadata: { kind: draft.kind }
    } }]);
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function copyConceptSummaryEvent(p, requestId, text, idx, field, okMsg) {
    if (!text) { toast('nothing to copy', true); return; }
    copyTextOut(text, okMsg || 'summary copied');
    if (!requestId) return;
    await queueOutreachEvent('concepts_copied', p, {
      request_id: requestId, concept_index: idx, field: field || 'summary',
      channel: 'instagram', occurred_at: new Date().toISOString()
    }, [{ type: 'concepts_copied', fields: {
      request_id: requestId, channel: 'instagram',
      notes: field === 'followup' ? 'concept follow-up copied' : 'concept summary copied',
      metadata: { concept_index: idx === undefined ? null : idx, field: field || 'summary' }
    } }]);
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function copyFollowupFor(p, sequence, step) {
    if (!p) return;
    step = Number(step);
    var made = localFollowupRowSync(p, sequence, step);
    var row = made.row;
    copyTextOut(row.draft_text, sequence === 'concept' ? 'concept follow-up 1 copied' : 'follow-up copied');
    await D.put('followups', row);
    var logs = [];
    var hasGen = (S.outreachEvents || []).some(function (e) {
      return e.prospect_id === p.id && e.event_type === 'followup_draft_generated' &&
        e.draft_ref === row.followup_id;
    });
    if (made.created || !hasGen) {
      logs.push({ suffix: ':gen', type: 'followup_draft_generated', fields: {
        channel: row.channel, draft_ref: row.followup_id, sequence_no: step,
        occurred_at: row.generated_at, metadata: { sequence: sequence, step: step }
      } });
    }
    logs.push({ type: 'followup_copied', fields: {
      channel: row.channel, draft_ref: row.followup_id, sequence_no: step,
      occurred_at: new Date().toISOString(), metadata: { sequence: sequence, step: step }
    } });
    row.copied_at = new Date().toISOString();
    row.updated_at = row.copied_at;
    await D.put('followups', row);
    await queueOutreachEvent('followup_draft_copied', p, {
      sequence: sequence, step: step, draft_text: row.draft_text, channel: row.channel,
      occurred_at: new Date().toISOString()
    }, logs);
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function markFollowupSent(p, sequence, step) {
    if (!p) return;
    step = Number(step);
    var fid = followupIdFor(p.id, sequence, step);
    var row = followupRowFor(p.id, sequence, step);
    var now = new Date().toISOString();
    if (row && row.status === 'sent') { toast('already marked sent'); return; }
    if (row) { row.status = 'sent'; row.sent_at = now; row.updated_at = now; row._local = true;
      await D.put('followups', row); }
    p.touch_count = (Number(p.touch_count) || 0) + 1;
    p.last_touch = now; p._optimistic = true;
    await D.put('prospects', p);
    await queueOutreachEvent('followup_sent', p, {
      sequence: sequence, step: step, channel: (row && row.channel) || preferredChannelFor(p),
      occurred_at: now
    }, [{ type: 'followup_sent', fields: {
      channel: (row && row.channel) || preferredChannelFor(p), draft_ref: fid, sequence_no: step,
      occurred_at: now, metadata: { sequence: sequence, step: step }
    } }]);
    toast('follow-up marked sent');
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function skipFollowupFor(p, sequence, step) {
    if (!p) return;
    step = Number(step);
    var fid = followupIdFor(p.id, sequence, step);
    var row = followupRowFor(p.id, sequence, step);
    var now = new Date().toISOString();
    if (row && row.status === 'skipped') { toast('already skipped'); return; }
    if (row) { row.status = 'skipped'; row.updated_at = now; row._local = true; await D.put('followups', row); }
    await queueOutreachEvent('followup_skipped', p, {
      sequence: sequence, step: step, occurred_at: now
    }, [{ type: 'followup_skipped', fields: { draft_ref: fid, sequence_no: step,
      occurred_at: now, metadata: { sequence: sequence, step: step } } }]);
    toast('follow-up skipped');
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function snoozeProspect(p, dateIso, sequence, step) {
    if (!p || !dateIso) return;
    var now = new Date().toISOString();
    p.next_action = dateIso; p._optimistic = true;
    await D.put('prospects', p);
    await queueOutreachEvent('snooze', p, {
      date: dateIso, notes: 'snoozed on phone', sequence: sequence || undefined, step: step || undefined,
      channel: preferredChannelFor(p)
    }, [{ type: 'snoozed', fields: { channel: preferredChannelFor(p), occurred_at: now,
      metadata: { due_date: dateIso, sequence: sequence || null, step: step || null } } }]);
    toast('snoozed until ' + String(dateIso).slice(0, 10));
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function markNoResponseFor(p) {
    if (!p) return;
    var now = new Date().toISOString();
    p.next_action = null; p._optimistic = true;
    await D.put('prospects', p);
    await queueOutreachEvent('no_response', p, { occurred_at: now, notes: 'marked no response' },
      [{ type: 'no_response', fields: { occurred_at: now, notes: 'marked no response',
        metadata: { cancels_followups: true } } }]);
    toast('marked no response');
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function changeStageFor(p, target, notes) {
    if (!p || ['interested', 'won', 'lost', 'no_response'].indexOf(target) < 0) return;
    var now = new Date().toISOString();
    var from = p.status || 'new';
    if (target === 'interested' || target === 'won' || target === 'lost') {
      p.status = target; p._optimistic = true; await D.put('prospects', p);
    } else {
      p.next_action = null; p._optimistic = true; await D.put('prospects', p);
    }
    var logs = [];
    if (target === 'no_response') {
      logs.push({ type: 'no_response', fields: { occurred_at: now, notes: notes || '',
        metadata: { cancels_followups: true } } });
    } else {
      logs.push({ type: target, fields: { channel: preferredChannelFor(p), occurred_at: now,
        notes: notes || '', metadata: { status: target } } });
    }
    logs.push({ suffix: ':stage_changed', type: 'stage_changed', fields: {
      channel: preferredChannelFor(p), occurred_at: now, notes: notes || '',
      metadata: { from: from, to: target, action: 'fast_forward' }
    } });
    await queueOutreachEvent('stage_change', p, {
      status: target, notes: notes || '', occurred_at: now, channel: preferredChannelFor(p)
    }, logs);
    toast('stage set to ' + target.replace(/_/g, ' '));
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }
  async function logFeedbackFor(p, requestId, notes) {
    if (!p) return;
    var now = new Date().toISOString();
    await queueOutreachEvent('concept_feedback', p, {
      request_id: requestId || undefined, notes: notes, outcome: 'feedback',
      channel: preferredChannelFor(p), occurred_at: now
    }, [{ type: 'concept_feedback', fields: {
      request_id: requestId || null, channel: preferredChannelFor(p), occurred_at: now,
      notes: notes, metadata: { outcome: 'feedback' }
    } }]);
    toast('feedback logged');
    renderAll();
    if (S.session && !STATIC) syncNow(true);
  }

  /* ---------- v15 renders: funnel, daily queue, timeline ---------- */
  function renderFunnel() {
    var root = document.getElementById('funnel-view');
    if (!root) return;
    var now = Date.now();
    var data = buildFunnelData(now);
    var periods = [['today', 'Today'], ['7d', '7 days'], ['30d', '30 days'], ['all', 'All time']];
    var perName = S.funnelPeriod || 'all';
    var per = data.periods[perName] || {};
    function pctText(v) { return (v === null || v === undefined) ? '—' : v + '%'; }
    var html = '<div class="funnel-periods">' + periods.map(function (x) {
      return '<button class="btn' + (perName === x[0] ? ' primary' : '') +
        '" data-act="funnel-period" data-period="' + x[0] + '">' + x[1] + '</button>';
    }).join('') + '</div>' +
      '<p class="muted small">Stage totals are unique prospects (all time). Period only changes activity counts.</p>';
    ['apparel', 'ulwe'].forEach(function (camp) {
      var f = data.funnels[camp];
      var max = Math.max.apply(null, f.stages.map(function (s) { return s.count; }).concat([1]));
      html += '<div class="card funnel-card funnel-' + camp + '"><h3>' + esc(f.label) + '</h3>' +
        f.stages.map(function (s, i) {
          var conv = i === 0 ? '' : '<span class="funnel-conv">' + esc(pctText(f.conversions[s.key])) + '</span>';
          return '<button class="funnel-row" data-act="funnel-stage" data-camp="' + camp +
            '" data-stage="' + esc(s.key) + '"><span class="fl">' + esc(s.label) + '</span>' +
            '<span class="fbar"><i style="width:' + Math.round(s.count / max * 100) + '%"></i></span>' +
            '<span class="fn">' + s.count + '</span>' + conv + '</button>';
        }).join('') +
        '<div class="meta2 muted">Overall conversion ' + esc(pctText(f.overall_conversion_pct)) +
        ' to won · Lost ' + f.outcomes.lost + ' · No response ' + f.outcomes.no_response + '</div></div>';
    });
    var m = data.metrics || {};
    var metricRows = [
      ['Total prospects', m.total_prospects], ['Contacted unique', m.contacted_unique],
      ['Initial messages sent', m.initial_messages_sent], ['Replies received', m.replies_received],
      ['Reply rate', pctText(m.reply_rate_pct)], ['Concepts requested', m.concepts_requested],
      ['Concepts generated', m.concepts_generated], ['Concepts actually sent', m.concepts_sent],
      ['Interested', m.interested], ['Won', m.won], ['Lost', m.lost],
      ['No response', m.no_response], ['Follow-ups sent', m.followups_sent],
      ['Follow-ups overdue', m.followups_overdue], ['Follow-ups due today', m.followups_due_today]
    ];
    html += '<div class="card"><h3>Metrics</h3><div class="metric-grid">' +
      metricRows.map(function (x) {
        return '<div class="metric"><b>' + esc(String(x[1] === null || x[1] === undefined ? 0 : x[1])) +
          '</b><span>' + esc(x[0]) + '</span></div>';
      }).join('') + '</div></div>';
    html += '<div class="card"><h3>Activity · ' + esc(perName === 'all' ? 'all time' : perName) +
      '</h3><div class="metric-grid">' +
      [['Events', per.events_total], ['Initial sent', per.initial_messages_sent],
       ['Replies', per.replies_received], ['Concepts requested', per.concepts_requested],
       ['Concepts generated', per.concepts_generated], ['Concepts sent', per.concepts_sent],
       ['Follow-ups sent', per.followups_sent], ['Drafts copied', per.initial_drafts_copied],
       ['Concepts copied', per.concepts_copied], ['Won', per.won], ['Lost', per.lost],
       ['No response', per.no_response]
      ].map(function (x) {
        return '<div class="metric"><b>' + esc(String(x[1] === null || x[1] === undefined ? 0 : x[1])) +
          '</b><span>' + esc(x[0]) + '</span></div>';
      }).join('') + '</div></div>';
    root.innerHTML = html;
  }
  function openFunnelStage(campaign, stage) {
    if (!FUNNEL_CAMPAIGNS[campaign]) return;
    S.campaign = campaign; S.q = ''; S.stageFilter = stage;
    var qel = $('#q'); if (qel) qel.value = '';
    var sel = $('#f-status'); if (sel) sel.value = '';
    show('list');
  }
  function funnelMatchesStage(p, stage) {
    var pass = buildFunnelData(Date.now())._stagePass || {};
    return !!(pass[p.campaign] && pass[p.campaign][stage] && pass[p.campaign][stage][p.id]);
  }
  function renderTimelineCard(p) {
    var rows = timelineForProspect(p);
    if (!rows.length) return '<div class="card"><h3>Activity timeline</h3><p class="muted small">no recorded actions yet</p></div>';
    return '<div class="card"><h3>Activity timeline</h3><div class="timeline">' +
      rows.map(function (x) {
        return '<div class="tl-item"><div class="tl-dot"></div><div><strong>' + esc(x.label) +
          '</strong><div class="meta2 muted">' + fmt(x.occurred_at) +
          (x.detail ? ' · ' + esc(x.detail) : '') + '</div></div></div>';
      }).join('') + '</div></div>';
  }
  function renderDailyQueue() {
    var root = document.getElementById('queue-sections');
    if (!root) return;
    var q = buildDailyQueueJS(Date.now());
    function cardHead(it, title) {
      return '<div class="q-card"><div class="q-head"><strong>' + esc(it.name || it.prospect_id) +
        '</strong><span class="badge">' + esc(it.campaign || '') + '</span></div>' +
        '<div class="meta2 muted">' + esc(title || it.stage || '') +
        (it.due_at ? ' · due ' + fmt(it.due_at) : '') +
        (it.channel ? ' · ' + esc(it.channel) : '') + '</div>' +
        '<div class="actions">';
    }
    function cardFoot() { return '</div></div>'; }
    function openBtn(pid) {
      return '<button class="btn" data-act="today-open-prospect" data-id="' + esc(pid) + '">Open</button>';
    }
    function followupCards(items, title) {
      return items.slice(0, 6).map(function (it) {
        var btns = openBtn(it.prospect_id);
        if (it.kind === 'initial_followup' || it.kind === 'concept_followup') {
          btns += '<button class="btn primary" data-act="q-copy-followup" data-id="' + esc(it.prospect_id) +
            '" data-seq="' + esc(it.sequence) + '" data-step="' + esc(it.step) + '">Copy follow-up ' + esc(it.step) + '</button>' +
            '<button class="btn" data-act="q-mark-followup-sent" data-id="' + esc(it.prospect_id) +
            '" data-seq="' + esc(it.sequence) + '" data-step="' + esc(it.step) + '">Mark sent</button>' +
            '<button class="btn" data-act="q-skip-followup" data-id="' + esc(it.prospect_id) +
            '" data-seq="' + esc(it.sequence) + '" data-step="' + esc(it.step) + '">Skip</button>';
        } else if (it.kind === 'no_response_due') {
          btns += '<button class="btn bad" data-act="q-no-response" data-id="' + esc(it.prospect_id) + '">Mark no response</button>';
        } else if (it.kind === 'concept_decision') {
          btns += '<button class="btn ok" data-act="q-stage" data-id="' + esc(it.prospect_id) + '" data-target="won">Mark won</button>' +
            '<button class="btn bad" data-act="q-stage" data-id="' + esc(it.prospect_id) + '" data-target="lost">Mark lost</button>';
        }
        btns += '<button class="btn" data-act="q-snooze" data-id="' + esc(it.prospect_id) +
          '" data-seq="' + esc(it.sequence || '') + '" data-step="' + esc(it.step || '') + '">Snooze</button>';
        return cardHead(it, it.next_action || title) + btns + cardFoot();
      }).join('') + (items.length > 6 ? '<p class="muted small">+' + (items.length - 6) + ' more</p>' : '');
    }
    var html = '';
    var sections = [
      ['initial_outreach', 'Initial outreach to send', q.initial_outreach.length,
        q.initial_outreach.slice(0, 6).map(function (it) {
          var btns = openBtn(it.prospect_id);
          var drafts = (S.drafts || []).filter(function (d) { return d.prospect_id === it.prospect_id; });
          drafts.forEach(function (d) {
            var label = d.kind === 'email' ? 'Copy email draft' : 'Copy IG draft';
            btns += '<button class="btn" data-act="q-copy-initial" data-id="' + esc(it.prospect_id) +
              '" data-draft="' + esc(d.id) + '">' + label + '</button>';
          });
          btns += '<button class="btn primary" data-act="q-mark-contacted" data-id="' + esc(it.prospect_id) + '">Mark contacted</button>';
          return cardHead(it, 'send initial outreach') + btns + cardFoot();
        }).join('') + (q.initial_outreach.length > 6 ? '<p class="muted small">+' + (q.initial_outreach.length - 6) + ' more</p>' : '')],
      ['followups_overdue', 'Follow-ups overdue', q.followups_overdue.length,
        followupCards(q.followups_overdue, 'follow-ups overdue')],
      ['followups_due_today', 'Follow-ups due today', q.followups_due_today.length,
        followupCards(q.followups_due_today, 'follow-ups due today')],
      ['replies_awaiting', 'Replies awaiting processing', q.replies_awaiting.length,
        q.replies_awaiting.slice(0, 6).map(function (it) {
          var btns = openBtn(it.prospect_id) +
            '<button class="btn primary" data-act="q-request-concepts" data-id="' + esc(it.prospect_id) + '">Request concepts</button>' +
            '<button class="btn" data-act="q-stage" data-id="' + esc(it.prospect_id) + '" data-target="interested">Mark interested</button>' +
            '<button class="btn" data-act="q-note" data-id="' + esc(it.prospect_id) + '">Add note</button>';
          return cardHead(it, 'process reply') + btns + cardFoot();
        }).join('')],
      ['concepts_ready', 'Concepts ready to deliver', q.concepts_ready.length,
        q.concepts_ready.length ? '<div class="q-card q-integrated"><div class="meta2 muted">' +
          q.concepts_ready.length + ' concepts ready · ' +
          q.concepts_ready.slice(0, 8).map(function (it) { return esc(it.name); }).join(', ') +
          '. Full action cards are in the urgent section above.</div><div class="actions">' +
          '<button class="btn" data-act="scroll-urgent">Go to urgent concepts</button></div></div>' : ''],
      ['concept_followups_due', 'Concept follow-ups due', q.concept_followups_due.length,
        followupCards(q.concept_followups_due, 'concept follow-ups due')],
      ['snoozed_upcoming', 'Snoozed / upcoming actions', q.snoozed_upcoming.length,
        followupCards(q.snoozed_upcoming, 'upcoming actions')]
    ];
    sections.forEach(function (sec) {
      html += '<div class="q-section" data-qsection="' + sec[0] + '"><h3>' + esc(sec[1]) +
        ' <span class="q-count">' + sec[2] + '</span></h3>' +
        (sec[2] ? sec[3] : '<p class="muted small">none</p>') + '</div>';
    });
    root.innerHTML = html;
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
    if (S.view === 'funnel') renderFunnel();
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
      var pp = prospectById(rec.prospect_id) || S.current ||
        { id: rec.prospect_id, campaign: 'apparel', status: 'new', name: rec.prospect_id };
      if (status === 'contacted') {
        await appendLocalOutreachEvent(ev.event_uuid, ev.event_uuid, 'concepts_sent', pp, {
          request_id: requestId, channel: preferredChannelFor(pp), occurred_at: now,
          notes: 'concepts marked sent on phone', metadata: { source: 'concept_status' }
        });
      } else {
        await appendLocalOutreachEvent(ev.event_uuid, ev.event_uuid, 'concept_completed', pp, {
          request_id: requestId, occurred_at: now, notes: 'concept request marked completed',
          metadata: { source: 'concept_status' }
        });
      }
      toast((status === 'contacted' ? 'marked concepts sent' : 'marked completed') +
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
    renderDailyQueue();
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
    var pass = S.stageFilter ? (buildFunnelData(Date.now())._stagePass || {}) : null;
    var rows = S.prospects.filter(function (p) {
      var stageOk = true;
      if (S.stageFilter) {
        stageOk = !!(pass[S.campaign] && pass[S.campaign][S.stageFilter] &&
                     pass[S.campaign][S.stageFilter][p.id]);
      }
      return p.campaign === S.campaign && D.matches(p, S.q) && stageOk &&
        (!$('#f-status').value || p.status === $('#f-status').value);
    }).slice(0, 400);
    var note = $('#list-note');
    if (note) {
      if (S.stageFilter) {
        note.hidden = false;
        note.innerHTML = 'filtered stage: ' + esc(String(S.stageFilter).replace(/_/g, ' ')) +
          ' <button class="btn" data-act="clear-stage-filter">clear</button>';
      } else {
        note.hidden = true; note.innerHTML = '';
      }
    }
    $('#rows').innerHTML = rows.map(function (p) {
      return '<button class="row" data-open="' + esc(p.id) + '">' +
        '<span><span class="nm">' + esc(p.name) + '</span>' +
        '<div class="meta">' + esc(p.country || p.region || '') +
        (p.fit != null ? ' · fit ' + p.fit : '') +
        ' · ' + esc(STAGE_LABELS[outreachStageOf(p)] || 'new') + '</div></span>' +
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
        '<footer><button class="btn" data-act="copy-initial-draft" data-draft-id="' +
        esc(d.id) + '" data-copy="' + esc(d.body) + '">copy draft</button>' + mail + '</footer></div>';
    }).join('');

    var stage = outreachStageOf(p);
    var status = '<div class="card"><h3>' + esc(p.name) + '</h3>' +
      '<div class="meta2 muted">' + esc(p.campaign) + (p.country ? ' · ' + esc(p.country) : '') +
      (p.fit != null ? ' · fit ' + esc(p.fit) : '') + '</div>' +
      '<div class="kv"><span class="k">stage</span><span>' + esc(STAGE_LABELS[stage] || stage) + '</span></div>' +
      '<div class="kv"><span class="k">status</span><span>' + esc(p.status) +
        (p._optimistic ? ' · waiting for PC' : '') + '</span></div>' +
      '<div class="kv"><span class="k">follow up</span><span>' + fmt(p.next_action) + '</span></div>' +
      '<div class="kv"><span class="k">last touch</span><span>' + fmt(p.last_touch) + '</span></div>' +
      (p.fit_reason ? '<div class="kv"><span class="k">why</span><span>' + esc(p.fit_reason) + '</span></div>' : '') +
      '<div class="actions">' + links + '</div></div>';

    var conceptPending = conceptRequestPending(S.outbox, p.id);
    var conceptHtml = renderConceptRequestCard(p);

    var nextButtons = '';
    function addBtn(act, label, extra, cls) {
      return '<button class="btn' + (cls ? ' ' + cls : '') + '" data-act="' + act + '"' +
        (extra || '') + '>' + label + '</button>';
    }
    var emailDraft = drafts.filter(function (d) { return d.kind === 'email'; })[0];
    var igDraft = drafts.filter(function (d) { return d.kind !== 'email'; })[0];
    if (stage === 'new') {
      if (igDraft) nextButtons += addBtn('copy-initial-draft', 'Copy initial Instagram draft',
        ' data-draft-id="' + esc(igDraft.id) + '" data-copy="' + esc(igDraft.body) + '"', 'primary');
      if (emailDraft) nextButtons += addBtn('copy-initial-draft', 'Copy email draft',
        ' data-draft-id="' + esc(emailDraft.id) + '" data-copy="' + esc(emailDraft.body) + '"', 'primary');
      nextButtons += addBtn('contacted', 'Mark contacted', '', 'ok');
    } else if (stage === 'contacted') {
      nextButtons += addBtn('reply', 'Log reply') +
        addBtn('copy-followup', 'Copy follow-up 1', ' data-seq="initial" data-step="1"') +
        addBtn('copy-followup', 'Copy follow-up 2', ' data-seq="initial" data-step="2"') +
        addBtn('snooze', 'Snooze') +
        addBtn('mark-no-response', 'Mark no response', '', 'bad');
    } else if (stage === 'replied') {
      nextButtons += addBtn('concept-request', 'Request concepts', '', 'primary') +
        addBtn('interest', 'Mark interested') + addBtn('note', 'Add note');
    } else if (stage === 'concepts_ready' || stage === 'concepts_pending') {
      nextButtons += addBtn('snooze', 'Snooze');
    } else if (stage === 'concepts_sent') {
      nextButtons += addBtn('copy-followup', 'Copy concept follow-up 1',
          ' data-seq="concept" data-step="1"', 'primary') +
        addBtn('copy-followup', 'Copy concept follow-up 2',
          ' data-seq="concept" data-step="2"', 'primary') +
        addBtn('log-feedback', 'Log feedback') + addBtn('snooze', 'Snooze') +
        addBtn('stage-quick', 'Mark won', ' data-target="won"', 'ok') +
        addBtn('stage-quick', 'Mark lost', ' data-target="lost"', 'bad');
    } else if (stage === 'interested') {
      nextButtons += addBtn('stage-quick', 'Mark won', ' data-target="won"', 'ok') +
        addBtn('stage-quick', 'Mark lost', ' data-target="lost"', 'bad') +
        addBtn('note', 'Add note');
    } else if (stage === 'no_response') {
      nextButtons += addBtn('stage-quick', 'Mark interested', ' data-target="interested"') +
        addBtn('stage-quick', 'Mark lost', ' data-target="lost"', 'bad');
    }
    var nextSchedule = scheduleFor(p, Date.now()).items.filter(function (it) {
      return it.kind === 'initial_followup' || it.kind === 'concept_followup';
    })[0];
    var skipBtn = nextSchedule ? addBtn('skip-upcoming', 'Skip next follow-up',
      ' data-seq="' + esc(nextSchedule.sequence) + '" data-step="' + esc(nextSchedule.step) + '"') : '';
    var stageControls = '<div class="stage-controls">' +
      '<select id="stage-select"><option value="">change stage…</option>' +
      '<option value="interested">Interested</option><option value="won">Won</option>' +
      '<option value="lost">Lost</option><option value="no_response">No response</option></select>' +
      '<input id="stage-date" type="date" aria-label="custom next action date">' +
      '<button class="btn" data-act="apply-stage">Apply stage</button>' +
      '<button class="btn" data-act="custom-date">Set next action date</button>' + skipBtn +
      '</div>';
    var actionPanel = '<div class="card"><h3>Next actions</h3>' +
      '<div class="actions">' + (nextButtons || '<span class="muted small">no pending actions</span>') +
      '</div>' + stageControls + '</div>';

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

    $('#prospect-detail').innerHTML = status + conceptHtml + actionPanel + draftHtml + actionButtons +
      renderTimelineCard(p) +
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
    ['today', 'campaigns', 'list', 'prospect', 'activity', 'sync', 'funnel'].forEach(function (v) {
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
    if (t.dataset && t.dataset.camp && !t.dataset.act) {
      S.campaign = t.dataset.camp; S.q = ''; S.stageFilter = null; show('list'); return;
    }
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
    if (t.dataset && t.dataset.act === 'copy-initial-draft') {
      if (!S.current) S.current = S.prospects.filter(function (p) { return p.id === t.dataset.id; })[0];
      var pdraft = (S.drafts || []).filter(function (d) {
        return d && String(d.id) === String(t.dataset.draftId);
      })[0];
      return copyInitialDraft(pdraft);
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
      var reqIdS = cds && cds.record ? cds.record.request_id : null;
      return copyConceptSummaryEvent(S.current, reqIdS,
        cds && cds.summaries ? cds.summaries[sidx] : '', sidx, 'summary', 'summary copied');
    }
    if (t.dataset && t.dataset.act === 'concept-copy-followup') {
      var cdf = S.current ? conceptDisplayFor(S.current.id) : null;
      var reqIdF = cdf && cdf.record ? cdf.record.request_id : null;
      return copyConceptSummaryEvent(S.current, reqIdF,
        cdf && cdf.followup ? cdf.followup : '', null, 'followup', 'follow-up copied');
    }
    if (t.dataset && t.dataset.act) { doAction(t.dataset.act, t); return; }
  });

  document.addEventListener('input', function (e) {
    if (e.target.id === 'q') { S.q = e.target.value; renderList(); }
    if (e.target.id === 'q-activity') { renderActivity(); }
  });
  document.addEventListener('change', function (e) {
    if (e.target.id === 'f-status') { S.stageFilter = null; renderList(); }
  });

  function doAction(act, el) {
    var dset = (el && el.dataset) || {};
    if (act === 'today-view-concepts' || act === 'today-open-prospect') {
      return openProspectConcept(dset.id);
    }
    if (act === 'today-copy-summary' || act === 'today-copy-followup') {
      var rid = dset.id;
      var idx = act === 'today-copy-summary' ? Number(dset.idx || 0) : null;
      var field = act === 'today-copy-summary' ? 'summary' : 'followup';
      var rec = (S.conceptRequests || []).filter(function (r) { return r && r.request_id === rid; })[0];
      var pp = rec ? prospectById(rec.prospect_id) : null;
      var txt = act === 'today-copy-summary' ? (rec && rec.summaries ? rec.summaries[idx] : '')
        : (rec && rec.followup_draft ? rec.followup_draft : '');
      return copyConceptSummaryEvent(pp, rid, txt, idx, field,
        act === 'today-copy-summary' ? 'summary copied' : 'follow-up copied');
    }
    if (act === 'today-mark-contacted') {
      return markConceptStatus(dset.id, 'contacted');
    }
    if (act === 'today-mark-completed') {
      return markConceptStatus(dset.id, 'completed');
    }
    if (act === 'funnel-period') {
      S.funnelPeriod = dset.period || 'all'; renderFunnel(); return;
    }
    if (act === 'funnel-stage') {
      openFunnelStage(dset.camp, dset.stage); return;
    }
    if (act === 'clear-stage-filter') {
      S.stageFilter = null; renderList(); return;
    }
    if (act === 'scroll-urgent') {
      var us = document.querySelector ? document.querySelector('.urgent-sec') : null;
      if (us && us.scrollIntoView) us.scrollIntoView();
      return;
    }
    if (act === 'concept-mark-sent') {
      return markConceptStatus(dset.id, 'contacted');
    }
    if (act === 'q-copy-followup') {
      return copyFollowupFor(prospectById(dset.id), dset.seq, dset.step);
    }
    if (act === 'q-mark-followup-sent') {
      return markFollowupSent(prospectById(dset.id), dset.seq, dset.step);
    }
    if (act === 'q-skip-followup') {
      if (!confirm('Skip this follow-up? Nothing is sent or recorded as sent.')) return;
      return skipFollowupFor(prospectById(dset.id), dset.seq, dset.step);
    }
    if (act === 'q-snooze' || act === 'snooze') {
      var sp = dset.id ? prospectById(dset.id) : S.current;
      if (!sp) return;
      var defDate = new Date(Date.now() + 86400000).toISOString().slice(0, 10);
      var sd = prompt('snooze until (YYYY-MM-DD)', defDate);
      if (!sd) return;
      return snoozeProspect(sp, sd + 'T10:00:00+05:30', dset.seq || null,
        dset.step ? Number(dset.step) : null);
    }
    if (act === 'q-no-response' || act === 'mark-no-response') {
      var np = dset.id ? prospectById(dset.id) : S.current;
      if (!np) return;
      if (!confirm('Mark ' + np.name + ' as no response? Follow-ups will stop.')) return;
      return markNoResponseFor(np);
    }
    if (act === 'q-request-concepts') {
      return requestConcepts(prospectById(dset.id));
    }
    if (act === 'q-note') {
      var qp = prospectById(dset.id); if (!qp) return;
      var qn = prompt('note'); if (!qn) return;
      S.current = qp; return record('note', { notes: qn });
    }
    if (act === 'q-copy-initial') {
      var cp = prospectById(dset.id); if (!cp) return;
      S.current = cp;
      var cdraft = (S.drafts || []).filter(function (d) {
        return d && String(d.id) === String(dset.draft);
      })[0];
      return copyInitialDraft(cdraft);
    }
    if (act === 'q-mark-contacted') {
      var mp = prospectById(dset.id); if (!mp) return;
      S.current = mp;
      var mchans = S.channels[mp.id] || [];
      var mkind = (mchans.filter(function (c) { return c.kind === 'email'; })[0]) ? 'email'
        : (mp.campaign === 'ulwe' ? 'phone' : 'instagram');
      return record('contacted', { channel: mkind });
    }
    if (act === 'q-stage' || act === 'stage-quick') {
      var stp = dset.id ? prospectById(dset.id) : S.current;
      if (!stp) return;
      var target = dset.target;
      if (!target) return;
      if (['won', 'lost'].indexOf(target) >= 0 &&
          !confirm('Mark ' + stp.name + ' as ' + target + '? Pending follow-ups will stop.')) return;
      return changeStageFor(stp, target, 'changed on phone');
    }
    if (act === 'apply-stage') {
      if (!S.current) return;
      var selEl = document.querySelector ? document.querySelector('#stage-select') : null;
      var target2 = selEl ? selEl.value : '';
      if (!target2) { toast('choose a stage first', true); return; }
      if (['won', 'lost', 'no_response'].indexOf(target2) >= 0 &&
          !confirm('Change stage to ' + target2.replace(/_/g, ' ') + '? Pending reminders will be cancelled.')) return;
      return changeStageFor(S.current, target2, 'changed on phone');
    }
    if (act === 'custom-date') {
      if (!S.current) return;
      var dateEl = document.querySelector ? document.querySelector('#stage-date') : null;
      var dv = dateEl && dateEl.value ? dateEl.value : prompt('next action date (YYYY-MM-DD)',
        new Date(Date.now() + 86400000).toISOString().slice(0, 10));
      if (!dv) return;
      return snoozeProspect(S.current, dv + 'T10:00:00+05:30', null, null);
    }
    if (act === 'skip-upcoming') {
      if (!S.current) return;
      if (!confirm('Skip this upcoming follow-up?')) return;
      return skipFollowupFor(S.current, dset.seq, dset.step);
    }
    if (act === 'log-feedback') {
      if (!S.current) return;
      var fn = prompt('feedback note');
      if (!fn) return;
      var fid = dset.id || ((conceptDisplayFor(S.current.id) || {}).record || {}).request_id || null;
      return logFeedbackFor(S.current, fid, fn);
    }
    if (!S.current) return;
    var p = S.current;
    if (act === 'concept-request') return requestConcepts();
    if (act === 'copy-followup') return copyFollowupFor(p, dset.seq, dset.step);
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
                         renderFunnel: renderFunnel, renderDailyQueue: renderDailyQueue,
                         copyFollowupFor: copyFollowupFor, markFollowupSent: markFollowupSent,
                         snoozeProspect: snoozeProspect, markNoResponseFor: markNoResponseFor,
                         changeStageFor: changeStageFor, logFeedbackFor: logFeedbackFor,
                         copyInitialDraft: copyInitialDraft,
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
                                      OVERVIEW_CAMPAIGNS: OVERVIEW_CAMPAIGNS,
                                      scheduleFor: scheduleFor,
                                      buildFunnelData: buildFunnelData,
                                      buildDailyQueueJS: buildDailyQueueJS,
                                      outreachStageOf: outreachStageOf,
                                      timelineForProspect: timelineForProspect,
                                      deterministicDraft: deterministicDraft,
                                      downstreamFollowupId: followupIdFor,
                                      OUTREACH_EVENTS: OUTREACH_EVENTS,
                                      FUNNEL_STAGES: FUNNEL_STAGES } };
})();
