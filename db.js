/* Autopilot mobile - IndexedDB layer and pure helpers.
   No framework. Loaded by index.html and, for logic tests, by node. */
(function (root) {
  'use strict';

  var DB_NAME = 'autopilot-mobile';
  var DB_VERSION = 3;
  var STORES = {
    prospects: { keyPath: 'id' },
    channels: { keyPath: 'key' },
    drafts: { keyPath: 'id' },
    touches: { keyPath: 'id' },
    activity: { keyPath: 'uuid' },
    outbox: { keyPath: 'event_uuid' },
    conflicts: { keyPath: 'id' },
    concept_requests: { keyPath: 'request_id' },
    outreach_events: { keyPath: 'event_uuid' },
    followups: { keyPath: 'followup_id' },
    meta: { keyPath: 'key' }
  };

  var dbp = null;

  function open() {
    if (dbp) return dbp;
    dbp = new Promise(function (resolve, reject) {
      var req = indexedDB.open(DB_NAME, DB_VERSION);
      req.onupgradeneeded = function (ev) {
        var db = ev.target.result;
        Object.keys(STORES).forEach(function (name) {
          if (!db.objectStoreNames.contains(name)) {
            var s = db.createObjectStore(name, { keyPath: STORES[name].keyPath });
            if (name === 'prospects') { s.createIndex('campaign', 'campaign'); }
            if (name === 'channels') { s.createIndex('prospect_id', 'prospect_id'); }
            if (name === 'drafts') { s.createIndex('prospect_id', 'prospect_id'); }
            if (name === 'activity') { s.createIndex('prospect_id', 'prospect_id'); }
            if (name === 'outbox') { s.createIndex('state', 'state'); }
            if (name === 'concept_requests') { s.createIndex('prospect_id', 'prospect_id'); }
            if (name === 'outreach_events') { s.createIndex('prospect_id', 'prospect_id'); }
            if (name === 'followups') { s.createIndex('prospect_id', 'prospect_id'); }
          }
        });
      };
      req.onsuccess = function (ev) { resolve(ev.target.result); };
      req.onerror = function () { reject(req.error); };
    });
    return dbp;
  }

  function withStore(name, mode, fn) {
    return open().then(function (db) {
      return new Promise(function (resolve, reject) {
        var t = db.transaction(name, mode);
        var store = t.objectStore(name);
        var out;
        try { out = fn(store); } catch (e) { reject(e); return; }
        t.oncomplete = function () { resolve(out && out.result !== undefined ? out.result : out); };
        t.onerror = function () { reject(t.error); };
        t.onabort = function () { reject(t.error); };
      });
    });
  }

  function putAll(name, rows) {
    return withStore(name, 'readwrite', function (store) {
      rows.forEach(function (r) { store.put(r); });
      return rows.length;
    });
  }
  function put(name, row) { return withStore(name, 'readwrite', function (s) { s.put(row); return row; }); }
  function getAll(name) {
    return withStore(name, 'readonly', function (s) {
      var req = s.getAll();
      var wrapper = { result: [] };
      req.onsuccess = function () { wrapper.result = req.result; };
      return wrapper;
    });
  }
  function getOne(name, key) {
    return withStore(name, 'readonly', function (s) {
      var req = s.get(key);
      var wrapper = { result: null };
      req.onsuccess = function () { wrapper.result = req.result || null; };
      return wrapper;
    });
  }
  function del(name, key) { return withStore(name, 'readwrite', function (s) { s.delete(key); return true; }); }
  function clear(name) { return withStore(name, 'readwrite', function (s) { s.clear(); return true; }); }

  /* ---------- pure helpers (unit tested) ---------- */

  function hlc(nowMs, counter, device) {
    var t = nowMs === undefined ? Date.now() : nowMs;
    var c = counter || 0;
    var d = (device || 'dev').slice(0, 6);
    return String(t).padStart(13, '0') + ':' + String(c).padStart(4, '0') + ':' + d;
  }

  function uuidv4() {
    if (root.crypto && root.crypto.randomUUID) return root.crypto.randomUUID();
    return 'xxxxxxxx-xxxx-4xxx-yxxx-xxxxxxxxxxxx'.replace(/[xy]/g, function (c) {
      var r = Math.random() * 16 | 0, v = c === 'x' ? r : (r & 0x3 | 0x8);
      return v.toString(16);
    });
  }

  var ALLOWED = {
    contacted: ['channel', 'outcome', 'notes', 'occurred_at'],
    reply: ['channel', 'outcome', 'notes'],
    call_outcome: ['outcome', 'notes', 'occurred_at'],
    note: ['notes'],
    followup: ['date', 'notes'],
    opt_out: ['notes'],
    interest: ['status', 'notes'],
    concept_request: ['requested_at', 'status', 'device_id'],
    concept_status: ['request_id', 'status', 'occurred_at', 'notes'],
    initial_draft_copied: ['draft_id', 'channel', 'occurred_at', 'notes'],
    concepts_copied: ['request_id', 'concept_index', 'field', 'channel', 'occurred_at', 'notes'],
    concept_feedback: ['request_id', 'notes', 'outcome', 'channel', 'occurred_at'],
    followup_draft_copied: ['sequence', 'step', 'draft_text', 'channel', 'occurred_at', 'notes'],
    followup_sent: ['sequence', 'step', 'channel', 'occurred_at', 'notes'],
    followup_skipped: ['sequence', 'step', 'notes', 'occurred_at'],
    snooze: ['date', 'notes', 'sequence', 'step', 'channel'],
    stage_change: ['status', 'notes', 'occurred_at', 'channel'],
    no_response: ['notes', 'occurred_at']
  };

  function makeEvent(type, prospectId, payload, baseSeq) {
    if (!ALLOWED[type]) throw new Error('event type not allowed on mobile: ' + type);
    var clean = {};
    Object.keys(payload || {}).forEach(function (k) {
      if (ALLOWED[type].indexOf(k) === -1) throw new Error('field not allowed: ' + k);
      clean[k] = payload[k];
    });
    return {
      event_uuid: uuidv4(),
      type: type,
      prospect_id: prospectId,
      payload: clean,
      hlc: hlc(),
      base_seq: baseSeq || 0,
      state: 'queued',
      attempts: 0,
      last_error: null,
      created_at: new Date().toISOString()
    };
  }

  function backoffMs(attempts) {
    return Math.min(300000, 2000 * Math.pow(2, Math.max(0, attempts - 1)));
  }

  function isEditable() { return false; }   /* drafts and master data are never editable here */

  function matches(p, q) {
    if (!q) return true;
    var blob = [p.name, p.country, p.category, p.region, p.status, p.website,
                p.fit === null ? '' : p.fit].join(' ').toLowerCase();
    return blob.indexOf(q.toLowerCase()) >= 0;
  }

  var api = { open: open, putAll: putAll, put: put, getAll: getAll, getOne: getOne, del: del,
              clear: clear, hlc: hlc, uuidv4: uuidv4, makeEvent: makeEvent,
              backoffMs: backoffMs, isEditable: isEditable, matches: matches,
              ALLOWED: ALLOWED, DB_NAME: DB_NAME, DB_VERSION: DB_VERSION };

  if (typeof module !== 'undefined' && module.exports) { module.exports = api; }
  root.AutosDB = api;
})(typeof self !== 'undefined' ? self : this);
