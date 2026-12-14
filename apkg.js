/* .apkg container for the phone side — the exact format written by bin/sync_package.py.
 *
 *   MAGIC("APKG1\n") | uint32 BE header length | header JSON | ciphertext | 32 byte tag
 *
 *   keys  = HKDF-SHA256(secret, salt, info="apkg-enc" / "apkg-mac", 32)
 *   body  = AES-256-CBC / PKCS#7, random 16 byte iv
 *   tag   = HMAC-SHA256(mac_key, header_bytes || ciphertext)
 *
 * Verification order mirrors parse_package(): magic, length, version, MAC, expiry, decrypt,
 * identity, count. The MAC is always checked over the header BYTES AS RECEIVED — never a
 * re-serialised copy — or interop with the Python side breaks.
 *
 * This file holds no secrets and writes nothing. The package secret is supplied per operation
 * and kept only in memory by the caller.
 */
(function (root) {
  'use strict';

  var MAGIC = 'APKG1\n';
  var VERSION = 1;
  var HEADER_LEN_BYTES = 4;
  var TAG_BYTES = 32;
  var SALT_BYTES = 16;
  var IV_BYTES = 16;
  var MAX_ITEMS = 5000;
  var TTL_DAYS = 30;

  function ApkgError(message) {
    var e = new Error(message);
    e.name = 'ApkgError';
    return e;
  }

  function utf8(s) { return new TextEncoder().encode(s); }
  function fromUtf8(b) { return new TextDecoder().decode(b); }

  function b64(bytes) {
    var s = '';
    for (var i = 0; i < bytes.length; i++) s += String.fromCharCode(bytes[i]);
    return btoa(s);
  }
  function unb64(text) {
    var s = atob(text), out = new Uint8Array(s.length);
    for (var i = 0; i < s.length; i++) out[i] = s.charCodeAt(i);
    return out;
  }

  function concat(a, b) {
    var out = new Uint8Array(a.length + b.length);
    out.set(a, 0);
    out.set(b, a.length);
    return out;
  }

  function readU32BE(bytes, off) {
    return ((bytes[off] << 24) >>> 0) + (bytes[off + 1] << 16) +
           (bytes[off + 2] << 8) + bytes[off + 3];
  }
  function writeU32BE(n) {
    return new Uint8Array([(n >>> 24) & 255, (n >>> 16) & 255, (n >>> 8) & 255, n & 255]);
  }

  /* RFC 5869 HKDF-SHA256, identical to the Python hkdf() helper. */
  async function hkdf(secretBytes, salt, info, length) {
    var key = await crypto.subtle.importKey('raw', secretBytes, 'HKDF', false, ['deriveBits']);
    var bits = await crypto.subtle.deriveBits(
      { name: 'HKDF', hash: 'SHA-256', salt: salt, info: utf8(info) }, key, length * 8);
    return new Uint8Array(bits);
  }

  async function derive(secretBytes, salt) {
    return {
      enc: await hkdf(secretBytes, salt, 'apkg-enc', 32),
      mac: await hkdf(secretBytes, salt, 'apkg-mac', 32)
    };
  }

  function secretBytes(secret) {
    if (typeof secret !== 'string' || secret.trim().length < 16) {
      throw ApkgError('secret must be at least 16 characters');
    }
    return utf8(secret.trim());
  }

  async function aesDecrypt(keyBytes, iv, data) {
    var key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false, ['decrypt']);
    var pt = await crypto.subtle.decrypt({ name: 'AES-CBC', iv: iv }, key, data);
    return new Uint8Array(pt);
  }

  async function aesEncrypt(keyBytes, iv, data) {
    var key = await crypto.subtle.importKey('raw', keyBytes, { name: 'AES-CBC' }, false, ['encrypt']);
    var ct = await crypto.subtle.encrypt({ name: 'AES-CBC', iv: iv }, key, data);
    return new Uint8Array(ct);
  }

  async function parsePackage(buffer, secret, opts) {
    opts = opts || {};
    var bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
    var magicBytes = utf8(MAGIC);
    if (bytes.length < magicBytes.length + HEADER_LEN_BYTES + TAG_BYTES) {
      throw ApkgError('not an .apkg file');
    }
    for (var m = 0; m < magicBytes.length; m++) {
      if (bytes[m] !== magicBytes[m]) throw ApkgError('not an .apkg file');
    }

    var off = magicBytes.length;
    var hlen = readU32BE(bytes, off);
    off += HEADER_LEN_BYTES;
    if (hlen <= 0 || off + hlen + TAG_BYTES >= bytes.length) throw ApkgError('truncated package');

    var headerBytes = bytes.subarray(off, off + hlen);
    off += hlen;
    var ct = bytes.subarray(off, bytes.length - TAG_BYTES);
    var tag = bytes.subarray(bytes.length - TAG_BYTES);
    if (tag.length !== TAG_BYTES) throw ApkgError('truncated package');
    /* PKCS#7 output is always a non-zero multiple of 16; anything else is a cut file */
    if (ct.length === 0 || ct.length % 16 !== 0) throw ApkgError('truncated package');

    var header;
    try { header = JSON.parse(fromUtf8(headerBytes)); }
    catch (e) { throw ApkgError('malformed header'); }
    if (!header || typeof header !== 'object' || !header.salt || !header.iv) {
      throw ApkgError('malformed header fields');
    }
    if (header.version !== VERSION) throw ApkgError('unsupported version ' + header.version);

    var salt = unb64(header.salt);
    var iv = unb64(header.iv);
    if (salt.length !== SALT_BYTES || iv.length !== IV_BYTES) throw ApkgError('malformed header fields');

    var keys = await derive(secretBytes(secret), salt);

    var macKey = await crypto.subtle.importKey(
      'raw', keys.mac, { name: 'HMAC', hash: 'SHA-256' }, false, ['verify']);
    var ok = await crypto.subtle.verify(
      'HMAC', macKey, tag, concat(headerBytes, ct));
    if (!ok) throw ApkgError('integrity check failed (tampered or wrong secret)');

    if (opts.verifyTime !== false) {
      if (!header.expires_at) throw ApkgError('package has no valid expiry');
      var exp = new Date(header.expires_at).getTime();
      if (isNaN(exp)) throw ApkgError('package has no valid expiry');
      if (Date.now() > exp) throw ApkgError('package expired');
    }

    var plain;
    try { plain = await aesDecrypt(keys.enc, iv, ct); }
    catch (e) { throw ApkgError('decryption failed'); }
    var body;
    try { body = JSON.parse(fromUtf8(plain)); }
    catch (e) { throw ApkgError('malformed payload'); }

    if (body.device_id !== header.device_id) throw ApkgError('device identity mismatch');
    if ((body.items || []).length !== header.count) throw ApkgError('item count mismatch');

    return { header: header, body: body };
  }

  function isoUtc(date) {
    /* python writes +00:00, not a trailing Z */
    return date.toISOString().replace(/\.\d{3}Z$/, '+00:00');
  }

  async function buildPackage(items, kind, deviceId, seqFrom, seqTo, secret, extra) {
    if (kind !== 'events' && kind !== 'changes' && kind !== 'bootstrap' && kind !== 'ack') {
      throw ApkgError('kind must be events, changes, bootstrap or ack');
    }
    if (!Array.isArray(items)) throw ApkgError('items must be an array');
    if (items.length > MAX_ITEMS) throw ApkgError('too many items for one package');

    var salt = crypto.getRandomValues(new Uint8Array(SALT_BYTES));
    var iv = crypto.getRandomValues(new Uint8Array(IV_BYTES));
    var keys = await derive(secretBytes(secret), salt);

    var body = { kind: kind, device_id: deviceId, seq_from: seqFrom, seq_to: seqTo, items: items };
    if (extra) { for (var k in extra) { if (Object.prototype.hasOwnProperty.call(extra, k)) body[k] = extra[k]; } }
    var ct = await aesEncrypt(keys.enc, iv, utf8(JSON.stringify(body)));

    var now = new Date();
    var header = {
      version: VERSION,
      package_id: (crypto.randomUUID ? crypto.randomUUID() : uuidFallback()),
      kind: kind,
      device_id: deviceId,
      seq_from: seqFrom,
      seq_to: seqTo,
      count: items.length,
      salt: b64(salt),
      iv: b64(iv),
      created_at: isoUtc(now),
      expires_at: isoUtc(new Date(now.getTime() + TTL_DAYS * 86400000)),
      cipher: 'aes-256-cbc+hmac-sha256',
      kdf: 'hkdf-sha256'
    };

    var headerBytes = utf8(JSON.stringify(header));
    var macKey = await crypto.subtle.importKey(
      'raw', keys.mac, { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
    var tag = new Uint8Array(await crypto.subtle.sign('HMAC', macKey, concat(headerBytes, ct)));

    var blob = new Uint8Array(magicBytes().length + HEADER_LEN_BYTES + headerBytes.length +
                              ct.length + TAG_BYTES);
    var p = 0;
    blob.set(magicBytes(), p); p += magicBytes().length;
    blob.set(writeU32BE(headerBytes.length), p); p += HEADER_LEN_BYTES;
    blob.set(headerBytes, p); p += headerBytes.length;
    blob.set(ct, p); p += ct.length;
    blob.set(tag, p);
    return { blob: blob, header: header };
  }

  function magicBytes() { return utf8(MAGIC); }
  function uuidFallback() {
    var b = crypto.getRandomValues(new Uint8Array(16));
    b[6] = (b[6] & 15) | 64;
    b[8] = (b[8] & 63) | 128;
    var h = Array.prototype.map.call(b, function (x) { return ('0' + x.toString(16)).slice(-2); }).join('');
    return h.slice(0, 8) + '-' + h.slice(8, 12) + '-' + h.slice(12, 16) + '-' +
           h.slice(16, 20) + '-' + h.slice(20);
  }

  var API = {
    MAGIC: MAGIC, VERSION: VERSION, TTL_DAYS: TTL_DAYS, MAX_ITEMS: MAX_ITEMS,
    parsePackage: parsePackage, buildPackage: buildPackage,
    hkdf: hkdf, derive: derive, ApkgError: ApkgError
  };
  root.AutopilotApkg = API;
  if (typeof module !== 'undefined' && module.exports) module.exports = API;
})(typeof window !== 'undefined' ? window : globalThis);
