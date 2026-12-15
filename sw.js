/* Autopilot service worker.
   Caches the app shell only. Never caches API, pairing or conflict responses: those carry
   authentication state or personal data and must always come from the network. */
'use strict';

const VERSION = 'v13';
const SHELL_CACHE = 'autopilot-shell-' + VERSION;
const SHELL = ['./', 'app.css', 'app.js', 'db.js', 'apkg.js', 'manifest.webmanifest',
               'icons/192.png', 'icons/512.png'];

const NEVER_CACHE = ['/api/', '/pair/', '/conflict', '/admin/', '/health'];

self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(SHELL_CACHE)
      .then((c) => c.addAll(SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) => Promise.all(
      keys.filter((k) => k.startsWith('autopilot-shell-') && k !== SHELL_CACHE)
          .map((k) => caches.delete(k))
    )).then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', (event) => {
  const req = event.request;
  if (req.method !== 'GET') return;                       // never shadow a write
  const url = new URL(req.url);
  if (url.origin !== self.location.origin) return;
  if (NEVER_CACHE.some((p) => url.pathname.indexOf(p) === 0)) return;

  if (req.mode === 'navigate') {
    event.respondWith(
      fetch(req).catch(() => caches.match('./').then((r) => r || caches.match('index.html')))
    );
    return;
  }

  event.respondWith(
    caches.match(req).then((hit) => hit || fetch(req).then((res) => {
      if (res && res.ok && res.type === 'basic') {
        const copy = res.clone();
        caches.open(SHELL_CACHE).then((c) => c.put(req, copy));
      }
      return res;
    }).catch(() => hit))
  );
});
