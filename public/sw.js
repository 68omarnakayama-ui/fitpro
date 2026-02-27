/**
 * FitPro – Secure Service Worker
 * ──────────────────────────────
 * • Never caches API calls (prevent replay / data leakage)
 * • Forces HTTPS for all navigations
 * • Adds security headers to every cached response
 * • Stale-while-revalidate for app shell assets
 */

const CACHE_NAME  = 'fitpro-v2';
const APP_SHELL   = ['./index.html', './manifest.json'];
const NO_CACHE_RE = /\/api\//;

const SEC_HEADERS = {
  'X-Content-Type-Options':  'nosniff',
  'X-Frame-Options':          'DENY',
  'Referrer-Policy':          'strict-origin-when-cross-origin',
  'Permissions-Policy':       'camera=(), microphone=(), geolocation=()',
};

function addSecHeaders(response) {
  const headers = new Headers(response.headers);
  Object.entries(SEC_HEADERS).forEach(([k, v]) => headers.set(k, v));
  return new Response(response.body, {
    status:     response.status,
    statusText: response.statusText,
    headers,
  });
}

self.addEventListener('install', event => {
  event.waitUntil(
    caches.open(CACHE_NAME)
      .then(cache => cache.addAll(APP_SHELL))
      .then(() => self.skipWaiting())
  );
});

self.addEventListener('activate', event => {
  event.waitUntil(
    caches.keys()
      .then(keys => Promise.all(
        keys.filter(k => k !== CACHE_NAME).map(k => caches.delete(k))
      ))
      .then(() => self.clients.claim())
  );
});

self.addEventListener('fetch', event => {
  const { request } = event;
  const url = new URL(request.url);

  if (url.protocol === 'http:' && url.hostname !== 'localhost') {
    event.respondWith(Response.redirect(request.url.replace('http:', 'https:'), 301));
    return;
  }

  if (NO_CACHE_RE.test(url.pathname)) {
    event.respondWith(fetch(request));
    return;
  }

  if (request.method !== 'GET') {
    event.respondWith(fetch(request));
    return;
  }

  event.respondWith(
    caches.open(CACHE_NAME).then(async cache => {
      const cached = await cache.match(request);
      const fetchPromise = fetch(request)
        .then(res => { if (res && res.status === 200) cache.put(request, res.clone()); return res; })
        .catch(() => null);
      if (cached) return addSecHeaders(cached);
      const res = await fetchPromise;
      if (res) return addSecHeaders(res);
      return cache.match('./index.html').then(r => r || new Response('Offline', { status: 503 }));
    })
  );
});
