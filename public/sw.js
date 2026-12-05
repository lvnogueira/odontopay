const CACHE_NAME = 'odontopay-pwa-v6';
const ASSETS_TO_CACHE = [
  './',
  './index.html',
  './manifest.json',
  './icons/icon-192.png',
  './icons/icon-512.png',
  './icons/icon-maskable-512.png'
];

// Instala o Service Worker e armazena os arquivos essenciais em cache
self.addEventListener('install', (event) => {
  event.waitUntil(
    caches.open(CACHE_NAME).then((cache) => cache.addAll(ASSETS_TO_CACHE))
  );
  self.skipWaiting();
});

// Limpa caches antigos durante a ativação
self.addEventListener('activate', (event) => {
  event.waitUntil(
    caches.keys().then((keys) =>
      Promise.all(keys.filter((k) => k !== CACHE_NAME).map((k) => caches.delete(k)))
    )
  );
  self.clients.claim();
});

// Intercepta requisições: ignora APIs externas e usa rede com fallback para cache
self.addEventListener('fetch', (event) => {
  // A API (/api/*) nunca passa pelo cache: dados sempre frescos e nada sensível guardado no SW.
  const url = new URL(event.request.url);
  if (
    (url.origin === self.location.origin && url.pathname.startsWith('/api/')) ||
    event.request.method !== 'GET'
  ) {
    return;
  }

  // Páginas (o app em si) sempre buscam a versão mais nova na rede; o cache é só para quando está offline.
  const isPage = event.request.mode === 'navigate';
  event.respondWith(
    fetch(event.request, isPage ? { cache: 'no-cache' } : undefined)
      .then((response) => {
        if (!response || (response.status !== 200 && response.type !== 'opaque')) return response;
        const clone = response.clone();
        caches.open(CACHE_NAME).then((cache) => cache.put(event.request, clone));
        return response;
      })
      .catch(() => caches.match(event.request))
  );
});
