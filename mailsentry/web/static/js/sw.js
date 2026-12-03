// MailSentry Service Worker (PWA)
const CACHE_NAME = "mailsentry-v5";
const RECURSOS_ESTATICOS = [
  "/static/css/app.css",
  "/static/js/app.js",
  "/static/img/logo.svg",
  "/static/img/icono.svg",
  "/static/img/icono.png",
  "/manifest.json"
];

// Instalación: cachear recursos esenciales
self.addEventListener("install", function (event) {
  event.waitUntil(
    caches.open(CACHE_NAME).then(function (cache) {
      return cache.addAll(RECURSOS_ESTATICOS);
    }).then(function () {
      return self.skipWaiting();
    })
  );
});

// Activación: limpiar caches antiguas
self.addEventListener("activate", function (event) {
  event.waitUntil(
    caches.keys().then(function (keys) {
      return Promise.all(
        keys.map(function (k) {
          if (k !== CACHE_NAME) {
            return caches.delete(k);
          }
        })
      );
    }).then(function () {
      return self.clients.claim();
    })
  );
});

// Intercepción de red: Network-first con fallback a cache para navegación,
// y Cache-first con fallback a red para recursos estáticos.
self.addEventListener("fetch", function (event) {
  const request = event.request;
  const url = new URL(request.url);

  // Solo peticiones GET
  if (request.method !== "GET") {
    return;
  }

  // Network-first para asegurar que estilos, scripts y HTML reflejen cambios inmediatos
  event.respondWith(
    fetch(request).then(function (networkResponse) {
      if (networkResponse && networkResponse.status === 200 && url.pathname.startsWith("/static/")) {
        const clon = networkResponse.clone();
        caches.open(CACHE_NAME).then(function (cache) {
          cache.put(request, clon);
        });
      }
      return networkResponse;
    }).catch(function () {
      return caches.match(request);
    })
  );
});
