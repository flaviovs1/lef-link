const scope = new URL(self.registration.scope);
const virtualRoot = new URL('abrir/', scope).pathname;
const sessionPattern = /^[a-f0-9-]{36}$/;
const activeSessions = new Map();
const lifetime = 12 * 60 * 60 * 1000;

self.addEventListener('install', event => event.waitUntil(self.skipWaiting()));
self.addEventListener('activate', event => event.waitUntil(self.clients.claim()));

function storeSession(id, key) {
  return new Promise((resolve, reject) => {
    const request = indexedDB.open('lef-link-sessions', 1);
    request.onupgradeneeded = () => request.result.createObjectStore('sessions');
    request.onerror = () => reject(request.error);
    request.onsuccess = () => {
      const database = request.result;
      const transaction = database.transaction('sessions', key ? 'readwrite' : 'readonly');
      const store = transaction.objectStore('sessions');
      const record = key ? store.put({ key, expires: Date.now() + lifetime }, id) : store.get(id);
      if (key) {
        const cursor = store.openCursor();
        cursor.onsuccess = () => {
          const entry = cursor.result;
          if (!entry) return;
          if (entry.value.expires <= Date.now()) entry.delete();
          entry.continue();
        };
      }
      transaction.oncomplete = () => {
        database.close();
        resolve(record.result);
      };
      transaction.onabort = () => {
        database.close();
        reject(transaction.error);
      };
    };
  });
}

async function decrypt(key, name) {
  const response = await fetch(new URL('pacote/' + name, scope));
  if (!response.ok) throw new Error('Arquivo indisponível');
  const encrypted = new Uint8Array(await response.arrayBuffer());
  return crypto.subtle.decrypt({ name: 'AES-GCM', iv: encrypted.subarray(0, 12) }, key, encrypted.subarray(12));
}

async function loadSession(key) {
  const manifest = JSON.parse(new TextDecoder().decode(await decrypt(key, 'site.bin')));
  return { key, manifest, expires: Date.now() + lifetime };
}

self.addEventListener('message', event => {
  const { session, key } = event.data || {};
  const [reply] = event.ports;
  if (!reply || !sessionPattern.test(session) || !(key instanceof CryptoKey)) return;
  event.waitUntil((async () => {
    try {
      const opened = await loadSession(key);
      await storeSession(session, key);
      activeSessions.set(session, opened);
      reply.postMessage('ok');
    } catch {
      reply.postMessage('erro');
    }
  })());
});

function splitRange(value, length) {
  const match = /^bytes=(\d*)-(\d*)$/.exec(value);
  if (!match || (!match[1] && !match[2])) return null;
  const start = match[1] ? Number(match[1]) : Math.max(0, length - Number(match[2]));
  const end = match[1] && match[2] ? Math.min(length - 1, Number(match[2])) : length - 1;
  return start <= end ? [start, end] : null;
}

async function serve(request, id, file) {
  let session = activeSessions.get(id);
  if (!session) {
    const record = await storeSession(id);
    if (record?.expires > Date.now()) {
      session = await loadSession(record.key);
      session.expires = record.expires;
      activeSessions.set(id, session);
    }
  }
  if (!session || session.expires <= Date.now()) {
    activeSessions.delete(id);
    return new Response('Abra o link privado completo.', { status: 404 });
  }

  const headers = new Headers({
    'Cache-Control': 'no-store',
    'Referrer-Policy': 'no-referrer',
    'X-Content-Type-Options': 'nosniff',
    'X-Robots-Tag': 'noindex, nofollow, noarchive',
  });
  if (!file || file === 'index.html') {
    headers.set('Content-Type', 'text/html; charset=utf-8');
    return new Response(request.method === 'HEAD' ? null : session.manifest.html, { headers });
  }

  const item = Object.hasOwn(session.manifest.assets, file) && session.manifest.assets[file];
  if (!item) return new Response('Arquivo não encontrado.', { status: 404, headers });
  headers.set('Content-Type', item.type);
  headers.set('Accept-Ranges', 'bytes');
  let status = 200;
  let start = 0;
  let end = item.length - 1;
  const range = request.headers.get('Range');
  if (range) {
    const bounds = splitRange(range, item.length);
    if (!bounds) {
      headers.set('Content-Range', 'bytes */' + item.length);
      return new Response(null, { status: 416, headers });
    }
    [start, end] = bounds;
    headers.set('Content-Range', `bytes ${start}-${end}/${item.length}`);
    status = 206;
  }
  headers.set('Content-Length', String(end - start + 1));
  if (request.method === 'HEAD') return new Response(null, { status, headers });
  let data;
  if (item.type.startsWith('video/')) {
    if (session.video?.name !== item.name) session.video = { name: item.name, data: decrypt(session.key, item.name) };
    data = await session.video.data;
  } else {
    data = await decrypt(session.key, item.name);
  }
  return new Response(new Uint8Array(data, start, end - start + 1), { status, headers });
}

self.addEventListener('fetch', event => {
  const url = new URL(event.request.url);
  if (url.origin !== scope.origin || !url.pathname.startsWith(virtualRoot)) return;
  const match = /^([a-f0-9-]{36})\/(.*)$/.exec(url.pathname.slice(virtualRoot.length));
  if (!match || !['GET', 'HEAD'].includes(event.request.method)) return;
  event.respondWith(serve(event.request, match[1], match[2]).catch(() => new Response('Arquivo indisponível.', { status: 503 })));
});
