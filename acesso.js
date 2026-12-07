const status = document.getElementById('estado');
const entry = document.getElementById('entrada');
const site = document.getElementById('site');

async function unlock(encodedKey) {
  status.textContent = 'Abrindo o site…';
  const bytes = Uint8Array.from(atob(encodedKey.replace(/-/g, '+').replace(/_/g, '/')), char => char.charCodeAt(0));
  const key = await crypto.subtle.importKey('raw', bytes, 'AES-GCM', false, ['decrypt']);
  await navigator.serviceWorker.register('./protege.js');
  const { active } = await navigator.serviceWorker.ready;
  const session = crypto.randomUUID();
  const channel = new MessageChannel();
  const ready = new Promise((resolve, reject) => {
    const timer = setTimeout(reject, 20_000);
    channel.port1.onmessage = event => {
      clearTimeout(timer);
      channel.port1.close();
      if (event.data === 'ok') resolve();
      else reject(new Error('Acesso inválido'));
    };
  });
  active.postMessage({ session, key }, [channel.port2]);
  await ready;
  site.src = './abrir/' + session + '/';
  site.addEventListener('load', () => {
    entry.hidden = true;
    site.hidden = false;
  }, { once: true });
}

const fragment = location.hash.slice(1);
if (/^[A-Za-z0-9_-]{43}$/.test(fragment)) {
  if ('serviceWorker' in navigator) {
    unlock(fragment).catch(() => {
      status.textContent = 'Não foi possível abrir o site. Confira se o link está completo e tente novamente.';
    });
  } else {
    status.textContent = 'Abra o link em um navegador atualizado.';
  }
}
