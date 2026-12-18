const result = document.getElementById('result');

// Gives the service worker a key, after which it seals every request to this origin: the key
// from the link, or without one a key agreed with the gate, which works from an address that
// has opened the full link before.
async function unlock(element: HTMLElement): Promise<void> {
  const key = new URLSearchParams(location.hash.slice(1)).get('key');
  const linked = key !== null && /^[A-Za-z0-9_-]{43}$/.test(key);
  try {
    const message = linked
      ? { key: Uint8Array.from(atob(key.replaceAll('-', '+').replaceAll('_', '/')), c => c.charCodeAt(0)) }
      : { join: true };
    await navigator.serviceWorker.register('/.tofu/sw.js', { scope: '/' });
    const worker = (await navigator.serviceWorker.ready).active;
    // The worker answers true once the gate has accepted a request sealed with the key.
    const accepted = await new Promise<unknown>(resolve => {
      const channel = new MessageChannel();
      channel.port1.onmessage = event => resolve(event.data);
      worker!.postMessage(message, [channel.port2]);
    });
    if (accepted !== true) throw new Error('Refused');
    // The key leaves the address bar. Any other fragment belongs to the app and stays.
    if (linked) location.replace(location.pathname + location.search);
    else location.reload();
  } catch {
    element.textContent = linked ? 'Could not unlock this link.' : 'Open the full link with its key.';
  }
}

if (result) void unlock(result);
