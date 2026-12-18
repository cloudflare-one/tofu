// Service worker: holds the key from the link and seals every request to this origin, so the
// relay carries only ciphertext. The frame format is described in gate.ts.
{
  type Pairs = [string, string][];
  type Reply = { status: number; headers: Pairs; body: ReadableStream<Uint8Array<ArrayBuffer>> };
  type Bytes = Uint8Array<ArrayBuffer>;
  const scope = self as unknown as {
    location: Location;
    skipWaiting(): Promise<void>;
    clients: { claim(): Promise<void> };
    addEventListener(type: string, listener: (event: any) => void): void;
  };

  const chunkSize = 65536;
  const text = new TextEncoder();
  const requestLabel = text.encode('tofu/v2/request\n');
  const responseLabel = text.encode('tofu/v2/response\n');
  const empty: Bytes = new Uint8Array(0);
  let cached: Promise<CryptoKey | undefined> | undefined;

  // The key is kept as a non-extractable CryptoKey, so later visits need no fragment.
  function store<T>(mode: IDBTransactionMode, run: (keys: IDBObjectStore) => IDBRequest<T>): Promise<T> {
    return new Promise((resolve, reject) => {
      const opening = indexedDB.open('tofu', 1);
      opening.onupgradeneeded = () => opening.result.createObjectStore('keys');
      opening.onerror = () => reject(opening.error);
      opening.onsuccess = () => {
        const query = run(opening.result.transaction('keys', mode).objectStore('keys'));
        query.onerror = () => reject(query.error);
        query.onsuccess = () => {
          opening.result.close();
          resolve(query.result);
        };
      };
    });
  }

  function params(id: Bytes, counter: number, label: Bytes, last: number): AesGcmParams {
    const iv = new Uint8Array(12);
    iv.set(id);
    new DataView(iv.buffer).setUint32(8, counter);
    const additionalData = new Uint8Array(label.length + 1);
    additionalData.set(label);
    additionalData[label.length] = last;
    return { name: 'AES-GCM', iv, additionalData };
  }

  async function seal(key: CryptoKey, id: Bytes, counter: number, last: boolean, data: Bytes): Promise<Bytes> {
    const body = new Uint8Array(await crypto.subtle.encrypt(params(id, counter, requestLabel, last ? 1 : 0), key, data));
    const frame = new Uint8Array(5 + body.length);
    frame[0] = last ? 1 : 0;
    new DataView(frame.buffer).setUint32(1, body.length);
    frame.set(body, 5);
    return frame;
  }

  // Sends one sealed request and opens the sealed answer. Returns undefined when the gate refuses the key.
  async function exchange(key: CryptoKey, head: object, body: Bytes): Promise<Reply | undefined> {
    const id = crypto.getRandomValues(new Uint8Array(8));
    // Request ids have their first bit clear and response ids have it set (see gate.ts).
    id[0] &= 0x7f;
    const parts = [id, await seal(key, id, 0, body.length === 0, text.encode(JSON.stringify(head)))];
    for (let at = 0, frame = 1; at < body.length; at += chunkSize, frame++) {
      parts.push(await seal(key, id, frame, at + chunkSize >= body.length, body.subarray(at, at + chunkSize)));
    }
    const response = await fetch('/.tofu/tunnel', { method: 'POST', body: new Blob(parts), cache: 'no-store' });
    if (response.status === 403) return undefined;
    if (!response.ok || !response.body) throw new Error('Tunnel failed');

    const source = response.body.getReader();
    let buffer = empty;
    const read = async (size: number) => {
      while (buffer.length < size) {
        const next = await source.read();
        if (next.done) throw new Error('Short stream');
        const joined = new Uint8Array(buffer.length + next.value.length);
        joined.set(buffer);
        joined.set(next.value, buffer.length);
        buffer = joined;
      }
      const taken = buffer.slice(0, size);
      buffer = buffer.slice(size);
      return taken;
    };

    const stream = await read(8);
    if (!(stream[0] & 0x80)) throw new Error('Bad stream');
    const label = new Uint8Array(responseLabel.length + id.length);
    label.set(responseLabel);
    label.set(id, responseLabel.length);
    let counter = 0;
    // Throws on a changed byte, a frame out of place, or an answer to another request.
    const open = async () => {
      const lead = await read(5);
      const size = new DataView(lead.buffer).getUint32(1);
      if (lead[0] > 1 || size < 16 || size > chunkSize + 16) throw new Error('Bad frame');
      const data = await crypto.subtle.decrypt(params(stream, counter++, label, lead[0]), key, await read(size));
      return { last: lead[0] === 1, data: new Uint8Array(data) };
    };

    const first = await open();
    const reply = JSON.parse(new TextDecoder().decode(first.data)) as { status: number; headers: Pairs };
    let done = first.last;
    return {
      ...reply,
      body: new ReadableStream({
        async pull(controller) {
          try {
            while (!done) {
              const next = await open();
              done = next.last;
              if (next.data.length) {
                controller.enqueue(next.data);
                break;
              }
            }
            if (done) controller.close();
          } catch (error) {
            controller.error(error);
          }
        },
        cancel: () => source.cancel(),
      }),
    };
  }

  // What a browser without a usable key gets: the key page for a navigation, the gate's own
  // scripts, and nothing else. The key page is the same on every path, so it is asked for at
  // the root and the relay is not shown which page or file was wanted.
  function locked(request: Request): Promise<Response> | Response {
    if (new URL(request.url).pathname.startsWith('/.tofu/')) return fetch(request);
    return request.mode === 'navigate' ? fetch('/', { cache: 'no-store' }) : Response.error();
  }

  async function handle(request: Request): Promise<Response> {
    const key = await (cached ??= store<CryptoKey | undefined>('readonly', keys => keys.get('key')));
    if (!key) return locked(request);

    const method = request.method;
    const url = new URL(request.url);
    const body: Bytes = method === 'GET' || method === 'HEAD' ? empty : new Uint8Array(await request.arrayBuffer());
    const headers: Pairs = [...request.headers as unknown as Iterable<[string, string]>];
    headers.push(['host', url.host]);
    if (body.length) headers.push(['content-length', String(body.length)]);
    if (!request.headers.has('user-agent')) headers.push(['user-agent', navigator.userAgent]);
    if (request.referrer.startsWith('http')) headers.push(['referer', request.referrer]);

    const reply = await exchange(key, { method, url: url.pathname + url.search, headers }, body);
    if (!reply) {
      // The gate has a different key now; forget this one.
      cached = undefined;
      await store('readwrite', keys => keys.delete('key'));
      return locked(request);
    }

    // A redirect is handed back as it is. The browser follows it with a new request, which
    // comes through here again when it stays on this origin.
    if (reply.status < 200 || reply.status > 599) return new Response(null, { status: 502 });
    const bodiless = method === 'HEAD' || [204, 205, 304].includes(reply.status);
    if (bodiless) void reply.body.cancel();
    return new Response(bodiless ? null : reply.body, { status: reply.status, headers: reply.headers });
  }

  // Agrees on a key with the gate (see gate.ts). The gate refuses unless this address is remembered.
  async function join(): Promise<CryptoKey | undefined> {
    const subtle = crypto.subtle;
    const kemName = { name: 'ML-KEM-768' } as unknown as AlgorithmIdentifier;
    const ours = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']) as CryptoKeyPair;
    const kem = await subtle.generateKey(kemName, false, ['decapsulateBits' as KeyUsage]) as CryptoKeyPair;
    const hello = new Uint8Array(32 + 1184);
    hello.set(new Uint8Array(await subtle.exportKey('raw', ours.publicKey)));
    hello.set(new Uint8Array(await subtle.exportKey('raw-public' as 'raw', kem.publicKey)), 32);
    const response = await fetch('/.tofu/join', { method: 'POST', body: hello, cache: 'no-store' });
    if (!response.ok) return undefined;
    const reply = new Uint8Array(await response.arrayBuffer());
    if (reply.length !== 32 + 1088) return undefined;

    const theirs = await subtle.importKey('raw', reply.subarray(0, 32), { name: 'X25519' }, false, []);
    const classical = await subtle.deriveBits({ name: 'X25519', public: theirs }, ours.privateKey, 256);
    const quantum = await (subtle as unknown as {
      decapsulateBits(algorithm: AlgorithmIdentifier, key: CryptoKey, ciphertext: Bytes): Promise<ArrayBuffer>;
    }).decapsulateBits(kemName, kem.privateKey, reply.subarray(32));
    const secret = new Uint8Array(64);
    secret.set(new Uint8Array(classical));
    secret.set(new Uint8Array(quantum), 32);
    const salt = new Uint8Array(hello.length + reply.length);
    salt.set(hello);
    salt.set(reply, hello.length);
    const material = await subtle.importKey('raw', secret, 'HKDF', false, ['deriveKey']);
    return subtle.deriveKey({ name: 'HKDF', hash: 'SHA-256', salt, info: text.encode('tofu/v2/join\n') },
      material, { name: 'AES-GCM', length: 256 }, false, ['encrypt', 'decrypt']);
  }

  scope.addEventListener('install', () => void scope.skipWaiting());
  scope.addEventListener('activate', event => event.waitUntil(scope.clients.claim()));

  // The key page posts the raw key from the link here, or asks for a key to be agreed with the
  // gate. Either is kept only if the gate accepts a request sealed with it.
  scope.addEventListener('message', event => {
    event.waitUntil((async () => {
      let accepted = false;
      try {
        const key = event.data.join === true
          ? await join()
          : await crypto.subtle.importKey('raw', event.data.key, 'AES-GCM', false, ['encrypt', 'decrypt']);
        if (key && (await exchange(key, { ping: true }, empty))?.status === 204) {
          await store('readwrite', keys => keys.put(key, 'key'));
          cached = Promise.resolve(key);
          accepted = true;
        }
      } catch {
        // Reported as not accepted.
      }
      event.ports[0]?.postMessage(accepted);
    })());
  });

  scope.addEventListener('fetch', event => {
    if (new URL(event.request.url).origin === scope.location.origin) event.respondWith(handle(event.request));
  });
}
