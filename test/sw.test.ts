import { readFileSync } from 'node:fs';
import { once } from 'node:events';
import { describe, expect, test } from 'vitest';
import { startGate } from './helpers.ts';

const code = readFileSync(new URL('../compiled/sw.cjs', import.meta.url), 'utf8');
type Wire = { method: string; path: string; body: Buffer };
type Store = Map<string, unknown>;

// Just enough of IndexedDB for one object store, backed by `data`.
function fakeIndexedDB(data: Store) {
  const later = <T>(run: () => T) => {
    const query: { result?: T; onsuccess?: () => void } = {};
    queueMicrotask(() => { query.result = run(); query.onsuccess?.(); });
    return query;
  };
  const keys = {
    get: (name: string) => later(() => data.get(name)),
    put: (value: unknown, name: string) => later(() => { data.set(name, value); }),
    delete: (name: string) => later(() => { data.delete(name); }),
  };
  const db = { createObjectStore: () => keys, close: () => undefined, transaction: () => ({ objectStore: () => keys }) };
  return { open: () => later(() => db) };
}

// Node cannot construct a navigation request, so its mode is set afterwards.
function asRequest(url: URL | string, init?: RequestInit, navigation = false) {
  const request = new Request(url, init);
  if (navigation) Object.defineProperty(request, 'mode', { value: 'navigate' });
  return request;
}

// Runs the compiled service worker against the gate at `origin`. `wire` records what it sends
// to the network, which is what the relay would see. `tamper` changes sealed answers on the way back.
// `ip` is the visitor address the relay reports to the gate.
function startWorker(origin: string, data: Store = new Map(), tamper?: (bytes: Buffer) => Buffer, ip?: string) {
  const listeners: Record<string, (event: any) => void> = {};
  const wire: Wire[] = [];
  const network = async (input: string | Request, init?: RequestInit) => {
    const request = new Request(typeof input === 'string' ? new URL(input, origin) : input, init);
    if (ip) request.headers.set('CF-Connecting-IP', ip);
    const url = new URL(request.url);
    const body = Buffer.from(await request.clone().arrayBuffer());
    wire.push({ method: request.method, path: url.origin === origin ? url.pathname + url.search : url.href, body });
    const response = await fetch(request);
    if (!tamper || url.pathname !== '/.tofu/tunnel') return response;
    return new Response(tamper(Buffer.from(await response.arrayBuffer())), { status: response.status });
  };
  const scope = { location: { origin }, skipWaiting: async () => undefined, clients: { claim: async () => undefined },
    addEventListener: (type: string, listener: (event: any) => void) => { listeners[type] = listener; } };
  new Function('self', 'navigator', 'indexedDB', 'fetch', code)(scope, { userAgent: 'TestAgent/1' }, fakeIndexedDB(data), network);

  // What the key page does: post the raw key and wait for the worker's verdict.
  const unlock = (key: string | Uint8Array) => new Promise<unknown>(resolve => {
    const raw = typeof key === 'string' ? new Uint8Array(Buffer.from(key, 'base64url')) : key;
    listeners.message({ data: { key: raw }, ports: [{ postMessage: resolve }], waitUntil: () => undefined });
  });
  // What the key page does without a key in the link: ask the worker to agree on one with the gate.
  const join = () => new Promise<unknown>(resolve => {
    listeners.message({ data: { join: true }, ports: [{ postMessage: resolve }], waitUntil: () => undefined });
  });
  // Dispatches a fetch event; undefined means the worker left the request to the browser.
  const request = (url: string, init?: RequestInit, navigation = false): Promise<Response> | undefined => {
    let answer: Promise<Response> | undefined;
    listeners.fetch({ request: asRequest(new URL(url, origin), init, navigation), respondWith: (reply: Promise<Response>) => { answer = reply; } });
    return answer;
  };
  return { unlock, join, request, wire, data };
}

async function unlocked(...args: Parameters<typeof startGate>) {
  const gate = await startGate(...args);
  const worker = startWorker(gate.origin);
  expect(await worker.unlock(gate.key)).toBe(true);
  worker.wire.length = 0;
  return { ...gate, ...worker };
}

describe('service worker before it has the key', () => {
  test('answers a navigation with the key page, asked for at the root', async () => {
    const gate = await startGate();
    const { request, wire } = startWorker(gate.origin);
    expect(await (await request('/docs/guides?id=7', undefined, true))!.text()).toBe(gate.page);
    expect(wire.map(({ method, path }) => method + ' ' + path)).toEqual(['GET /']);
    expect(gate.calls()).toBe(0);
  });

  test('fails any other request without sending it', async () => {
    const gate = await startGate();
    const { request, wire } = startWorker(gate.origin);
    expect((await request('/api/items?id=7', { method: 'POST', body: 'x' })!).type).toBe('error');
    expect(wire).toHaveLength(0);
  });

  test('lets the key page load its own script', async () => {
    const gate = await startGate();
    const { request } = startWorker(gate.origin);
    expect(await (await request('/.tofu/browser.js')!).text()).toContain('/.tofu/sw.js');
  });

  test('reports true for the right key and stores it as a key that cannot be exported', async () => {
    const gate = await startGate();
    const { unlock, data } = startWorker(gate.origin);
    expect(await unlock(gate.key)).toBe(true);
    const stored = data.get('key') as CryptoKey;
    expect(stored.extractable).toBe(false);
    expect(stored.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    expect(gate.calls()).toBe(0);
  });

  test.each<[string, Uint8Array]>([
    ['a wrong key', new Uint8Array(32).fill(7)],
    ['a key of the wrong size', new Uint8Array(20)],
    ['an empty key', new Uint8Array(0)],
  ])('reports false for %s and stores nothing', async (_name, key) => {
    const gate = await startGate();
    const { unlock, request, data } = startWorker(gate.origin);
    expect(await unlock(key)).toBe(false);
    expect(data.size).toBe(0);
    expect(await (await request('/', undefined, true))!.text()).toBe(gate.page);
  });

  test('reports false when the gate cannot be reached', async () => {
    const gate = await startGate();
    gate.server.closeAllConnections();
    gate.server.close();
    await once(gate.server, 'close');
    const { unlock, data } = startWorker(gate.origin);
    expect(await unlock(gate.key)).toBe(false);
    expect(data.size).toBe(0);
  });

  test('checks the key with a sealed request and never sends the key', async () => {
    const gate = await startGate();
    const { unlock, wire } = startWorker(gate.origin);
    await unlock(gate.key);
    expect(wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel']);
    expect(wire[0].body.includes(Buffer.from(gate.key, 'base64url'))).toBe(false);
    expect(wire[0].body.includes(gate.key)).toBe(false);
  });
});

describe('service worker with the key', () => {
  test.each(['/', '/docs/guides/install/linux', '/users/42?tab=posts&page=2'])('returns the app answer for GET %s', async path => {
    const { request } = await unlocked();
    const response = await request(path)!;
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('app GET ' + path);
  });

  test('puts every request on the wire as a POST to the sealed endpoint, with no path, header or body in sight', async () => {
    const { request, wire } = await unlocked(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      res.end(body + ' ' + req.headers['x-token']);
    });
    const response = await request('/secret/report?draft=1', { method: 'POST', body: 'salary table', headers: { 'X-Token': 'hunter2-token' } })!;
    expect(await response.text()).toBe('salary table hunter2-token');
    expect(wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel']);
    for (const secret of ['secret', 'report', 'draft', 'salary table', 'x-token', 'hunter2-token']) {
      expect(wire[0].body.includes(secret)).toBe(false);
    }
  });

  test.each(['POST', 'PUT', 'PATCH', 'DELETE'])('sends %s with its body', async method => {
    const { request } = await unlocked(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      res.end(req.method + ' ' + body);
    });
    expect(await (await request('/api', { method, body: 'payload' })!).text()).toBe(method + ' payload');
  });

  test('tells the app the length of an upload instead of sending it chunked', async () => {
    const { request } = await unlocked((req, res) => {
      req.resume();
      res.end(req.headers['content-length'] + ' ' + req.headers['transfer-encoding']);
    });
    expect(await (await request('/up', { method: 'POST', body: 'x'.repeat(100_000) })!).text()).toBe('100000 undefined');
  });

  test('tells the app the public host and the browser user agent', async () => {
    const { request, address } = await unlocked((req, res) => res.end(req.headers.host + ' ' + req.headers['user-agent']));
    expect(await (await request('/')!).text()).toBe('127.0.0.1:' + address.port + ' TestAgent/1');
  });

  test('returns the app status and headers', async () => {
    const { request } = await unlocked((_req, res) =>
      res.writeHead(404, { 'X-App': 'yes', 'Content-Type': 'application/pdf', 'Content-Disposition': 'attachment; filename="a.pdf"' }).end('none'));
    const response = await request('/a.pdf')!;
    expect(response.status).toBe(404);
    expect(response.headers.get('x-app')).toBe('yes');
    expect(response.headers.get('content-type')).toBe('application/pdf');
    expect(response.headers.get('content-disposition')).toBe('attachment; filename="a.pdf"');
  });

  test.each([204, 304])('returns a %i answer with no body', async status => {
    const { request } = await unlocked((_req, res) => res.writeHead(status).end());
    const response = await request('/')!;
    expect(response.status).toBe(status);
    expect(response.body).toBeNull();
  });

  test('returns a HEAD answer with headers and no body', async () => {
    const { request } = await unlocked((_req, res) => res.writeHead(200, { 'Content-Length': '5' }).end());
    const response = await request('/file', { method: 'HEAD' })!;
    expect(response.headers.get('content-length')).toBe('5');
    expect(response.body).toBeNull();
  });

  test('streams a 3 MB download through unchanged', async () => {
    const file = Buffer.alloc(3 * 1024 * 1024);
    for (let i = 0; i < file.length; i += 4) file.writeUInt32LE(i * 2654435761 >>> 0, i);
    const { request } = await unlocked((_req, res) => res.end(file));
    expect(Buffer.from(await (await request('/big.bin')!).arrayBuffer()).equals(file)).toBe(true);
  });

  test('sends a 3 MB upload through unchanged', async () => {
    const file = Buffer.alloc(3 * 1024 * 1024);
    for (let i = 0; i < file.length; i += 4) file.writeUInt32LE(i * 2246822519 >>> 0, i);
    let same = false;
    const { request } = await unlocked(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk);
      same = Buffer.concat(chunks).equals(file);
      res.end('stored');
    });
    expect(await (await request('/big.bin', { method: 'PUT', body: file })!).text()).toBe('stored');
    expect(same).toBe(true);
  });

  test('returns 502 when the app is not running', async () => {
    const { request, app } = await unlocked();
    app.closeAllConnections();
    app.close();
    await once(app, 'close');
    expect((await request('/')!).status).toBe(502);
  });

  test('leaves requests to other origins alone', async () => {
    const { request, wire } = await unlocked();
    expect(request('https://cdn.example.com/lib.js')).toBeUndefined();
    expect(wire).toHaveLength(0);
  });
});

describe('service worker and redirects from the app', () => {
  // The browser follows a redirect the worker hands back with a new request, which keeps the
  // method, the body and the final URL right and comes through the worker again.
  test.each([301, 302, 303, 307, 308])('hands a %i back as it is, with its Location and body', async status => {
    const { request, calls, wire } = await unlocked((_req, res) => res.writeHead(status, { Location: '/new?from=old' }).end('moved'));
    const response = await request('/old', { method: 'POST', body: 'form' })!;
    expect(response.status).toBe(status);
    expect(response.headers.get('location')).toBe('/new?from=old');
    expect(await response.text()).toBe('moved');
    expect(calls()).toBe(1);
    expect(wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel']);
  });

  test('shows the choices of a 300 answer', async () => {
    const { request } = await unlocked((_req, res) => res.writeHead(300, { 'Content-Type': 'text/html' }).end('<a href="/a">a</a>'));
    const response = await request('/pick', undefined, true)!;
    expect(response.status).toBe(300);
    expect(await response.text()).toBe('<a href="/a">a</a>');
  });

  test('never contacts the target of a redirect to another origin itself', async () => {
    const { request, wire } = await unlocked((_req, res) => res.writeHead(307, { Location: 'https://other.example/page' }).end());
    const response = await request('/out', { method: 'POST', body: 'form' })!;
    expect(response.headers.get('location')).toBe('https://other.example/page');
    expect(wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel']);
  });
});

describe('service worker across visits', () => {
  test('a restarted worker uses the stored key without the link', async () => {
    const first = await unlocked();
    const second = startWorker(first.origin, first.data);
    expect(await (await second.request('/later')!).text()).toBe('app GET /later');
    expect(second.wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel']);
  });

  test('another browser has no key and gets the key page', async () => {
    const first = await unlocked();
    const second = startWorker(first.origin);
    expect(await (await second.request('/later', undefined, true)!).text()).toBe(first.page);
  });

  test('forgets a key the gate refuses and shows the key page on a navigation, asked for at the root', async () => {
    const first = await unlocked();
    const other = await startGate();
    const second = startWorker(other.origin, first.data);
    const response = await second.request('/secret/docs?id=7', undefined, true)!;
    expect(await response.text()).toBe(other.page);
    expect(first.data.size).toBe(0);
    expect(other.calls()).toBe(0);
    expect(second.wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel', 'GET /']);
  });

  test('fails a refused script request without sending its path unsealed', async () => {
    const first = await unlocked();
    const other = await startGate();
    const second = startWorker(other.origin, first.data);
    expect((await second.request('/secret/api?id=7', { method: 'POST', body: 'x' })!).type).toBe('error');
    expect(second.wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/tunnel']);
  });

  test('a relay that answers 403 learns no path', async () => {
    const gate = await startGate();
    const honest = startWorker(gate.origin);
    await honest.unlock(gate.key);
    const wire: string[] = [];
    const listeners: Record<string, (event: any) => void> = {};
    const relay = async (input: string | Request) => {
      const url = typeof input === 'string' ? input : new URL(input.url).pathname + new URL(input.url).search;
      wire.push(url);
      return new Response(url === '/' ? 'key page' : null, { status: url === '/' ? 200 : 403 });
    };
    const scope = { location: { origin: gate.origin }, skipWaiting: async () => undefined, clients: { claim: async () => undefined },
      addEventListener: (type: string, listener: (event: any) => void) => { listeners[type] = listener; } };
    new Function('self', 'navigator', 'indexedDB', 'fetch', code)(scope, { userAgent: 'x' }, fakeIndexedDB(honest.data), relay);
    for (const navigation of [true, false]) {
      let answer: Promise<Response> | undefined;
      listeners.fetch({ request: asRequest(gate.origin + '/secret/report?id=7', undefined, navigation), respondWith: (reply: Promise<Response>) => { answer = reply; } });
      await answer;
    }
    expect(wire).toContain('/');
    expect(wire.join(' ')).not.toMatch(/secret|report|id=7/);
  });
});

describe('service worker in a browser that never had the link', () => {
  const home = '203.0.113.7';
  const opened = async () => {
    const gate = await startGate();
    expect(await startWorker(gate.origin, undefined, undefined, home).unlock(gate.key)).toBe(true);
    return gate;
  };

  test('agrees on a key at the address that opened the link, and then reaches the app sealed', async () => {
    const gate = await opened();
    const worker = startWorker(gate.origin, undefined, undefined, home);
    expect(await worker.join()).toBe(true);
    expect(await (await worker.request('/docs?id=7')!).text()).toBe('app GET /docs?id=7');
    expect(worker.wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/join', 'POST /.tofu/tunnel', 'POST /.tofu/tunnel']);
  });

  test('stores the agreed key as a key that cannot be exported, and uses it later from any address', async () => {
    const gate = await opened();
    const worker = startWorker(gate.origin, undefined, undefined, home);
    await worker.join();
    const stored = worker.data.get('key') as CryptoKey;
    expect(stored.extractable).toBe(false);
    expect(stored.algorithm).toMatchObject({ name: 'AES-GCM', length: 256 });
    const later = startWorker(gate.origin, worker.data, undefined, '198.51.100.9');
    expect(await (await later.request('/later')!).text()).toBe('app GET /later');
  });

  test('is refused at another address and stores nothing', async () => {
    const gate = await opened();
    const worker = startWorker(gate.origin, undefined, undefined, '198.51.100.9');
    expect(await worker.join()).toBe(false);
    expect(worker.data.size).toBe(0);
    expect(worker.wire.map(({ method, path }) => method + ' ' + path)).toEqual(['POST /.tofu/join']);
    expect(gate.calls()).toBe(0);
  });

  test('is refused when nobody has opened the link', async () => {
    const gate = await startGate();
    expect(await startWorker(gate.origin, undefined, undefined, home).join()).toBe(false);
  });

  test('stores nothing when the relay changes the gate\'s side of the exchange', async () => {
    const gate = await opened();
    const listeners: Record<string, (event: any) => void> = {};
    const data: Store = new Map();
    const relay = async (input: string, init?: RequestInit) => {
      const response = await fetch(gate.origin + input, { ...init, headers: { 'CF-Connecting-IP': home } });
      const bytes = Buffer.from(await response.arrayBuffer());
      if (input === '/.tofu/join') bytes[40] ^= 1;
      return new Response(bytes, { status: response.status });
    };
    const scope = { location: { origin: gate.origin }, skipWaiting: async () => undefined, clients: { claim: async () => undefined },
      addEventListener: (type: string, listener: (event: any) => void) => { listeners[type] = listener; } };
    new Function('self', 'navigator', 'indexedDB', 'fetch', code)(scope, { userAgent: 'x' }, fakeIndexedDB(data), relay);
    const accepted = await new Promise(resolve =>
      listeners.message({ data: { join: true }, ports: [{ postMessage: resolve }], waitUntil: () => undefined }));
    expect(accepted).toBe(false);
    expect(data.size).toBe(0);
  });

  test('sends only public keys, and not the link key', async () => {
    const gate = await opened();
    const worker = startWorker(gate.origin, undefined, undefined, home);
    await worker.join();
    expect(worker.wire[0].body).toHaveLength(32 + 1184);
    expect(worker.wire[0].body.includes(Buffer.from(gate.key, 'base64url'))).toBe(false);
  });
});

describe('service worker and a relay that changes the answer', () => {
  const tampered = async (tamper: (bytes: Buffer) => Buffer) => {
    const gate = await startGate((_req, res) => res.end(Buffer.alloc(200_000, 'r')));
    const honest = startWorker(gate.origin);
    await honest.unlock(gate.key);
    return startWorker(gate.origin, honest.data, tamper);
  };

  test('fails the response when a body byte is changed', async () => {
    const { request } = await tampered(bytes => { bytes[bytes.length - 40] ^= 1; return bytes; });
    await expect(request('/file')!.then(response => response.arrayBuffer())).rejects.toThrow();
  });

  test('fails the response when the head is changed', async () => {
    const { request } = await tampered(bytes => { bytes[20] ^= 1; return bytes; });
    await expect(request('/file')!).rejects.toThrow();
  });

  test('fails the response when it is cut before its last frame, instead of returning a short file', async () => {
    const { request } = await tampered(bytes => bytes.subarray(0, bytes.length - 21));
    await expect(request('/file')!.then(response => response.arrayBuffer())).rejects.toThrow();
  });

  test('fails the response when the relay answers with another request\'s response', async () => {
    let earlier: Buffer | undefined;
    const { request } = await tampered(bytes => (earlier ??= bytes));
    expect((await (await request('/file')!).arrayBuffer()).byteLength).toBe(200_000);
    await expect(request('/file')!).rejects.toThrow();
  });

  test('fails a response whose stream id is a request id', async () => {
    const { request } = await tampered(bytes => { bytes[0] &= 0x7f; return bytes; });
    await expect(request('/file')!).rejects.toThrow();
  });

  test('fails the response when the relay answers in plaintext', async () => {
    const { request } = await tampered(() => Buffer.from('<html>injected</html>'));
    await expect(request('/file')!).rejects.toThrow();
  });
});
