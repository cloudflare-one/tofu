import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, webcrypto } from 'node:crypto';
import { once } from 'node:events';
import { readFile } from 'node:fs/promises';
import { Agent, createServer, request, type IncomingMessage, type ServerResponse } from 'node:http';
import type { LookupAddress } from 'node:dns';
import type { LookupFunction } from 'node:net';
import { isIP } from 'node:net';
import { pipeline, type Readable } from 'node:stream';
import { createBrotliDecompress, createGunzip, createInflate, createZstdDecompress } from 'node:zlib';

// The sealed stream that crosses Cloudflare, in both directions:
//   8-byte random stream id (first bit 0 for a request, 1 for a response), then frames of [last: 1 byte][length: 4 bytes BE][AES-256-GCM ciphertext and tag].
//   Frame nonce = stream id + frame counter. Associated data = label + last byte, so frames cannot be
//   reordered, cut short, or moved to another stream. A response label ends with its request's stream id.
//   The first frame is a JSON head; the rest is the body in chunks of at most `chunkSize` bytes.
const chunkSize = 65536;
const requestLabel = Buffer.from('tofu/v2/request\n');
const responseLabel = Buffer.from('tofu/v2/response\n');
// A browser at a remembered address agrees on its own key with the gate, with X25519 and
// ML-KEM-768 together, so a relay that records the exchange cannot work the key out.
//   Request:  X25519 public key (32 bytes) + ML-KEM-768 public key (1184 bytes).
//   Response: X25519 public key (32 bytes) + ML-KEM-768 ciphertext (1088 bytes).
//   Key = HKDF-SHA-256(X25519 secret + ML-KEM secret, salt = request + response, info = joinLabel).
const joinLabel = Buffer.from('tofu/v2/join\n');
const joinSize = 32 + 1184;
const maxJoined = 256;
const hopHeaders = new Set(['connection', 'keep-alive', 'transfer-encoding', 'upgrade', 'accept-encoding']);
const decoders: Partial<Record<string, () => NodeJS.ReadWriteStream>> = {
  gzip: createGunzip, 'x-gzip': createGunzip, deflate: createInflate, br: createBrotliDecompress, zstd: createZstdDecompress,
};

type Head = { ping?: unknown; method?: unknown; url?: unknown; headers?: unknown };

// Only a holder of the link key, or of a key agreed at a remembered address, can make the gate talk to the app on localhost port `upstream`, over IPv4 or IPv6.
export async function startGate(port: number, upstream: number) {
  const script = await readFile(new URL('./browser.js', import.meta.url));
  const worker = await readFile(new URL('./sw.cjs', import.meta.url));
  const link = randomBytes(32);
  // Addresses that have used the link key, and the keys agreed with browsers at those
  // addresses. Both live in memory for this run only.
  const remembered = new Set<string>();
  const joined: Buffer<ArrayBuffer>[] = [];
  // The random run id lets the CLI tell this run's key page from a stale tunnel.
  const page = '<!doctype html><meta charset="utf-8"><meta name="run" content="' + randomBytes(16).toString('base64url')
    + '"><title>Tunnel</title><pre id="result"></pre><script type="module" src="/.tofu/browser.js"></script>';
  const seen = new Set<string>();

  const tunnel = async (req: IncomingMessage, res: ServerResponse) => {
    const read = reader(req);
    let id: Buffer;
    let head: Head;
    let last: boolean;
    let key: Buffer<ArrayBuffer> = link;
    try {
      id = Buffer.from(await read(8));
      if (id[0] & 0x80) throw new Error('response id');
      const sealed = await take(read);
      // The frame says nothing about its key, so each key is tried.
      let first;
      for (const candidate of [link, ...joined]) {
        try {
          first = unseal(sealed, key = candidate, id, 0, requestLabel);
          break;
        } catch {
          // Not this key.
        }
      }
      if (!first) throw new Error('no key opens it');
      head = JSON.parse(first.data.toString()) as Head;
      last = first.last;
      // A stream id is accepted once, so a recorded request cannot be replayed. Checked and
      // recorded in one step, after the frame is known to be authentic.
      if (seen.has(id.toString('hex'))) throw new Error('replayed');
      seen.add(id.toString('hex'));
    } catch {
      res.writeHead(403).end();
      return;
    }

    const label = Buffer.concat([responseLabel, id]);
    // Request ids have their first bit clear and response ids have it set, so the two
    // directions never use the same nonce under the one key.
    const stream = randomBytes(8);
    stream[0] |= 0x80;
    let sent = 0;
    const send = async (data: Buffer, final: boolean) => {
      if (!res.headersSent) {
        res.writeHead(200, { 'Content-Type': 'application/octet-stream' });
        res.write(stream);
      }
      if (!res.write(seal(key, stream, sent++, label, final, data))) await once(res, 'drain');
    };
    const answer = async (status: number) => {
      await send(Buffer.from(JSON.stringify({ status, headers: [] })), true);
      res.end();
    };

    if (typeof head !== 'object' || head === null) return answer(400);
    if (head.ping === true) {
      // The key page pings once with the key from the link. That remembers its address.
      const from = visitor(req);
      if (key === link && from) remembered.add(from);
      return answer(204);
    }
    const pairs = Array.isArray(head.headers) ? head.headers as unknown[] : undefined;
    if (typeof head.method !== 'string' || typeof head.url !== 'string' || !head.url.startsWith('/')
      || !pairs?.every(pair => Array.isArray(pair) && pair.length === 2 && pair.every(part => typeof part === 'string'))) {
      return answer(400);
    }

    let forward;
    try {
      const headers = (pairs as [string, string][]).filter(([name]) => !hopHeaders.has(name.toLowerCase())).flat();
      const has = (wanted: string) => headers.some((name, at) => at % 2 === 0 && name.toLowerCase() === wanted);
      // The sealed body cannot be decoded by the browser, so the app must answer uncompressed.
      headers.push('Accept-Encoding', 'identity');
      // Node frames no body for methods such as DELETE unless told to.
      if (!last && !has('content-length')) headers.push('Transfer-Encoding', 'chunked');
      if (!has('host')) headers.push('Host', 'localhost:' + upstream);
      forward = request({ agent: direct, host: 'localhost', lookup: loopback, port: upstream, method: head.method, path: head.url, headers });
    } catch {
      return answer(400);
    }
    const replied = once(forward, 'response') as Promise<[IncomingMessage]>;
    // Only an abandoned response; a finished one may still have an upload in flight.
    res.on('close', () => {
      if (!res.writableFinished) forward.destroy();
    });

    const upload = async () => {
      for (let frame = 1; !last; frame++) {
        const next = unseal(await take(read), key, id, frame, requestLabel);
        last = next.last;
        // An app may answer early and close, for example 413. The next write would then fail
        // with EPIPE and lose that answer, so let a pending answer be read first.
        await new Promise(setImmediate);
        if (next.data.length && !forward.write(next.data)) await once(forward, 'drain');
      }
      forward.end();
    };
    upload().catch(() => forward.destroy(new Error('upload refused')));

    try {
      const [reply] = await replied;
      const decoder = decoders[String(reply.headers['content-encoding']).toLowerCase()];
      const headers: [string, string][] = [];
      for (let i = 0; i < reply.rawHeaders.length; i += 2) {
        const name = reply.rawHeaders[i].toLowerCase();
        const drop = name === 'connection' || name === 'keep-alive' || name === 'transfer-encoding'
          || (decoder && (name === 'content-encoding' || name === 'content-length'));
        if (!drop) headers.push([reply.rawHeaders[i], reply.rawHeaders[i + 1]]);
      }
      await send(Buffer.from(JSON.stringify({ status: reply.statusCode, headers })), false);
      // pipeline, not pipe: a reply that breaks off must fail the decoder too.
      const body: Readable | NodeJS.ReadWriteStream = decoder ? pipeline(reply, decoder(), () => undefined) : reply;
      for await (const chunk of body as AsyncIterable<Buffer>) {
        for (let i = 0; i < chunk.length; i += chunkSize) await send(chunk.subarray(i, i + chunkSize), false);
      }
      await send(Buffer.alloc(0), true);
      res.end();
    } catch {
      // Cut the stream short without its last frame, so the browser reports a failed response.
      if (res.headersSent) res.destroy();
      else await answer(502);
    }
  };

  const join = async (req: IncomingMessage, res: ServerResponse) => {
    const from = visitor(req);
    if (!from || !remembered.has(from)) {
      res.writeHead(403).end();
      return;
    }
    try {
      const hello = Buffer.from(await reader(req)(joinSize));
      const subtle = webcrypto.subtle;
      const theirs = await subtle.importKey('raw', hello.subarray(0, 32), { name: 'X25519' }, false, []);
      const kem = await subtle.importKey('raw-public', hello.subarray(32), { name: 'ML-KEM-768' }, false, ['encapsulateBits']);
      const ours = await subtle.generateKey({ name: 'X25519' }, false, ['deriveBits']) as unknown as webcrypto.CryptoKeyPair;
      const classical = await subtle.deriveBits({ name: 'X25519', public: theirs }, ours.privateKey, 256);
      const quantum = await subtle.encapsulateBits({ name: 'ML-KEM-768' }, kem);
      const reply = Buffer.concat([Buffer.from(await subtle.exportKey('raw', ours.publicKey)), Buffer.from(quantum.ciphertext)]);
      const secret = Buffer.concat([Buffer.from(classical), Buffer.from(quantum.sharedKey)]);
      joined.push(Buffer.from(hkdfSync('sha256', secret, Buffer.concat([hello, reply]), joinLabel, 32)));
      if (joined.length > maxJoined) joined.shift();
      res.writeHead(200, { 'Content-Type': 'application/octet-stream' }).end(reply);
    } catch {
      res.writeHead(400).end();
    }
  };

  const server = createServer((req, res) => {
    res.setHeader('Cache-Control', 'no-store');
    res.setHeader('Referrer-Policy', 'no-referrer');
    res.setHeader('X-Content-Type-Options', 'nosniff');
    if (req.method === 'POST' && req.url === '/.tofu/tunnel') {
      tunnel(req, res).catch(() => res.destroy());
    } else if (req.method === 'POST' && req.url === '/.tofu/join') {
      join(req, res).catch(() => res.destroy());
    } else if (req.method !== 'GET' && req.method !== 'HEAD') {
      res.writeHead(404).end();
    } else if (req.url === '/.tofu/browser.js') {
      res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8' });
      res.end(req.method === 'HEAD' ? undefined : script);
    } else if (req.url === '/.tofu/sw.js') {
      res.writeHead(200, { 'Content-Type': 'text/javascript; charset=utf-8', 'Service-Worker-Allowed': '/' });
      res.end(req.method === 'HEAD' ? undefined : worker);
    } else {
      // Every other path shows the key page so deep links can unlock.
      res.writeHead(200, {
        'Content-Type': 'text/html; charset=utf-8',
        'Content-Security-Policy':
          "default-src 'none'; script-src 'self'; worker-src 'self'; connect-src 'self'; base-uri 'none'; frame-ancestors 'none'",
      });
      res.end(req.method === 'HEAD' ? undefined : page);
    }
  });

  // A websocket would carry plaintext past the sealed stream, so none is accepted.
  server.on('upgrade', (_req, socket) => socket.destroy());

  const listening = once(server, 'listening');
  server.listen(port, '127.0.0.1');
  await listening;
  return { server, page, key: link.toString('base64url') };
}

function nonce(id: Buffer, counter: number): Buffer {
  const value = Buffer.alloc(12);
  id.copy(value);
  value.writeUInt32BE(counter, 8);
  return value;
}

function seal(key: Buffer, id: Buffer, counter: number, label: Buffer, last: boolean, data: Buffer): Buffer {
  const cipher = createCipheriv('aes-256-gcm', key, nonce(id, counter));
  cipher.setAAD(Buffer.concat([label, Buffer.from([last ? 1 : 0])]));
  const body = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  const head = Buffer.alloc(5);
  head[0] = last ? 1 : 0;
  head.writeUInt32BE(body.length, 1);
  return Buffer.concat([head, body]);
}

// Reads one frame off the stream without opening it.
async function take(read: (size: number) => Promise<Buffer>) {
  const head = await read(5);
  const size = head.readUInt32BE(1);
  if (head[0] > 1 || size < 16 || size > chunkSize + 16) throw new Error('bad frame');
  return { flag: head.subarray(0, 1), body: await read(size) };
}

// Authenticates and opens one frame; throws on a wrong key, a changed byte, or a frame out of place.
function unseal(frame: { flag: Buffer; body: Buffer }, key: Buffer, id: Buffer, counter: number, label: Buffer) {
  const size = frame.body.length;
  const decipher = createDecipheriv('aes-256-gcm', key, nonce(id, counter));
  decipher.setAAD(Buffer.concat([label, frame.flag]));
  decipher.setAuthTag(frame.body.subarray(size - 16));
  return { last: frame.flag[0] === 1, data: Buffer.concat([decipher.update(frame.body.subarray(0, size - 16)), decipher.final()]) };
}

// The visitor address as the relay reports it: exactly one CF-Connecting-IP header that is an IP address.
function visitor(req: IncomingMessage): string | undefined {
  const ips = req.headersDistinct['cf-connecting-ip'];
  return ips?.length === 1 && isIP(ips[0]) ? ips[0] : undefined;
}

// Returns a function that takes exactly `size` bytes off the stream, or throws when it ends early.
function reader(source: AsyncIterable<Buffer>) {
  const chunks = source[Symbol.asyncIterator]();
  let buffer: Buffer = Buffer.alloc(0);
  return async (size: number) => {
    while (buffer.length < size) {
      const next = await chunks.next();
      if (next.done) throw new Error('short stream');
      buffer = Buffer.concat([buffer, next.value]);
    }
    const taken = buffer.subarray(0, size);
    buffer = buffer.subarray(size);
    return taken;
  };
}

// Both loopback addresses, tried in order, whatever the hosts file says.
// Node asks for one address when family autoselection is off; it then gets IPv4.
const addresses: LookupAddress[] = [{ address: '127.0.0.1', family: 4 }, { address: '::1', family: 6 }];
const loopback = ((_host: string, options: { all?: boolean }, done: (...result: unknown[]) => void) =>
  options.all ? done(null, addresses) : done(null, addresses[0].address, addresses[0].family)) as LookupFunction;

// Its own agent, so NODE_USE_ENV_PROXY never sends app traffic to a proxy.
const direct = new Agent();
