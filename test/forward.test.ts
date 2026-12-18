import { once } from 'node:events';
import { gzipSync, brotliCompressSync } from 'node:zlib';
import { describe, expect, test } from 'vitest';
import { startGate } from './helpers.ts';

describe('forwarding a sealed request to the app', () => {
  test.each(['/', '/docs/guides/install/linux', '/users/42?tab=posts&page=2', '/.tofu/tunnel', '/.tofu/sw.js', '/%E2%9C%93?q=a%20b'])(
    'forwards GET %s with its path and query', async path => {
      const { sealed } = await startGate();
      expect((await sealed('GET', path)).body.toString()).toBe('app GET ' + path);
    });

  test.each(['POST', 'PUT', 'PATCH', 'DELETE'])('forwards %s with its body', async method => {
    const { sealed } = await startGate(async (req, res) => {
      let body = '';
      for await (const chunk of req) body += chunk;
      res.end(req.method + ' ' + body);
    });
    expect((await sealed(method, '/api/items', { body: 'payload' })).body.toString()).toBe(method + ' payload');
  });

  test('forwards HEAD and returns the headers with no body', async () => {
    const { sealed } = await startGate((req, res) => res.writeHead(200, { 'X-Method': req.method }).end());
    const reply = await sealed('HEAD', '/file');
    expect(reply.status).toBe(200);
    expect(reply.headers).toContainEqual(['X-Method', 'HEAD']);
    expect(reply.body).toHaveLength(0);
  });

  test('passes request headers to the app, including Host and Cookie', async () => {
    const { sealed } = await startGate((req, res) => res.end([req.headers['x-custom'], req.headers.cookie, req.headers.host].join(' ')));
    const reply = await sealed('GET', '/', { headers: [['X-Custom', 'abc'], ['Cookie', 'sid=1'], ['Host', 'name.trycloudflare.com']] });
    expect(reply.body.toString()).toBe('abc sid=1 name.trycloudflare.com');
  });

  test('asks the app for an uncompressed answer whatever the browser accepts', async () => {
    const { sealed } = await startGate((req, res) => res.end(String(req.headers['accept-encoding'])));
    expect((await sealed('GET', '/', { headers: [['Accept-Encoding', 'gzip, br']] })).body.toString()).toBe('identity');
  });

  test.each<[string, (data: string) => Buffer]>([['gzip', gzipSync], ['br', brotliCompressSync]])(
    'decodes a %s answer from an app that compresses anyway', async (encoding, compress) => {
      const { sealed } = await startGate((_req, res) => {
        const body = compress('plain text '.repeat(1000));
        res.writeHead(200, { 'Content-Encoding': encoding, 'Content-Length': body.length }).end(body);
      });
      const reply = await sealed('GET', '/');
      expect(reply.body.toString()).toBe('plain text '.repeat(1000));
      expect(reply.headers.map(([name]) => name.toLowerCase())).not.toContain('content-encoding');
      expect(reply.headers.map(([name]) => name.toLowerCase())).not.toContain('content-length');
    });

  test('passes the app status and headers back, keeping repeated headers', async () => {
    const { sealed } = await startGate((_req, res) =>
      res.writeHead(418, { 'X-App': 'yes', 'Set-Cookie': ['a=1', 'b=2'], 'Content-Disposition': 'attachment; filename="report.pdf"' }).end('teapot'));
    const reply = await sealed('GET', '/');
    expect(reply.status).toBe(418);
    expect(reply.body.toString()).toBe('teapot');
    expect(reply.headers).toEqual(expect.arrayContaining([
      ['X-App', 'yes'], ['Set-Cookie', 'a=1'], ['Set-Cookie', 'b=2'], ['Content-Disposition', 'attachment; filename="report.pdf"'],
    ]));
    expect(reply.headers.map(([name]) => name.toLowerCase())).not.toContain('content-security-policy');
  });

  test('passes app redirects through instead of following them', async () => {
    const { sealed, calls } = await startGate((_req, res) => res.writeHead(302, { Location: '/login' }).end());
    const reply = await sealed('GET', '/');
    expect(reply.status).toBe(302);
    expect(reply.headers).toContainEqual(['Location', '/login']);
    expect(calls()).toBe(1);
  });

  test('carries a 5 MB download through unchanged', async () => {
    const file = Buffer.alloc(5 * 1024 * 1024);
    for (let i = 0; i < file.length; i += 4) file.writeUInt32LE(i * 2654435761 >>> 0, i);
    const { sealed } = await startGate((_req, res) => res.end(file));
    const reply = await sealed('GET', '/big.bin');
    expect(reply.body.equals(file)).toBe(true);
    expect(reply.received.includes(file.subarray(4096, 4160))).toBe(false);
  });

  test('carries a 5 MB upload through unchanged', async () => {
    const file = Buffer.alloc(5 * 1024 * 1024);
    for (let i = 0; i < file.length; i += 4) file.writeUInt32LE(i * 2246822519 >>> 0, i);
    let same = false;
    const { sealed } = await startGate(async (req, res) => {
      const chunks: Buffer[] = [];
      for await (const chunk of req) chunks.push(chunk);
      same = Buffer.concat(chunks).equals(file);
      res.end('stored');
    });
    const reply = await sealed('PUT', '/big.bin', { body: file });
    expect(reply.body.toString()).toBe('stored');
    expect(same).toBe(true);
    expect(reply.sent.includes(file.subarray(4096, 4160))).toBe(false);
  });

  test('returns the answer of an app that replies before reading the upload', async () => {
    const { sealed } = await startGate((req, res) => {
      res.writeHead(413).end('too large');
      req.resume();
    });
    const reply = await sealed('POST', '/up', { body: Buffer.alloc(20 * 65536) });
    expect(reply.status).toBe(413);
    expect(reply.body.toString()).toBe('too large');
  });

  test('answers a sealed 502 when the app is not running', async () => {
    const { sealed, app } = await startGate();
    app.closeAllConnections();
    app.close();
    await once(app, 'close');
    const reply = await sealed('GET', '/');
    expect(reply.outer).toBe(200);
    expect(reply.status).toBe(502);
  });

  test('ends the stream without its last frame when the app drops the answer midway', async () => {
    const { sealed } = await startGate((_req, res) => {
      res.write('first part');
      setTimeout(() => res.destroy(), 50);
    });
    await expect(sealed('GET', '/')).rejects.toThrow();
  });

  test('ends the stream without its last frame when a compressed answer breaks off midway', async () => {
    const { sealed } = await startGate((_req, res) => {
      res.writeHead(200, { 'Content-Encoding': 'gzip' });
      res.write(gzipSync(Buffer.alloc(100_000, 'a')).subarray(0, 20));
      setTimeout(() => res.destroy(), 50);
    });
    await expect(sealed('GET', '/', { signal: AbortSignal.timeout(3000) })).rejects.toThrow(/last frame|terminated|socket|closed/i);
  });

  test('passes a Content-Length from the browser instead of sending the upload chunked', async () => {
    const { sealed } = await startGate(async (req, res) => {
      let size = 0;
      for await (const chunk of req) size += chunk.length;
      res.end(req.headers['content-length'] + ' ' + req.headers['transfer-encoding'] + ' ' + size);
    });
    const reply = await sealed('POST', '/up', { headers: [['content-length', '100000']], body: Buffer.alloc(100_000) });
    expect(reply.body.toString()).toBe('100000 undefined 100000');
  });

  test('closes the app connection when the visitor cancels a streaming response', async () => {
    let closed = false;
    const { sealed } = await startGate((req, res) => {
      res.write('first chunk');
      req.on('close', () => { closed = true; });
    });
    const cancel = new AbortController();
    const pending = sealed('GET', '/stream', { signal: cancel.signal }).catch(() => undefined);
    setTimeout(() => cancel.abort(), 100);
    await pending;
    await expect.poll(() => closed).toBe(true);
  });

  test('reaches an app that listens only on IPv6 loopback', async ctx => {
    let gate;
    try {
      gate = await startGate(undefined, '::1');
    } catch {
      return ctx.skip('IPv6 loopback is not available here');
    }
    expect((await gate.sealed('GET', '/v6')).body.toString()).toBe('app GET /v6');
  });
});
