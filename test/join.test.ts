import { connect } from 'node:net';
import { once } from 'node:events';
import { describe, expect, test } from 'vitest';
import { startGate } from './helpers.ts';

const home = '203.0.113.7';
const elsewhere = '198.51.100.9';

describe('remembering the address that opened the full link', () => {
  test('lets a keyless browser at that address agree on a key that reaches the app', async () => {
    const gate = await startGate();
    expect((await gate.openLink(home)).status).toBe(204);
    const joined = await gate.join(home);
    expect(joined.status).toBe(200);
    expect(joined.key).not.toBe(gate.key);
    const reply = await gate.sealedWith(joined.key, 'GET', '/docs?id=7');
    expect(reply.body.toString()).toBe('app GET /docs?id=7');
  });

  test('refuses a browser at another address', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    expect((await gate.join(elsewhere)).status).toBe(403);
    expect(gate.calls()).toBe(0);
  });

  test('refuses everyone before the full link has been opened', async () => {
    const gate = await startGate();
    expect((await gate.join(home)).status).toBe(403);
  });

  test('remembers each address that opens the full link', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    await gate.openLink('2001:db8::1');
    expect((await gate.join(home)).status).toBe(200);
    expect((await gate.join('2001:db8::1')).status).toBe(200);
  });

  test('does not remember an address for an ordinary request with the link key', async () => {
    const gate = await startGate();
    expect((await gate.sealed('GET', '/', { ip: home })).status).toBe(200);
    expect((await gate.join(home)).status).toBe(403);
  });

  test('does not remember an address for a ping sealed with another key', async () => {
    const gate = await startGate();
    const other = await startGate();
    expect((await gate.sealedWith(other.key, '', '', { head: { ping: true }, ip: home })).outer).toBe(403);
    expect((await gate.join(home)).status).toBe(403);
  });

  test('does not let an agreed key remember further addresses', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const { key } = await gate.join(home);
    expect((await gate.sealedWith(key, '', '', { head: { ping: true }, ip: elsewhere })).status).toBe(204);
    expect((await gate.join(elsewhere)).status).toBe(403);
  });

  test.each([
    ['no CF-Connecting-IP header', undefined],
    ['a value that is not an address', 'home'],
    ['an empty value', ''],
    ['two addresses in one value', home + ', ' + elsewhere],
  ])('remembers nothing and refuses to join with %s', async (_name, ip) => {
    const gate = await startGate();
    await gate.openLink(home);
    await gate.openLink(ip);
    expect((await gate.join(ip)).status).toBe(403);
  });

  test('refuses a request that repeats the CF-Connecting-IP header', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const socket = connect(gate.address.port, '127.0.0.1');
    socket.end('POST /.tofu/join HTTP/1.1\r\nHost: x\r\nConnection: close\r\nCF-Connecting-IP: ' + home
      + '\r\nCF-Connecting-IP: ' + home + '\r\nContent-Length: 0\r\n\r\n');
    let reply = '';
    socket.on('data', chunk => { reply += chunk; });
    await once(socket, 'close');
    expect(reply).toMatch(/^HTTP\/1\.1 403 /);
  });

  test('forgets every address and agreed key when the run ends', async () => {
    const first = await startGate();
    await first.openLink(home);
    const { key } = await first.join(home);
    const second = await startGate();
    expect((await second.join(home)).status).toBe(403);
    expect((await second.sealedWith(key, 'GET', '/')).outer).toBe(403);
  });
});

describe('agreeing on a key', () => {
  test('exchanges an X25519 and an ML-KEM-768 public key for a public key and a ciphertext', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const { hello, received } = await gate.join(home);
    expect(hello).toHaveLength(32 + 1184);
    expect(received).toHaveLength(32 + 1088);
  });

  test('gives every browser its own key', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const first = await gate.join(home);
    const second = await gate.join(home);
    expect(first.key).not.toBe(second.key);
    expect((await gate.sealedWith(first.key, 'GET', '/a')).status).toBe(200);
    expect((await gate.sealedWith(second.key, 'GET', '/b')).status).toBe(200);
  });

  test('keeps the link key working beside agreed keys', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    await gate.join(home);
    expect((await gate.sealed('GET', '/')).status).toBe(200);
  });

  test('puts neither key on the wire', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const { key, hello, received } = await gate.join(home);
    for (const bytes of [hello, received]) {
      expect(bytes.includes(Buffer.from(key, 'base64url'))).toBe(false);
      expect(bytes.includes(Buffer.from(gate.key, 'base64url'))).toBe(false);
    }
  });

  test.each<[string, (reply: Buffer) => Buffer]>([
    ['the X25519 public key', reply => { reply[0] ^= 1; return reply; }],
    ['the ML-KEM ciphertext', reply => { reply[40] ^= 1; return reply; }],
  ])('ends with a key the gate refuses when the relay changes %s', async (_name, change) => {
    const gate = await startGate();
    await gate.openLink(home);
    const { key } = await gate.join(home, change);
    expect((await gate.sealedWith(key, 'GET', '/')).outer).toBe(403);
    expect(gate.calls()).toBe(0);
  });

  test.each([
    ['an empty body', Buffer.alloc(0)],
    ['a body that is too short', Buffer.alloc(32 + 1183)],
    ['an ML-KEM public key that is not valid', Buffer.alloc(32 + 1184, 0xff)],
  ])('answers 400 to %s from a remembered address', async (_name, body) => {
    const gate = await startGate();
    await gate.openLink(home);
    const response = await gate.send('/.tofu/join', { method: 'POST', body, headers: { 'CF-Connecting-IP': home } });
    expect(response.status).toBe(400);
  });

  test('answers a join request with opaque bytes that must not be stored', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const { hello } = await gate.join(home);
    const response = await gate.send('/.tofu/join', { method: 'POST', body: hello, headers: { 'CF-Connecting-IP': home } });
    expect(response.headers.get('content-type')).toBe('application/octet-stream');
    expect(response.headers.get('cache-control')).toBe('no-store');
  });

  test('keeps the newest 256 agreed keys and drops the oldest', async () => {
    const gate = await startGate();
    await gate.openLink(home);
    const first = await gate.join(home);
    let last = first;
    for (let i = 0; i < 256; i++) last = await gate.join(home);
    expect((await gate.sealedWith(first.key, 'GET', '/')).outer).toBe(403);
    expect((await gate.sealedWith(last.key, 'GET', '/')).status).toBe(200);
  });
});
