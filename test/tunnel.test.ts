import { randomBytes } from 'node:crypto';
import { once } from 'node:events';
import { request, type IncomingMessage } from 'node:http';
import { setTimeout as delay } from 'node:timers/promises';
import { describe, expect, test } from 'vitest';
import { frame, openResponse, requestId, requestLabel, responseLabel, sealRequest } from './client.ts';
import { startGate } from './helpers.ts';

const get = { method: 'GET', url: '/secret/report.pdf?draft=1', headers: [] };
const otherKey = randomBytes(32).toString('base64url');

describe('sealed endpoint: who gets through', () => {
  test('answers a sealed ping with a sealed 204 without calling the app', async () => {
    const { post, key, calls } = await startGate();
    const id = requestId();
    const response = await post(sealRequest({ ping: true }, '', { key, id }));
    expect(response.status).toBe(200);
    expect(openResponse(Buffer.from(await response.arrayBuffer()), key, id)).toMatchObject({ status: 204 });
    expect(calls()).toBe(0);
  });

  test('forwards a request sealed with the key', async () => {
    const { sealed, calls } = await startGate();
    const reply = await sealed('GET', '/a?b=1');
    expect(reply.status).toBe(200);
    expect(reply.body.toString()).toBe('app GET /a?b=1');
    expect(calls()).toBe(1);
  });

  test.each<[string, (key: string) => Buffer]>([
    ['a request sealed with another key', () => sealRequest(get, '', { key: otherKey })],
    ['a ping sealed with another key', () => sealRequest({ ping: true }, '', { key: otherKey })],
    ['a request sealed under the response label', key => sealRequest(get, '', { key, label: responseLabel })],
    ['a plain JSON request', () => Buffer.from(JSON.stringify(get))],
    ['an empty body', () => Buffer.alloc(0)],
    ['a stream id with no frame', () => randomBytes(8)],
    ['a head frame cut short', key => sealRequest(get, '', { key }).subarray(0, 30)],
    ['a head frame with one bit changed', key => {
      const bytes = sealRequest(get, '', { key });
      bytes[20] ^= 1;
      return bytes;
    }],
    ['a head frame with its last flag changed', key => {
      const bytes = sealRequest(get, '', { key });
      bytes[8] ^= 1;
      return bytes;
    }],
    ['a head frame sealed as frame 1', key => {
      const id = requestId();
      return Buffer.concat([id, frame(key, id, 1, requestLabel, true, JSON.stringify(get))]);
    }],
    ['a head frame under another stream id', key => {
      const bytes = sealRequest(get, '', { key });
      bytes[0] ^= 1;
      return bytes;
    }],
    ['a frame that claims more than the largest size', () => Buffer.concat([randomBytes(8), Buffer.from([1, 0, 1, 0, 17]), randomBytes(65553)])],
    ['a stream id with its first bit set, which marks a response', key => {
      const id = requestId();
      id[0] |= 0x80;
      return sealRequest(get, '', { key, id });
    }],
    ['a head that is not JSON', key => {
      const id = requestId();
      return Buffer.concat([id, frame(key, id, 0, requestLabel, true, 'GET /')]);
    }],
  ])('refuses %s with 403 and never calls the app', async (_name, make) => {
    const { post, key, calls } = await startGate();
    const response = await post(make(key));
    expect(response.status).toBe(403);
    expect(await response.text()).toBe('');
    expect(calls()).toBe(0);
  });

  test('refuses a replayed request with 403 and calls the app once', async () => {
    const { post, key, calls } = await startGate();
    const bytes = sealRequest({ ...get, method: 'POST' }, 'pay once', { key });
    expect((await post(bytes)).status).toBe(200);
    expect((await post(bytes)).status).toBe(403);
    expect(calls()).toBe(1);
  });

  test('keeps answering after an authentic head that is not an object', async () => {
    const { post, key, sealed } = await startGate();
    await post(sealRequest(null as unknown as Record<string, unknown>, '', { key }));
    expect((await sealed('GET', '/still/up')).body.toString()).toBe('app GET /still/up');
  });

  test('calls the app once when two copies of a request arrive at the same time', async () => {
    const { address, key, calls } = await startGate();
    const bytes = sealRequest({ ...get, method: 'POST' }, 'pay once', { key });
    // Both copies send the stream id first and the frames afterwards.
    const copies = [0, 1].map(() => request({ host: '127.0.0.1', port: address.port, method: 'POST', path: '/.tofu/tunnel' }));
    const answers = copies.map(copy => once(copy, 'response') as Promise<[IncomingMessage]>);
    for (const copy of copies) copy.write(bytes.subarray(0, 8));
    await delay(50);
    for (const copy of copies) copy.end(bytes.subarray(8));
    const statuses = await Promise.all(answers.map(async answer => {
      const [response] = await answer;
      response.resume();
      return response.statusCode;
    }));
    expect(statuses.sort()).toEqual([200, 403]);
    expect(calls()).toBe(1);
  });

  test('does not accept the key of another run', async () => {
    const first = await startGate();
    const second = await startGate();
    expect((await second.post(sealRequest(get, '', { key: first.key }))).status).toBe(403);
    expect(second.calls()).toBe(0);
  });

  test.each<[string, unknown]>([
    ['null', null],
    ['a number', 7],
    ['a string', 'GET /'],
    ['an array', []],
    ['no method', { url: '/', headers: [] }],
    ['no url', { method: 'GET', headers: [] }],
    ['an absolute url', { method: 'GET', url: 'http://example.com/', headers: [] }],
    ['a url with a space', { method: 'GET', url: '/a b', headers: [] }],
    ['no headers', { method: 'GET', url: '/' }],
    ['headers that are not pairs', { method: 'GET', url: '/', headers: [['a']] }],
    ['a header value that is not a string', { method: 'GET', url: '/', headers: [['a', 1]] }],
    ['a header name that is not a token', { method: 'GET', url: '/', headers: [['a b', '1']] }],
    ['ping set to a string', { ping: 'true' }],
  ])('answers a sealed 400 for an authentic head with %s and never calls the app', async (_name, head) => {
    const { post, key, calls } = await startGate();
    const id = requestId();
    const response = await post(sealRequest(head as Record<string, unknown>, '', { key, id }));
    expect(openResponse(Buffer.from(await response.arrayBuffer()), key, id).status).toBe(400);
    expect(calls()).toBe(0);
  });
});

describe('sealed endpoint: what the relay sees', () => {
  test('shows no path, header or body of the request', async () => {
    const { sealed } = await startGate();
    const { sent } = await sealed('POST', '/secret/report.pdf?draft=1', { headers: [['x-token', 'hunter2-token']], body: 'salary table' });
    for (const secret of ['secret', 'report.pdf', 'draft', 'POST', 'x-token', 'hunter2-token', 'salary table']) {
      expect(sent.includes(secret)).toBe(false);
    }
  });

  test('shows no status, header or body of the response', async () => {
    const { sealed } = await startGate((_req, res) => res.writeHead(200, { 'X-Owner': 'finance-team' }).end('confidential document'));
    const { received, body } = await sealed('GET', '/');
    expect(body.toString()).toBe('confidential document');
    for (const secret of ['confidential', 'document', 'X-Owner', 'finance-team', 'status']) {
      expect(received.includes(secret)).toBe(false);
    }
  });

  test('never uses a request stream id for a response', async () => {
    const { sealed } = await startGate();
    for (let i = 0; i < 20; i++) {
      const { sent, received } = await sealed('GET', '/');
      expect(sent[0] & 0x80).toBe(0);
      expect(received[0] & 0x80).toBe(0x80);
    }
  });

  test('seals the same response to different bytes each time', async () => {
    const { sealed } = await startGate();
    const first = await sealed('GET', '/same');
    const second = await sealed('GET', '/same');
    expect(first.body).toEqual(second.body);
    expect(first.received.subarray(8).equals(second.received.subarray(8))).toBe(false);
  });

  test('marks the outer response as opaque bytes that must not be stored', async () => {
    const { post, key } = await startGate();
    const response = await post(sealRequest(get, '', { key }));
    expect(response.headers.get('content-type')).toBe('application/octet-stream');
    expect(response.headers.get('cache-control')).toBe('no-store');
  });
});

describe('sealed endpoint: what the relay cannot change', () => {
  const reply = async () => {
    const gate = await startGate((_req, res) => res.end(Buffer.alloc(200_000, 'r')));
    const id = requestId();
    const response = await gate.post(sealRequest(get, '', { key: gate.key, id }));
    return { key: gate.key, id, bytes: Buffer.from(await response.arrayBuffer()) };
  };

  test('a response opens only for the request it answers', async () => {
    const { key, id, bytes } = await reply();
    expect(openResponse(bytes, key, id).body).toHaveLength(200_000);
    expect(() => openResponse(bytes, key, requestId())).toThrow();
  });

  test('a response does not open with another key', async () => {
    const { id, bytes } = await reply();
    expect(() => openResponse(bytes, otherKey, id)).toThrow();
  });

  test('a response with one bit changed does not open', async () => {
    const { key, id, bytes } = await reply();
    bytes[bytes.length - 40] ^= 1;
    expect(() => openResponse(bytes, key, id)).toThrow();
  });

  test('a response cut before its last frame does not open', async () => {
    const { key, id, bytes } = await reply();
    // The last frame is an empty one: 5 bytes of lead and a 16-byte tag.
    expect(() => openResponse(bytes.subarray(0, bytes.length - 21), key, id)).toThrow(/last frame/);
  });

  test('a response with two frames swapped does not open', async () => {
    const { key, id, bytes } = await reply();
    const head = 5 + bytes.readUInt32BE(9);
    const size = 5 + bytes.readUInt32BE(8 + head + 1);
    const first = bytes.subarray(8 + head, 8 + head + size);
    const second = bytes.subarray(8 + head + size, 8 + head + 2 * size);
    expect(second).toHaveLength(size);
    const swapped = Buffer.concat([bytes.subarray(0, 8 + head), second, first, bytes.subarray(8 + head + 2 * size)]);
    expect(() => openResponse(swapped, key, id)).toThrow();
  });

  test('a request body with one bit changed is cut off before the app sees its end', async () => {
    let ended = false;
    let aborted = false;
    const gate = await startGate((req, res) => {
      req.on('end', () => { ended = true; res.end('done'); });
      req.on('error', () => { aborted = true; });
      req.resume();
    });
    const bytes = sealRequest({ ...get, method: 'POST' }, Buffer.alloc(200_000), { key: gate.key });
    bytes[bytes.length - 40] ^= 1;
    await gate.post(bytes).then(response => response.arrayBuffer()).catch(() => undefined);
    await expect.poll(() => aborted).toBe(true);
    expect(ended).toBe(false);
  });

  test('a request body with its frames swapped never reaches the app as a complete request', async () => {
    let ended = false;
    const gate = await startGate((req, res) => {
      req.on('end', () => { ended = true; res.end('done'); });
      req.on('error', () => undefined);
      req.resume();
    });
    const id = requestId();
    const bytes = Buffer.concat([
      id,
      frame(gate.key, id, 0, requestLabel, false, JSON.stringify({ ...get, method: 'POST' })),
      frame(gate.key, id, 2, requestLabel, true, 'second'),
      frame(gate.key, id, 1, requestLabel, false, 'first'),
    ]);
    const response = await gate.post(bytes);
    expect(openResponse(Buffer.from(await response.arrayBuffer()), gate.key, id).status).toBe(502);
    expect(ended).toBe(false);
  });
});
