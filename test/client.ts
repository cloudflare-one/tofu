// A second implementation of the sealed stream, written with Node crypto and kept apart from
// the gate and the service worker, so the tests check all three against one format.
import { createCipheriv, createDecipheriv, createPublicKey, decapsulate, diffieHellman, generateKeyPairSync, hkdfSync, randomBytes } from 'node:crypto';

export const chunkSize = 65536;
export const requestLabel = Buffer.from('tofu/v2/request\n');
export const responseLabel = Buffer.from('tofu/v2/response\n');

export type Head = Record<string, unknown>;
export type Sealed = { key: string; id?: Buffer; label?: Buffer; chunk?: number };

function nonce(id: Buffer, counter: number): Buffer {
  const value = Buffer.alloc(12);
  id.copy(value);
  value.writeUInt32BE(counter, 8);
  return value;
}

export function frame(key: string, id: Buffer, counter: number, label: Buffer, last: boolean, data: Buffer | string): Buffer {
  const cipher = createCipheriv('aes-256-gcm', Buffer.from(key, 'base64url'), nonce(id, counter));
  cipher.setAAD(Buffer.concat([label, Buffer.from([last ? 1 : 0])]));
  const body = Buffer.concat([cipher.update(data), cipher.final(), cipher.getAuthTag()]);
  const lead = Buffer.alloc(5);
  lead[0] = last ? 1 : 0;
  lead.writeUInt32BE(body.length, 1);
  return Buffer.concat([lead, body]);
}

// Request ids have their first bit clear; response ids have it set.
export function requestId(): Buffer {
  const id = randomBytes(8);
  id[0] &= 0x7f;
  return id;
}

// The bytes of one sealed request: stream id, head frame, then the body in frames.
export function sealRequest(head: Head, body: Buffer | string = '', { key, id = requestId(), label = requestLabel, chunk = chunkSize }: Sealed): Buffer {
  const data = Buffer.from(body);
  const parts = [id, frame(key, id, 0, label, data.length === 0, JSON.stringify(head))];
  for (let at = 0, counter = 1; at < data.length; at += chunk, counter++) {
    parts.push(frame(key, id, counter, label, at + chunk >= data.length, data.subarray(at, at + chunk)));
  }
  return Buffer.concat(parts);
}

// Opens a sealed response to the request with stream id `id`. Throws unless every frame
// authenticates in order and the stream ends with its last frame.
export function openResponse(bytes: Buffer, key: string, id: Buffer): { status: number; headers: [string, string][]; body: Buffer } {
  const stream = bytes.subarray(0, 8);
  const label = Buffer.concat([responseLabel, id]);
  const frames: Buffer[] = [];
  let at = 8;
  let last = false;
  for (let counter = 0; !last; counter++) {
    if (at + 5 > bytes.length) throw new Error('stream ended before its last frame');
    const size = bytes.readUInt32BE(at + 1);
    const body = bytes.subarray(at + 5, at + 5 + size);
    if (body.length < size) throw new Error('frame cut short');
    const decipher = createDecipheriv('aes-256-gcm', Buffer.from(key, 'base64url'), nonce(stream, counter));
    decipher.setAAD(Buffer.concat([label, bytes.subarray(at, at + 1)]));
    decipher.setAuthTag(body.subarray(size - 16));
    frames.push(Buffer.concat([decipher.update(body.subarray(0, size - 16)), decipher.final()]));
    last = bytes[at] === 1;
    at += 5 + size;
  }
  if (at !== bytes.length) throw new Error('bytes after the last frame');
  return { ...JSON.parse(frames[0].toString()), body: Buffer.concat(frames.slice(1)) };
}

// Sends one request through the gate at `origin` the way the service worker does. `ip` is the
// visitor address the relay would report.
export async function call(origin: string, key: string, method: string, url: string,
  init: { headers?: [string, string][]; body?: Buffer | string; signal?: AbortSignal; ip?: string; head?: Head } = {}) {
  const id = requestId();
  const sent = sealRequest(init.head ?? { method, url, headers: init.headers ?? [] }, init.body, { key, id });
  const response = await fetch(origin + '/.tofu/tunnel', {
    method: 'POST', body: sent, signal: init.signal, headers: init.ip ? { 'CF-Connecting-IP': init.ip } : {},
  });
  const received = Buffer.from(await response.arrayBuffer());
  if (response.status !== 200) return { outer: response.status, sent, received, status: 0, headers: [] as [string, string][], body: Buffer.alloc(0) };
  return { outer: 200, sent, received, ...openResponse(received, key, id) };
}

// Agrees on a key with the gate the way a keyless browser does, with Node's key objects
// rather than Web Crypto. `change` lets a test play a relay that alters the gate's reply.
export async function joinGate(origin: string, ip?: string, change: (reply: Buffer) => Buffer = reply => reply) {
  const classical = generateKeyPairSync('x25519');
  const quantum = generateKeyPairSync('ml-kem-768');
  const hello = Buffer.concat([
    classical.publicKey.export({ format: 'der', type: 'spki' }).subarray(-32),
    quantum.publicKey.export({ format: 'der', type: 'spki' }).subarray(-1184),
  ]);
  const response = await fetch(origin + '/.tofu/join', { method: 'POST', body: hello, headers: ip ? { 'CF-Connecting-IP': ip } : {} });
  const received = Buffer.from(await response.arrayBuffer());
  if (response.status !== 200) return { status: response.status, hello, received, key: '' };
  const reply = change(Buffer.from(received));
  // An X25519 public key in DER is a fixed 12-byte prefix and the 32 raw bytes.
  const theirs = createPublicKey({ key: Buffer.concat([Buffer.from('302a300506032b656e032100', 'hex'), reply.subarray(0, 32)]), format: 'der', type: 'spki' });
  const secret = Buffer.concat([
    diffieHellman({ privateKey: classical.privateKey, publicKey: theirs }),
    decapsulate(quantum.privateKey, reply.subarray(32)),
  ]);
  const key = Buffer.from(hkdfSync('sha256', secret, Buffer.concat([hello, reply]), 'tofu/v2/join\n', 32)).toString('base64url');
  return { status: 200, hello, received, key };
}
