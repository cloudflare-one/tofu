import { once } from 'node:events';
import { createServer, type RequestListener } from 'node:http';
import { connect, type AddressInfo } from 'node:net';
import { onTestFinished } from 'vitest';
// The gate reads its compiled browser scripts, so tests run against the build.
import { startGate as startRealGate } from '../compiled/gate.js';
import { call, joinGate } from './client.ts';

export const keyPage = /<pre id="result"><\/pre><script type="module" src="\/\.tofu\/browser\.js">/;

const echo: RequestListener = (req, res) => res.end('app ' + req.method + ' ' + req.url);

// Starts a local app and a gate in front of it; both close when the test ends.
export async function startGate(handler: RequestListener = echo, host = '127.0.0.1') {
  let calls = 0;
  const app = createServer((req, res) => { calls++; handler(req, res); });
  app.on('upgrade', (req, socket) =>
    socket.end('HTTP/1.1 101 Switching Protocols\r\nX-Path: ' + req.url + '\r\n\r\n'));
  app.listen(0, host);
  await once(app, 'listening');
  const gate = await startRealGate(0, (app.address() as AddressInfo).port);
  onTestFinished(() => {
    gate.server.closeAllConnections();
    gate.server.close();
    app.closeAllConnections();
    app.close();
  });
  const address = gate.server.address() as AddressInfo;
  const origin = 'http://127.0.0.1:' + address.port;

  // A plain request, as anyone without the key can send it.
  const send = (path: string, init: RequestInit = {}) => fetch(origin + path, init);
  // Raw bytes to the sealed endpoint.
  const post = (body: Buffer) => fetch(origin + '/.tofu/tunnel', { method: 'POST', body });
  // A sealed request, as the service worker sends it.
  const sealed = (method: string, url: string, init?: Parameters<typeof call>[4]) => call(origin, gate.key, method, url, init);
  // What a browser at address `ip` does: open the full link (a ping sealed with the link key),
  // or agree on a key of its own.
  const openLink = (ip?: string) => call(origin, gate.key, '', '', { head: { ping: true }, ip });
  const join = (ip?: string, change?: (reply: Buffer) => Buffer) => joinGate(origin, ip, change);
  const sealedWith = (key: string, method: string, url: string, init?: Parameters<typeof call>[4]) => call(origin, key, method, url, init);
  // Sends a raw websocket handshake and returns what arrives before the socket closes.
  const upgrade = async (path = '/hmr') => {
    const socket = connect(address.port, '127.0.0.1');
    socket.write('GET ' + path + ' HTTP/1.1\r\nHost: x\r\nConnection: Upgrade\r\nUpgrade: websocket\r\n\r\n');
    let reply = '';
    socket.on('data', chunk => { reply += chunk; });
    await once(socket, 'close');
    return reply;
  };

  return { ...gate, app, address, origin, send, post, sealed, sealedWith, openLink, join, upgrade, calls: () => calls };
}
