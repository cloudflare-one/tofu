// Makes one sealed request through a gate in a fresh Node process, so a test can set Node flags
// and environment for it. Listens as an HTTP proxy on the port in argv[2] (0 for any) and prints
// how many requests that proxy saw and what came back from the app.
import { once } from 'node:events';
import { createServer } from 'node:http';
import type { AddressInfo } from 'node:net';
import { startGate } from '../../compiled/gate.js';
import { call } from '../client.ts';

let proxied = 0;
const proxy = createServer((_req, res) => { proxied++; res.end('proxy'); });
proxy.listen(Number(process.argv[2] ?? 0), '127.0.0.1');
const app = createServer((_req, res) => res.end('app'));
app.listen(0, '127.0.0.1');
await Promise.all([once(proxy, 'listening'), once(app, 'listening')]);

const gate = await startGate(0, (app.address() as AddressInfo).port);
const origin = 'http://127.0.0.1:' + (gate.server.address() as AddressInfo).port;
const reply = await call(origin, gate.key, 'GET', '/');
console.log(JSON.stringify({ proxied, status: reply.status, body: reply.body.toString() }));
process.exit(0);
