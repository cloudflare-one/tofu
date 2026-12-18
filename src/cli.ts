#!/usr/bin/env node
import { spawn, type ChildProcess } from 'node:child_process';
import { mkdtemp, rm, writeFile } from 'node:fs/promises';
import type { Server } from 'node:http';
import { tmpdir } from 'node:os';
import type { AddressInfo } from 'node:net';
import { join } from 'node:path';
import { createInterface } from 'node:readline';
import { setTimeout as delay } from 'node:timers/promises';
import { findCloudflared } from './cloudflared.js';
import { startGate } from './gate.js';

const usage = 'Usage: cf-tofu <local-port>';

async function run(appPort: number): Promise<void> {
  const stop = new AbortController();
  const interrupt = () => stop.abort();
  process.on('SIGINT', interrupt);
  process.on('SIGTERM', interrupt);
  let work: string | undefined;
  let server: Server | undefined;
  let child: ChildProcess | undefined;
  let ended: Promise<void> | undefined;
  let lastLine = '';
  let origin: string | undefined;

  try {
    // The gate takes a free loopback port and forwards unlocked visitors to the app port.
    const gate = await startGate(0, appPort);
    server = gate.server;
    const port = (server.address() as AddressInfo).port;
    work = await mkdtemp(join(tmpdir(), 'tofu-'));
    stop.signal.throwIfAborted();
    const command = await findCloudflared(work, stop.signal);
    const config = join(work, 'cloudflared.yml');
    await writeFile(config, '{}\n', { mode: 0o600 });
    stop.signal.throwIfAborted();

    const tunnel = spawn(command, [
      'tunnel', '--config', config, '--no-autoupdate', '--url', 'http://127.0.0.1:' + port,
    ], { stdio: ['ignore', 'pipe', 'pipe'], windowsHide: true });
    child = tunnel;
    let exit: Error | undefined;
    ended = new Promise<void>(resolve => {
      tunnel.once('error', error => { exit = error; });
      tunnel.once('close', (code, signal) => {
        exit ??= new Error('cloudflared stopped (' + (code ?? signal) + ').');
        resolve();
      });
    });

    for (const stream of [tunnel.stdout, tunnel.stderr]) {
      const lines = createInterface({ input: stream });
      lines.on('line', line => {
        if (line.trim()) lastLine = line;
        origin ??= line.match(/https:\/\/[a-z0-9-]+\.trycloudflare\.com(?=\s|\/|$)/)?.[0];
      });
    }

    console.error('Waiting for Quick Tunnel and public DNS…');
    const deadline = AbortSignal.timeout(300_000);
    const startup = AbortSignal.any([stop.signal, deadline]);
    while (true) {
      if (exit) throw exit;
      startup.throwIfAborted();
      if (origin && await isReady(origin, gate.page, startup)) break;
      await delay(2500, undefined, { signal: startup });
    }

    const link = new URL(origin!);
    link.hash = new URLSearchParams({ key: gate.key }).toString();
    console.log(link.href);
    await Promise.race([
      ended.then(() => { if (exit) throw exit; }),
      delay(2_147_483_647, undefined, { signal: stop.signal, ref: false }),
    ]);
  } catch (error) {
    if (!stop.signal.aborted) {
      const message = error instanceof Error ? error.message : String(error);
      const timedOut = error instanceof Error && (error.name === 'TimeoutError' || error.name === 'AbortError');
      console.error(timedOut ? 'Timed out waiting for Quick Tunnel or its public DNS.' : message);
      if (lastLine) console.error(lastLine);
      process.exitCode = 1;
    }
  } finally {
    stop.abort();
    if (child?.pid && child.exitCode === null && child.signalCode === null) {
      child.kill('SIGTERM');
      const force = setTimeout(() => child?.kill('SIGKILL'), 4000);
      try { await ended; } finally { clearTimeout(force); }
    }
    server?.close();
    server?.closeAllConnections();
    if (work) await rm(work, { recursive: true, force: true });
    process.off('SIGINT', interrupt);
    process.off('SIGTERM', interrupt);
  }
}

async function isReady(origin: string, page: string, startup: AbortSignal): Promise<boolean> {
  try {
    const response = await fetch(origin, {
      redirect: 'error',
      signal: AbortSignal.any([startup, AbortSignal.timeout(5000)]),
    });
    return await response.text() === page && response.ok;
  } catch {
    return false;
  }
}

const [input, ...extra] = process.argv.slice(2);
if (input === '--help' || input === '-h') {
  console.log(usage);
} else if (!input || !/^\d{1,5}$/.test(input) || Number(input) < 1 || Number(input) > 65535 || extra.length) {
  console.error(usage);
  process.exitCode = 2;
} else {
  await run(Number(input));
}
