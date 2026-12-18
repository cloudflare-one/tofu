import { spawnSync } from 'node:child_process';
import { createServer } from 'node:net';
import { once } from 'node:events';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';

const fixture = fileURLToPath(new URL('./fixtures/gate-roundtrip.ts', import.meta.url));

describe('Node settings that change how the gate connects', () => {
  test('sends app traffic straight to the app when an environment proxy is configured', async () => {
    const probe = createServer().listen(0, '127.0.0.1');
    await once(probe, 'listening');
    const { port } = probe.address() as { port: number };
    probe.close();
    await once(probe, 'close');

    const result = spawnSync(process.execPath, [fixture, String(port)], {
      encoding: 'utf8',
      timeout: 8000,
      // The test's own requests go to 127.0.0.1 and skip the proxy; the gate dials "localhost".
      env: { ...process.env, NODE_USE_ENV_PROXY: '1', HTTP_PROXY: 'http://127.0.0.1:' + port, NO_PROXY: '127.0.0.1' },
    });
    expect(result.stderr.replace(/^.*Warning.*\n(.*--trace-warnings.*\n)?/gm, '')).toBe('');
    expect(JSON.parse(result.stdout)).toEqual({ proxied: 0, status: 200, body: 'app' });
  });

  test('still forwards over IPv4 with network family autoselection off', () => {
    const result = spawnSync(process.execPath, ['--no-network-family-autoselection', fixture], {
      encoding: 'utf8',
      timeout: 8000,
    });
    expect(result.stderr).toBe('');
    expect(JSON.parse(result.stdout)).toEqual({ proxied: 0, status: 200, body: 'app' });
  });
});
