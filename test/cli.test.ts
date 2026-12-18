import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import { describe, expect, test } from 'vitest';

const cli = fileURLToPath(new URL('../compiled/cli.js', import.meta.url));
const run = (...args: string[]) => spawnSync(process.execPath, [cli, ...args], { encoding: 'utf8', timeout: 8000 });
const usage = 'Usage: cf-tofu <local-port>';

// Only argument handling: a valid port would start a real tunnel.
describe('CLI arguments', () => {
  test.each(['--help', '-h'])('%s prints usage and exits 0', flag => {
    const result = run(flag);
    expect(result.status).toBe(0);
    expect(result.stdout).toContain(usage);
  });

  test.each([
    ['no argument', []],
    ['port 0', ['0']],
    ['a port above 65535', ['65536']],
    ['a port with trailing text', ['8787x']],
    ['a negative port', ['-1']],
    ['a URL instead of a port', ['http://localhost:5173']],
    ['a second argument', ['5173', '8080']],
    ['an unknown flag', ['--port', '5173']],
  ])('%s prints usage to stderr and exits 2 without starting a tunnel', (_name, args) => {
    const result = run(...args);
    expect(result.status).toBe(2);
    expect(result.stderr).toContain(usage);
    expect(result.stdout).toBe('');
  });
});
