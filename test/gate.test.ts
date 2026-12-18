import { describe, expect, test } from 'vitest';
import { keyPage, startGate } from './helpers.ts';

describe('gate for a request that is not sealed with the key', () => {
  test('listens on loopback only', async () => {
    const { address } = await startGate();
    expect(address.address).toBe('127.0.0.1');
  });

  test('serves the key page at the root', async () => {
    const { send, page } = await startGate();
    const response = await send('/');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/^text\/html/);
    expect(await response.text()).toBe(page);
    expect(page).toMatch(keyPage);
  });

  test.each(['/docs/guides/install/linux', '/users/42?tab=posts', '/browser.js', '/sw.js', '/.tofu/tunnel', '/.tofu/join', '/.tofu/other'])(
    'serves the key page instead of the app on GET %s', async path => {
      const { send, page, calls } = await startGate();
      expect(await (await send(path)).text()).toBe(page);
      expect(calls()).toBe(0);
    });

  test('serves the key page script', async () => {
    const { send } = await startGate();
    const response = await send('/.tofu/browser.js');
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/^text\/javascript/);
    expect(await response.text()).toContain('/.tofu/sw.js');
  });

  test('serves the service worker as a classic script allowed to control every path', async () => {
    const { send } = await startGate();
    const response = await send('/.tofu/sw.js');
    const script = await response.text();
    expect(response.status).toBe(200);
    expect(response.headers.get('content-type')).toMatch(/^text\/javascript/);
    expect(response.headers.get('service-worker-allowed')).toBe('/');
    expect(script).toContain('/.tofu/tunnel');
    expect(script).not.toMatch(/^\s*(import|export)\s|exports\./m);
  });

  test('answers HEAD with headers and no body', async () => {
    const { send } = await startGate();
    const response = await send('/any/path', { method: 'HEAD' });
    expect(response.status).toBe(200);
    expect(await response.text()).toBe('');
  });

  test.each(['POST', 'PUT', 'PATCH', 'DELETE'])('refuses %s with 404 and never calls the app', async method => {
    const { send, calls } = await startGate();
    expect((await send('/api/items', { method, body: 'x' })).status).toBe(404);
    expect(calls()).toBe(0);
  });

  test('closes websocket upgrades without calling the app', async () => {
    const { upgrade, calls } = await startGate();
    expect(await upgrade()).toBe('');
    expect(calls()).toBe(0);
  });

  test('gives no address a way past the key, whatever CF-Connecting-IP says', async () => {
    const { send, sealed, page, calls } = await startGate();
    const headers = { 'CF-Connecting-IP': '203.0.113.7' };
    expect((await sealed('GET', '/')).status).toBe(200);
    expect(calls()).toBe(1);
    expect(await (await send('/a/b', { headers })).text()).toBe(page);
    expect((await send('/api', { method: 'POST', headers })).status).toBe(404);
    expect(calls()).toBe(1);
  });

  test('sends no-store and nosniff on every answer and a locked-down policy on the key page', async () => {
    const { send } = await startGate();
    for (const path of ['/', '/.tofu/browser.js', '/.tofu/sw.js']) {
      const { headers } = await send(path);
      expect(headers.get('cache-control')).toBe('no-store');
      expect(headers.get('referrer-policy')).toBe('no-referrer');
      expect(headers.get('x-content-type-options')).toBe('nosniff');
    }
    const policy = (await send('/')).headers.get('content-security-policy');
    expect(policy).toContain("default-src 'none'");
    expect(policy).toContain("worker-src 'self'");
  });

  test('never puts the key in the page or the scripts', async () => {
    const { send, key } = await startGate();
    expect(Buffer.from(key, 'base64url')).toHaveLength(32);
    for (const path of ['/', '/.tofu/browser.js', '/.tofu/sw.js']) {
      expect(await (await send(path)).text()).not.toContain(key);
    }
  });

  test('uses a new key and a new key page for every run', async () => {
    const first = await startGate();
    const second = await startGate();
    expect(first.key).not.toBe(second.key);
    expect(first.page).not.toBe(second.page);
  });
});
