import { afterEach, describe, expect, test, vi } from 'vitest';

const key = 'A'.repeat(43);
const origin = 'https://example.trycloudflare.com';
let run = 0;

// Loads the compiled key page script against a fake page at `url`. `verdict` is what the
// service worker answers, or an error that registering it throws.
async function open(url: string, verdict: unknown = true) {
  const element = { textContent: '' };
  const replace = vi.fn();
  const reload = vi.fn();
  const fetch = vi.fn();
  const posted: { key?: Uint8Array; join?: boolean }[] = [];
  const worker = {
    postMessage(message: { key?: Uint8Array; join?: boolean }, [port]: MessagePort[]) {
      posted.push(message);
      port.postMessage(verdict);
      port.close();
    },
  };
  const register = vi.fn(async (_script: string, _options: { scope: string }) => {
    if (verdict instanceof Error) throw verdict;
  });
  const { pathname, search, hash } = new URL(url, origin);
  vi.stubGlobal('document', { getElementById: (id: string) => (id === 'result' ? element : null) });
  vi.stubGlobal('location', { pathname, search, hash, replace, reload });
  vi.stubGlobal('navigator', { serviceWorker: { register, ready: Promise.resolve({ active: worker }) } });
  vi.stubGlobal('fetch', fetch);
  await import('../compiled/browser.js?run=' + ++run);
  await vi.waitFor(() => expect(element.textContent !== '' || replace.mock.calls.length + reload.mock.calls.length > 0).toBe(true));
  return { element, replace, reload, fetch, register, posted };
}

afterEach(() => vi.unstubAllGlobals());

describe('key page script', () => {
  const unlinked: [string, string][] = [
    ['no fragment', '/docs'],
    ['an empty key', '/docs#key='],
    ['a key that is too short', '/docs#key=' + key.slice(1)],
    ['a key that is too long', '/docs#key=' + key + 'A'],
    ['a key with characters outside base64url', '/docs#key=' + key.slice(1) + '!'],
    ['the key under another name', '/docs#token=' + key],
    ['the key in the query string instead of the fragment', '/docs?key=' + key],
  ];

  test.each(unlinked)('asks the worker to agree on a key, and sends no key, with %s', async (_name, url) => {
    const { posted, register } = await open(url);
    expect(register).toHaveBeenCalledExactlyOnceWith('/.tofu/sw.js', { scope: '/' });
    expect(posted).toEqual([{ join: true }]);
  });

  test.each(unlinked)('asks for the full link when the worker cannot agree on a key, with %s', async (_name, url) => {
    const { element, replace } = await open(url, false);
    expect(element.textContent).toBe('Open the full link with its key.');
    expect(replace).not.toHaveBeenCalled();
  });

  test.each(['/docs/guides?tab=1', '/app#/settings/users', '/docs#token=' + key])(
    'reloads %s as it is once the worker has agreed on a key, showing nothing', async url => {
      const { replace, reload, element } = await open(url);
      expect(reload).toHaveBeenCalledOnce();
      expect(replace).not.toHaveBeenCalled();
      expect(element.textContent).toBe('');
    });

  test('asks for the full link in a browser without service workers and no key', async () => {
    const element = { textContent: '' };
    vi.stubGlobal('document', { getElementById: () => element });
    vi.stubGlobal('location', { pathname: '/', search: '', hash: '', replace: vi.fn() });
    vi.stubGlobal('navigator', {});
    await import('../compiled/browser.js?run=' + ++run);
    await vi.waitFor(() => expect(element.textContent).toBe('Open the full link with its key.'));
  });

  test('registers the service worker for every path', async () => {
    const { register } = await open('/docs#key=' + key);
    expect(register).toHaveBeenCalledExactlyOnceWith('/.tofu/sw.js', { scope: '/' });
  });

  test('hands the 32 key bytes to the service worker', async () => {
    const { posted } = await open('/docs#key=' + key.slice(0, 42) + 'E');
    expect(posted).toHaveLength(1);
    expect(Buffer.from(posted[0].key!).toString('base64url')).toBe(key.slice(0, 42) + 'E');
  });

  test('sends nothing to the network itself', async () => {
    const { fetch } = await open('/docs#key=' + key);
    expect(fetch).not.toHaveBeenCalled();
  });

  test('reloads the same path and query without the key once the worker accepts it, showing nothing', async () => {
    const { replace, element } = await open('/docs/guides?tab=1#key=' + key);
    expect(replace).toHaveBeenCalledExactlyOnceWith('/docs/guides?tab=1');
    expect(element.textContent).toBe('');
  });

  test.each([false, null, 'true', 1])('reports failure and stays on the page when the worker answers %o', async verdict => {
    const { element, replace } = await open('/docs#key=' + key, verdict);
    expect(element.textContent).toBe('Could not unlock this link.');
    expect(replace).not.toHaveBeenCalled();
  });

  test('reports failure when the service worker cannot be registered', async () => {
    const { element, replace } = await open('/docs#key=' + key, new Error('not allowed'));
    expect(element.textContent).toBe('Could not unlock this link.');
    expect(replace).not.toHaveBeenCalled();
  });

  test('reports failure in a browser without service workers', async () => {
    vi.stubGlobal('document', { getElementById: () => element });
    const element = { textContent: '' };
    vi.stubGlobal('location', { pathname: '/', search: '', hash: '#key=' + key, replace: vi.fn() });
    vi.stubGlobal('navigator', {});
    await import('../compiled/browser.js?run=' + ++run);
    await vi.waitFor(() => expect(element.textContent).toBe('Could not unlock this link.'));
  });
});
