# tofu

Share a local port through a Cloudflare Quick Tunnel, with a second layer of
encryption that the relay cannot open.

```sh
npx cf-tofu 5173
```

It behaves like `cloudflared tunnel --url http://localhost:5173` and prints one
link. The link carries a key after `#`, which browsers never send to a server.
Pages, files, paths and headers of your app cross Cloudflare as AES-256-GCM
bytes sealed under a key Cloudflare does not have. Your app needs no change.

> tofu is a community project. It is not made, endorsed or supported by
> Cloudflare, Inc. It runs the official `cloudflared` binary unmodified.

## How it works

```text
you:  npx cf-tofu 5173
        |
        +-- gate on a free loopback port, random 256-bit key
        +-- cloudflared Quick Tunnel to the gate
                          |
browser <-- HTTPS --> Cloudflare edge <-- tunnel --> gate --> your app on 5173
   |                  (sees sealed bytes)             |
   +-- service worker seals every request             +-- opens each request, calls the
       and opens every response                           app on loopback, seals the answer
```

1. Open the full link. A small page reads the key from the fragment and hands
   it to a service worker, which keeps it as a non-extractable key. The page
   reloads into your app with the key gone from the address bar.
2. From then on that browser needs no key, on any path, until you press Ctrl+C.
3. Another browser on the same public IP address (a new profile, a private
   window) needs no key either. It agrees on a key of its own with the gate,
   using X25519 and ML-KEM-768 together, so a recording of that exchange stays
   safe against a future quantum computer.
4. Anyone else sees "Open the full link with its key."

"tofu" is trust on first use: the first visit is the moment trust is set up.

## What it protects, and what it does not

A relay that **records** traffic learns the hostname and the size and timing of
requests. It learns no path, header, page or file, and a recorded request
cannot be replayed.

It does not protect against:

- **A relay that tampers.** The key page and the service worker arrive through
  the relay, the relay reports the visitor's IP address, and it carries the key
  agreement. A relay that changes any of these can get a key.
- **People on the same public IP address** as someone who opened the full link
  (office, cafe, VPN exit, mobile carrier). They reach the app without the link
  until the CLI stops.
- **Anyone who has the full link.** Treat the whole link as a secret.
- **The first request.** Its path is visible before the service worker exists.

Other limits today:

- Websockets are refused, so hot reload does not work through the link.
- Cookies do not pass: a service worker cannot read or set them, so apps that
  sign in with cookies do not stay signed in.
- An app that registers its own site-wide service worker replaces tofu's.
- Uploads are held in browser memory before they are sealed. Downloads stream.
- A browser without ML-KEM-768 in Web Crypto must use the full link.

The wire format is documented at the top of [`src/gate.ts`](src/gate.ts).

## Requirements

- Node.js 26 or newer.
- `cloudflared` on `PATH`, or let tofu download the pinned official release. It
  verifies the SHA-256 digest and caches the binary in `~/.cache/cf-tofu`
  (override with `TOFU_CACHE_DIR`). Automatic download covers macOS and Linux
  on x64 or ARM64, and Windows x64.
- No Cloudflare account and no domain. A Quick Tunnel hostname is temporary,
  and its DNS can take a few minutes to appear before the link is printed.

## Run from source

```sh
git clone https://github.com/cloudflare-one/tofu
cd tofu
npm ci
npm run build
node compiled/cli.js 5173
```

## Contributing

Everyone is welcome. See [CONTRIBUTING.md](CONTRIBUTING.md). Report security
problems privately as described in [SECURITY.md](SECURITY.md).

## License

[MIT](LICENSE)
