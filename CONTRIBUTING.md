# Contributing to tofu

Thanks for helping. Issues, questions and pull requests are all welcome.

## Setup

You need Node.js 26 or newer (`.nvmrc` names the version).

```sh
npm ci
npm test          # builds, then runs the Vitest suite
node compiled/cli.js 5173   # run your build against an app on port 5173
```

The tests do not open a tunnel and need no network or Cloudflare account.

## Layout

| Path | What it is |
|---|---|
| `src/cli.ts` | Command line: starts the gate and `cloudflared`, prints the link, cleans up |
| `src/cloudflared.ts` | Finds `cloudflared`, or downloads and verifies the pinned release |
| `src/gate.ts` | Local HTTP gate: key page, sealed tunnel endpoint, key agreement, forwarding to the app. The wire format is described at the top |
| `src/browser.ts` | Key page script: hands the key to the service worker, or asks it to agree on one |
| `src/sw.cts` | Service worker: stores the key, seals requests, opens responses |
| `test/client.ts` | A second implementation of the wire format, used to test the gate |
| `test/*.test.ts` | One file per area: `gate`, `tunnel`, `join`, `forward`, `sw`, `browser`, `cli`, `environment` |

## Ground rules

- **No runtime dependencies.** `npx` should start fast and the code that
  handles keys should be readable in one sitting. Use Node and browser
  built-ins. Dev dependencies are fine when they earn their place.
- **Every behavior change comes with tests.** Add small named cases to the
  matching test file. For a security check, make sure a test fails when the
  check is removed.
- **A change to the wire format changes its version label** (`tofu/v2/...`) and
  the description in `src/gate.ts`.
- **Say what you did not verify.** If you could not run something through a
  real tunnel or a browser, write that in the pull request.
- Keep pull requests to one topic, and match the style of the code around
  your change.

## Good places to start

- Sealed websockets, so hot reload works through the link.
- Cookie pass-through.
- Streaming uploads.
- Checks in browsers other than Chrome, and on macOS and Windows.

## Security

Do not open a public issue for a vulnerability. See [SECURITY.md](SECURITY.md).

## License

By contributing you agree that your contribution is licensed under the
[MIT License](LICENSE).

## Releasing

Maintainers publish to npm by pushing a version tag. Bump `version` in
`package.json`, merge, then:

```sh
git tag v0.1.1 && git push origin v0.1.1
```

The `publish` workflow runs the tests and publishes `cf-tofu` using the
`NPM_TOKEN` repository secret. It fails if the tag does not match `package.json`.
