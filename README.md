# impersonate-proxy

**Make curl, Playwright, or any HTTP client look like real Chrome, Safari or Firefox — at the TLS, HTTP/2 and header layers — and see what your WAF and bot detection really catch.**

[![Release](https://img.shields.io/github/v/release/ytkoka/impersonate-proxy?filter=v*)](https://github.com/ytkoka/impersonate-proxy/releases)
[![Docker](https://img.shields.io/badge/ghcr.io-impersonate--proxy-2496ED?logo=docker&logoColor=white)](https://github.com/ytkoka/impersonate-proxy/pkgs/container/impersonate-proxy)
[![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-extension-4285F4?logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)
[![MCP server](https://img.shields.io/badge/MCP-server-000000)](impersonate-mcp/README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

**English** | [日本語](README.ja.md) | [简体中文](README.zh-CN.md)

```console
$ curl -s https://tls.peet.ws/api/all | jq -r .tls.ja4
t13d497h2_0d8feac7bc37_7395dae3b2f3      # curl 8.7 on macOS: obviously not a browser

$ curl -s -x http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all | jq -r .tls.ja4
t13d1517h2_8daaf6152771_cb7bf5808d99     # the same JA4 as Chrome 158, measured from the real browser
```

## Why impersonate-proxy?

- **No code changes.** Anything that can use an HTTP proxy works: curl, browsers, Playwright, scanners, your own scripts.
- **Consistent across every layer.** Each preset imitates one browser version in the TLS ClientHello (JA3 / JA4), the HTTP/2 connection (SETTINGS, WINDOW_UPDATE, pseudo-header order), the header order, the User-Agent and the Client Hints. A mismatch between layers is the easiest bot signal to catch, so a test fails the build if they drift apart.
- **Measured, not guessed.** Chrome 158 and Safari 26.6 were measured against the installed browsers on 2026-12-05, and `make measure` re-checks them.
- **Switch at runtime.** Change the fingerprint from the management API, the Chrome extension, or an MCP server for AI agents. No restart needed.
- **Custom JA3 / JA4.** Build any ClientHello yourself: cipher suites, curves, versions, extensions.
- **Source IP testing.** Route through upstream SOCKS5 / HTTP CONNECT proxies (one by name, `rotate` or `random`), or set `X-Forwarded-For` / `True-Client-IP`.
- **Target only some hosts.** The host filter impersonates the hosts you list and passes the rest through untouched.

|  | impersonate-proxy | curl-impersonate | curl_cffi / tls-client | mitmproxy |
|---|:-:|:-:|:-:|:-:|
| How you use it | HTTP proxy, any client | a curl build | a library in your code | HTTP proxy, any client |
| Browser TLS + HTTP/2 fingerprint | ✅ | ✅ | ✅ | — |
| Switch browser without touching the client | ✅ API / extension / MCP | — | — | — |

## Quick start

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
make run    # needs Go: builds, generates ca.crt, listens on 127.0.0.1:8080
```

In another terminal, see what a server receives:

```bash
curl -s -x http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all \
  | jq '{ja4: .tls.ja4, http2: .http2.akamai_fingerprint, ua: .user_agent}'
```

- **No Go?** Run `docker compose up -d` instead. The CA is written to `./data/ca.crt`; on Linux, create `./data` for the container user first ([Docker](docs/setup.md#docker)).
- **Browsers** need the CA in the system trust store: `make trust-ca` on macOS, or see [Trust the CA certificate](docs/setup.md#3-trust-the-ca-certificate) for Linux and Firefox.

## Use it with

**Browsers.** Set the HTTP/HTTPS proxy to `127.0.0.1:8080`. The [Chrome extension](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn) turns the proxy on and off and switches the preset, User-Agent, client IP and upstream proxy from the toolbar ([details](docs/usage.md#chrome-extension)).

<img src="image/chrome-extension.png" alt="Chrome extension popup" width="280">

**Playwright.**

```js
const context = await browser.newContext({ proxy: { server: 'http://127.0.0.1:8080' } });
```

[`examples/waf-fingerprint-test.js`](examples/waf-fingerprint-test.js) cycles through the presets and records the WAF's allow / block verdict for each.

**Scripts and CI.** Switch the fingerprint through the management API; the change applies to new connections at once:

```bash
curl -s -X POST http://127.0.0.1:8081/api/config -d '{"tls_preset":"safari"}'
```

**AI agents.** [`impersonate-mcp`](docs/mcp.md) is an MCP server that lets Claude or any MCP client switch presets, verify the fingerprint and fetch pages through the proxy.

## Browser presets

| Preset | Browser imitated | JA4 | Source |
|---|---|---|---|
| `chrome` | Chrome 158, macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | measured 2026-12-05 |
| `edge` | Edge 158, Windows | same as `chrome` | derived from Chrome 158 |
| `firefox` | Firefox 155, macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | published capture |
| `safari` | Safari 26.6.2, macOS | `t13d2013h2_a09f3c656075_7f0f34a4126d` | measured 2026-12-05 |
| `ios` | Safari 26.0, iOS | `t13d2015h2_a09f3c656075_c258b721e490` | published capture |
| `custom` | your own ClientHello | — | [Custom TLS fingerprint](docs/configuration.md#custom-tls-fingerprint-preset-custom) |

`random` and `golang` are also available. The HTTP/2 fingerprints, request header orders and sources are listed in the [browser fingerprint reference](docs/configuration.md#browser-fingerprint-reference).

## How it works

```
curl / browser / Playwright
        │  HTTP CONNECT (to proxy)
        ▼
┌─────────────────────────────────────────┐
│            impersonate-proxy            │
│                                         │
│  MITM TLS ◄──────────────► uTLS         │
│  (our CA cert)          (custom JA3/4)  │
│                                         │
│  Header rewriter (UA, order, add/del)   │
│  HTTP/2 framer  (SETTINGS, WINDOW_UPDATE│
│                  pseudo-header order)   │
└─────────────────────────────────────────┘
        │  Custom TLS ClientHello + HTTP/2
        ▼
   Target server / WAF
```

The proxy terminates the client's TLS with its own CA, then opens a new connection to the target with the preset browser's ClientHello ([uTLS](https://github.com/refraction-networking/utls)) and HTTP/2 framing, rewriting the request headers on the way.

## Documentation

- [Installation and setup](docs/setup.md): prerequisites, CA trust, Docker, cleanup
- [Configuration](docs/configuration.md): `config.yaml`, management API, host filter, presets, User-Agent and Client Hints, custom JA3 / JA4, upstream proxies
- [Usage](docs/usage.md): curl, Chrome extension, Playwright, verifying fingerprints
- [MCP server](docs/mcp.md): tools, options, security notes
- [Development](docs/development.md): project structure, Makefile targets
- [Limitations](docs/limitations.md)

## Limitations

- Clients must trust the proxy's CA (it is a MITM proxy).
- The proxy changes what the network sees, not the browser: JavaScript-based detection still sees the real browser (`navigator.userAgent`, canvas, and so on).
- The client→proxy leg is HTTP/1.1; only proxy→server uses HTTP/2. No HTTP/3.

See [all limitations](docs/limitations.md).

## Legal notice

This tool is intended for **authorized security testing only** — for example, testing WAF and bot-detection configurations on systems you own or have explicit written permission to test.

Using this tool against systems without authorization may violate applicable laws (such as the Computer Fraud and Abuse Act, Japan's Unauthorized Computer Access Law, or equivalent legislation in your jurisdiction) and the terms of service of the target.

**The authors accept no liability for misuse.**

## Acknowledgements

- [uTLS](https://github.com/refraction-networking/utls) — TLS fingerprint customization
- [tls.peet.ws](https://tls.peet.ws) — Fingerprint inspection API used in examples
- [JA4+](https://github.com/FoxIO-LLC/ja4) — Fingerprinting standard reference

## License

[MIT](LICENSE)
