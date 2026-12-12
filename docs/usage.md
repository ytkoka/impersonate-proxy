# Usage

[← Back to README](../README.md) | [Installation and setup](setup.md) · [Configuration](configuration.md) · **Usage** · [MCP server](mcp.md) · [Development](development.md) · [Limitations](limitations.md)

### Start the proxy

```bash
make run
# Kills any previous instance on port 8080, rebuilds, and starts.
```

To switch fingerprint profiles, edit `config.yaml` and re-run `make run`.

### curl

```bash
# With CA trusted system-wide (after make trust-ca):
curl --proxy http://127.0.0.1:8080 https://tls.peet.ws/api/all

# Without system trust — pass CA explicitly:
curl --proxy http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all
```

### Chrome extension

The `chrome-extension/` directory contains a Manifest V3 extension that controls the proxy from the browser toolbar.

<img src="assets/chrome-extension-demo.gif" alt="Chrome extension: turn the proxy on, switch the TLS preset to Safari, set a random User-Agent and apply" width="320">

**Installation:**

**Option A — Chrome Web Store (recommended):** [![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)

**Option B — Load unpacked (for development, or to try unreleased changes):**

1. Open `chrome://extensions` in Chrome
2. Enable **Developer mode** (toggle in the top-right corner)
3. Click **Load unpacked** and select the `chrome-extension/` folder

**Controls:**

| Control | What it does |
|---|---|
| Proxy toggle | Enables / disables Chrome's proxy setting (routes traffic through `:8080`) |
| TLS Preset | Switches the uTLS fingerprint preset (chrome / firefox / safari / edge / ios / random / golang / **custom**) |
| Cipher Suites / Curves / TLS Versions / Extensions | Shown when **Custom (JA3/JA4)** is selected — the same fields as `custom_hello` in `config.yaml`, letting you dial in an arbitrary JA3/JA4 fingerprint without editing YAML or restarting the proxy |
| Client IP | Sets `X-Forwarded-For` and `True-Client-IP` on every request |
| User-Agent | Overrides the HTTP `User-Agent` header. **Auto** follows the selected TLS preset (see [User-Agent auto mode](configuration.md#user-agent-auto-mode-user_agent-auto)); **Random** picks a random UA of the preset's browser per request. Auto and Random are mutually exclusive |
| Upstream proxy | Enables routing through an upstream SOCKS5/HTTP-CONNECT proxy and selects which one (or `rotate`/`random`) — see [Upstream proxy](configuration.md#upstream-proxy) |
| Apply button | POSTs the new settings to the management API; takes effect immediately |
| API field | Address of the management API (default `http://127.0.0.1:8081`) |

> **User-Agent scope:** The extension changes the HTTP `User-Agent` **header** only. JavaScript's `navigator.userAgent` is controlled by Chrome itself and is not affected. To spoof both simultaneously, launch Chrome with `--user-agent="..."` alongside the proxy settings.

### Playwright (Node.js)

```js
const { chromium } = require('playwright');

const browser = await chromium.launch();
const context = await browser.newContext({
  proxy: { server: 'http://127.0.0.1:8080' },
});
// If CA is not in the system keychain, set before launching:
// NODE_EXTRA_CA_CERTS=./ca.crt node script.js
const page = await context.newPage();
await page.goto('https://tls.peet.ws/api/all');
```

For a more complete example — cycling through presets via the management API and recording a WAF's allow/block verdict for each — see [`examples/waf-fingerprint-test.js`](../examples/waf-fingerprint-test.js).

### Playwright (Python)

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch()
    context = browser.new_context(proxy={"server": "http://127.0.0.1:8080"})
    page = context.new_page()
    page.goto("https://tls.peet.ws/api/all")
```

Set `NODE_EXTRA_CA_CERTS` (Node) or `REQUESTS_CA_BUNDLE` (Python) if the CA is not trusted system-wide.

## Verifying fingerprints

[tls.peet.ws](https://tls.peet.ws) returns the full fingerprint breakdown for any request it receives. Pipe the output through `jq` or Python for a readable view:

```bash
curl -s --proxy http://127.0.0.1:8080 --cacert ca.crt \
  https://tls.peet.ws/api/all | python3 -m json.tool
```

Key fields to check:

| Field | Description |
|-------|-------------|
| `tls.ja3_hash` | JA3 fingerprint hash |
| `tls.ja4` | JA4 fingerprint string |
| `http2.akamai_fingerprint` | HTTP/2 fingerprint string (SETTINGS + WINDOW\_UPDATE + pseudo-header order) — field name is defined by the tls.peet.ws API |
| `http1.headers` | Header names in the order received by the server |
| `user_agent` | User-Agent as seen by the server |
| `ip` | Source IP as seen by the server — verify `X-Forwarded-For` / `True-Client-IP` spoofing here |
