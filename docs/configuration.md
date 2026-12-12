# Configuration

[← Back to README](../README.md) | [Installation and setup](setup.md) · **Configuration** · [Usage](usage.md) · [MCP server](mcp.md) · [Development](development.md) · [Limitations](limitations.md)

Edit `config.yaml` before starting the proxy. All fields have defaults — you only need to specify what you want to override.

```yaml
listen: "127.0.0.1:8080"
mgmt_listen: "127.0.0.1:8081"  # management API used by the Chrome extension (empty to disable)
ca_cert: "ca.crt"
ca_key:  "ca.key"

tls:
  # TLS fingerprint preset (controls JA3 / JA4)
  # Options: chrome | firefox | safari | edge | ios | random | golang
  preset: "chrome"

http:
  # Override User-Agent (leave empty to pass through the client's UA)
  # "auto": use the UA matching tls.preset (passed through for random/golang/custom)
  # "random": a random UA of the TLS preset's browser and version, varying the platform
  user_agent: "auto"

  # Spoof source IP: sets both X-Forwarded-For and True-Client-IP to this value,
  # replacing any values the client may have already set (leave empty to disable)
  # client_ip: "1.2.3.4"

  # Emit headers in this order; headers not listed are appended after
  header_order:
    - "Host"
    - "User-Agent"
    - "Accept"
    - "Accept-Language"
    - "Accept-Encoding"
    - "Connection"

  # Add or overwrite headers
  add_headers:
    Accept-Language: "ja,en-US;q=0.9,en;q=0.8"

  # Remove headers before forwarding
  remove_headers: []

http2:
  enabled: true

  # The HTTP/2 fingerprint follows tls.preset (see "Browser fingerprint reference"
  # below), so switching the preset switches it too. The fields below are optional
  # overrides: set one only to pin it for EVERY preset.
  #
  # SETTINGS frame entries — id and order both affect the HTTP/2 fingerprint.
  # RFC 7540 §11.3 IDs:
  #   1=HEADER_TABLE_SIZE  2=ENABLE_PUSH  3=MAX_CONCURRENT_STREAMS
  #   4=INITIAL_WINDOW_SIZE  5=MAX_FRAME_SIZE  6=MAX_HEADER_LIST_SIZE
  # settings:
  #   - { id: 1, val: 65536 }    # Chrome's values shown here
  #   - { id: 2, val: 0 }
  #   - { id: 4, val: 6291456 }
  #   - { id: 6, val: 262144 }

  # Connection-level WINDOW_UPDATE increment
  # window_update: 15663105

  # Order of pseudo-headers in the HEADERS frame
  # pseudo_header_order: [method, authority, scheme, path]

  # PRIORITY frames sent after the preface, and the priority carried in HEADERS
  # (weight 1-256, as tls.peet.ws shows it)
  # priorities: [{ stream_id: 3, depends_on: 0, weight: 201 }]
  # headers_priority: { depends_on: 0, weight: 256, exclusive: true }

  # Order of regular request headers over HTTP/2 (http.header_order is HTTP/1.1 only).
  # Default: the order the preset's browser sends them in.
  # header_order: [user-agent, accept, accept-language, accept-encoding]

  # ID of the first request stream (odd). Default: the preset's browser (Firefox 15, others 1).
  # first_stream_id: 1

# Impersonate only some target hosts (default: all). Hosts that are not
# impersonated are tunnelled through untouched. Patterns: "example.com" (exact)
# or "*.example.com" (subdomains only, not example.com itself).
filter:
  mode: "off"      # off | include (only the listed hosts) | exclude (all but the listed hosts)
  hosts: []

# Hosts the MCP server's fetch_url tool may reach (see "MCP server"). Each entry
# allows that host and its subdomains; empty allows any public host. Read-only
# at runtime: it cannot be changed through the management API or MCP — edit it
# here, or pass `-fetch-allow-hosts a.com,b.com` when starting the proxy.
fetch_allow_hosts: []
```

### Management API

When the proxy starts it also exposes a lightweight HTTP API on `mgmt_listen` (default `127.0.0.1:8081`). The Chrome extension uses this to read and update settings at runtime without restarting the proxy. You can also call it directly with curl:

| Endpoint | Method | Description |
|---|---|---|
| `/api/config` | `GET` | Return active settings as JSON, including the current `custom_hello` and upstream state |
| `/api/config` | `POST` | Partially update TLS preset / `custom_hello` / client IP / User-Agent / upstream enabled+select / host filter — omitted fields are left unchanged |
| `/api/upstream` | `GET` | Return upstream state: `enabled`, `select`, configured proxy **names** (never URLs/credentials), and whether IP-header suppression is active |

`POST /api/config` is a genuine partial update: send only the field you want to change and everything else — including TLS preset and upstream selection — is left as-is.

```bash
# Read current settings
curl http://127.0.0.1:8081/api/config

# Switch to Firefox fingerprint and set a spoofed IP (other fields untouched)
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"tls_preset":"firefox","client_ip":"203.0.113.1"}'

# Switch to an arbitrary JA3/JA4 fingerprint at runtime — same fields as the
# config.yaml custom_hello block, sent as JSON (see "Custom TLS fingerprint" below)
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{
    "tls_preset": "custom",
    "custom_hello": {
      "cipher_suites": [2570, 4865, 4866, 4867, 49195, 49199, 49196, 49200, 52393, 52392, 49171, 49172, 156, 157, 47, 53],
      "curves": ["X25519", "P256", "P384"],
      "versions": ["1.3", "1.2"],
      "extensions": [2570, 0, 23, 65281, 10, 11, 35, 16, 5, 18, 13, 51, 45, 43, 27, 21]
    },
    "client_ip": "",
    "user_agent": ""
  }'

# Enable the upstream proxy and pick one by name — leaves TLS preset,
# client IP, and User-Agent exactly as they were
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"upstream_enabled": true, "upstream_select": "residential_us"}'

# Read current upstream state
curl -s http://127.0.0.1:8081/api/upstream
```

Changes take effect immediately for new connections. Set `mgmt_listen: ""` to disable the API entirely.

### Host filter

By default every host is impersonated. To impersonate only some targets, set `filter`:

```yaml
filter:
  mode: "include"          # off (default) | include | exclude
  hosts:
    - "www.example.com"    # exact host
    - "*.example.com"      # any subdomain, but not example.com itself
```

- `include` impersonates only the listed hosts, `exclude` impersonates every host except the listed ones, and `off` impersonates everything.
- A host that is **not** impersonated is passed through untouched. For HTTPS, the `CONNECT` tunnel is relayed as raw bytes without terminating TLS, so the client sees the origin's real certificate (no CA trust is needed for these hosts) and its own TLS fingerprint, and no headers are rewritten. Plain-HTTP requests are forwarded without header rewriting. Both still go through the [upstream proxy](#upstream-proxy) when it is enabled.
- Matching ignores case and port. `example.com` matches exactly that host; `*.example.com` matches subdomains at any depth but not `example.com` itself, so list both to cover the apex too. IP literals match exactly. Ports, paths, CIDR ranges and any other use of `*` are rejected with an error at startup or from the management API.
- A page usually loads other hosts as well (CDNs, challenge scripts). List those too, or the WAF will see a mix of impersonated and real fingerprints. Passed-through tunnels are logged as `PASSTHROUGH host:port`, which helps find them.
- Change it at runtime with `filter_mode` and `filter_hosts` through the management API. `filter_hosts` replaces the whole list, and a rejected patch changes nothing. In-flight connections are unaffected.

```bash
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"filter_mode":"include","filter_hosts":["www.example.com","*.example.com"]}'
```

### Browser fingerprint reference

Each TLS preset imitates one browser version in every layer: the TLS ClientHello, the HTTP/2 connection setup, the request headers and Client Hints, and, with `user_agent: "auto"`, the User-Agent. So the layers never contradict each other. The version is set in one place, `browser/browser.go`, and a test checks that every layer agrees with it. `get_config` (and `GET /api/config`) reports the preset's browser, version and the source of each layer as `browser_profile`, and the HTTP/2 fingerprint in effect as `http2_fingerprint`.

The HTTP/2 fingerprint is the `akamai_fingerprint` string tls.peet.ws reports: `SETTINGS | WINDOW_UPDATE | PRIORITY frames | pseudo-header order` (`m`=`:method`, `a`=`:authority`, `s`=`:scheme`, `p`=`:path`).

| Preset | Browser imitated | TLS (JA4) | HTTP/2 fingerprint | Source | Date |
|---|---|---|---|---|---|
| `chrome` | Chrome 158.0.8127.108, macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | measured | 2026-12-05 |
| `edge` | Edge 158, Windows | same as `chrome` | same as `chrome` | derived from Chrome 158 | — |
| `firefox` | Firefox 155, macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | published | — |
| `safari` | Safari 26.6.2, macOS | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | measured | 2026-12-05 |
| `ios` | Safari 26.0, iOS | `t13d2015h2_a09f3c656075_c258b721e490` | same as `safari` | published | — |
| `custom`, `random`, `golang` | — | user-defined / random / Go | Chrome's | no single browser | — |

**Measured** means the real browser loading `https://tls.peet.ws/api/all` on macOS 26.6.2 (Chrome run headless). **Published** means captures of real browsers in [curl-impersonate](https://github.com/lexiforest/curl-impersonate) `tests/signatures`: Firefox from `firefox155.yaml`, with the key shares from the full `firefox_144.0.0_linux.yaml` capture; iOS from `safari_26.0_iOS.yaml`. The sources of each layer are recorded in `browser/browser.go`.

- uTLS's own ClientHellos stop at Chrome 133, Firefox 120 and Safari 16.0, so the presets build theirs in `fp/` (`chrome.go`, `firefox.go`, `safari.go`). Chrome 158 adds the ML-DSA signature algorithms and the `trust_anchors` extension to Chrome 133's hello. The proxy advertises ML-DSA like Chrome but cannot verify an ML-DSA certificate; no public server is known to use one.
- Chrome's trust anchor IDs come from its root store, which Chrome updates apart from the browser version: re-measure them along with the browser.
- The iOS 26.0 capture offers no X25519MLKEM768, unlike macOS Safari 26.6. Later iOS releases may; iOS is not measured here.
- Firefox is not measured here. Its 155 signature is partial, and the first request goes out on stream 15 as in the full Firefox 144 capture.

**Re-measuring.** `make measure` (macOS) loads tls.peet.ws in the installed Chrome, Edge and Safari, sends the same request headers through a proxy built from the checkout, and compares the two: browser version against `browser/browser.go`, JA4, peetprint, HTTP/2 fingerprint, header order and values. It exits 1 on any difference, which is the signal to update that preset's layers. `BROWSERS=chrome make measure` picks the browsers. Safari needs permission for the terminal to control it (macOS asks once); Firefox cannot be measured this way.

**Request headers.** Over HTTP/2 the proxy also sends the headers a request carries in the order the preset's browser does — for example Safari: `sec-fetch-dest`, `user-agent`, `accept`, `sec-fetch-site`, `sec-fetch-mode`, `accept-language`, `priority`, `accept-encoding`; Chrome starts with the `sec-ch-ua*` headers; Firefox starts with `user-agent`. It only reorders: it never adds headers, so a client that doesn't send `Accept` still won't (the MCP `fetch_url` tool does send the browser's page-load headers). Headers that aren't in the browser's list follow, alphabetically. Firefox's first request goes out on stream 15, as the real browser does. The orders come from the same measurements and captures as the profiles above (listed in `hdrprofile/hdrprofile.go`); Edge's is Chrome's. Override with `http2.header_order`; `http.header_order` still sets the order for HTTP/1.1 only.

Fields set under `http2:` in `config.yaml` override the preset's value for every preset. If your `config.yaml` was copied from an older version and still lists `settings`, `window_update` and `pseudo_header_order`, those pin Chrome's values: delete them to follow the preset.

### User-Agent auto mode (`user_agent: "auto"`)

With `user_agent: "auto"` the proxy sets the User-Agent that matches the current `tls.preset`, so the TLS fingerprint and the UA never contradict each other. Switching the preset (via config or the Chrome extension) switches the UA too.

| `tls.preset` | User-Agent sent |
|---|---|
| `chrome` | Chrome 158 (macOS) |
| `firefox` | Firefox 155 (macOS) |
| `safari` | Safari 26.6.2 (macOS) |
| `edge` | Edge 158 (Windows) |
| `ios` | iPhone / iOS 26.0 Safari |
| `random`, `golang`, `custom` | not modified — the client's own UA is passed through |

`"random"` picks a User-Agent on every request from the preset's browser at the same version, varying only the platform: `chrome` rotates Chrome 158 on macOS, Windows, Linux and Android, `edge` Edge 158 on Windows and macOS, `firefox` Firefox 155 on macOS, Windows and Linux; `safari` and `ios` have one each. So it never contradicts the TLS and HTTP/2 fingerprint. With the `random`, `golang` and `custom` presets it picks from every browser's. A fixed User-Agent string is sent as given, but the proxy logs a warning when it names another browser or version than the TLS preset imitates.

**Client Hints.** Whenever the proxy sets the User-Agent (`auto`, `random` or a fixed string), it also makes the `sec-ch-ua*` request headers describe that User-Agent, so a real browser behind the proxy doesn't send its own brand and version next to another one. For a Chrome or Edge User-Agent, if the client sent `sec-ch-ua`, `sec-ch-ua-mobile` or `sec-ch-ua-platform`, all three are set to what that browser, version and platform send (the brand list is derived from the major version as Chromium does; mobile and platform from the User-Agent), and the high-entropy hints (`sec-ch-ua-full-version-list`, `-platform-version`, `-arch`, `-model`, …) are dropped, because they describe the client's real browser and machine. Other Chromium browsers (Opera, …) get their `sec-ch-ua*` hints dropped. For Firefox, Safari and anything else every `sec-ch-*` header is dropped: those send no Client Hints. Hints are never added, so a client that sends none (curl) still sends none, and a passed-through User-Agent keeps the client's own hints. Other `sec-ch-*` hints such as `sec-ch-prefers-color-scheme` pass through for Chromium User-Agents. JavaScript's `navigator.userAgentData` is unaffected, like `navigator.userAgent`.

> **Note:** The `edge` preset sends Chrome's ClientHello (Edge is Chromium), so its JA3/JA4 values match Chrome's.

### Custom TLS fingerprint (`preset: "custom"`)

The built-in presets (`chrome`, `firefox`, `safari`, …) cover the most common cases. When you need to match a specific browser version or a fingerprint that differs from those presets, set `preset: "custom"` and provide a `custom_hello` block.

**How JA3 / JA4 map to config fields**

| Fingerprint component | Config field | Notes |
|---|---|---|
| TLS version range | `versions` | Min/max are derived automatically |
| Cipher suite list + order | `cipher_suites` | Use `0x0a0a` as a GREASE placeholder; uTLS randomises it per connection |
| Extension type IDs + order | `extensions` | Order directly controls the JA3 extensions component; values matching the GREASE pattern (`0xXAXA`) are randomised per connection |
| Supported groups (curves) | `curves` | Also controls which key shares are sent |

> JA3 and JA4 are one-way hashes — you cannot reverse a hash back to a spec. Find the underlying parameters for the target browser with [tls.peet.ws](https://tls.peet.ws) or Wireshark, then paste them into `custom_hello`.

**Chrome 131 example**

```yaml
tls:
  preset: "custom"
  custom_hello:
    cipher_suites:      # hex IDs; 0x0a0a = GREASE placeholder (randomised per connection)
      - 0x0a0a
      - 0x1301          # TLS_AES_128_GCM_SHA256
      - 0x1302          # TLS_AES_256_GCM_SHA384
      - 0x1303          # TLS_CHACHA20_POLY1305_SHA256
      - 0xc02b          # ECDHE-ECDSA-AES128-GCM-SHA256
      - 0xc02f          # ECDHE-RSA-AES128-GCM-SHA256
      - 0xc02c          # ECDHE-ECDSA-AES256-GCM-SHA384
      - 0xc030          # ECDHE-RSA-AES256-GCM-SHA384
      - 0xcca9          # ECDHE-ECDSA-CHACHA20-POLY1305
      - 0xcca8          # ECDHE-RSA-CHACHA20-POLY1305
      - 0xc013          # ECDHE-RSA-AES128-SHA
      - 0xc014          # ECDHE-RSA-AES256-SHA
      - 0x009c          # RSA-AES128-GCM-SHA256
      - 0x009d          # RSA-AES256-GCM-SHA384
      - 0x002f          # RSA-AES128-SHA
      - 0x0035          # RSA-AES256-SHA
    curves:             # X25519 | X25519Kyber768 | P256 | P384 | P521
      - "X25519Kyber768"
      - "X25519"
      - "P256"
    versions:           # TLS versions to advertise
      - "1.3"
      - "1.2"
    extensions:         # extension type IDs in order (controls JA3 extensions component)
      - 0x0a0a          # GREASE
      - 0               # server_name (SNI)
      - 23              # extended_master_secret
      - 65281           # renegotiation_info
      - 10              # supported_groups
      - 11              # ec_point_formats
      - 35              # session_ticket
      - 16              # ALPN
      - 5               # status_request
      - 18              # signed_certificate_timestamp
      - 13              # signature_algorithms
      - 51              # key_share
      - 45              # psk_key_exchange_modes
      - 43              # supported_versions
      - 27              # compress_certificate
      - 17513           # application_settings (ALPS)
      - 0x0a0a          # GREASE
      - 21              # padding
```

**Supported extension type IDs**

| ID | Name | Notes |
|---|---|---|
| `0xXAXA` (any GREASE pattern) | GREASE | Randomised per connection |
| `0` | server_name (SNI) | |
| `5` | status_request | OCSP stapling |
| `10` | supported_groups | Uses the `curves` list |
| `11` | ec_point_formats | Fixed: uncompressed (0) |
| `13` | signature_algorithms | Chrome-like defaults |
| `16` | ALPN | Advertises `h2`, `http/1.1` |
| `18` | signed_certificate_timestamp | |
| `21` | padding | BoringSSL-style padding |
| `23` | extended_master_secret | |
| `27` | compress_certificate | |
| `28` | record_size_limit | Fixed: 0x4001 |
| `35` | session_ticket | |
| `43` | supported_versions | Uses the `versions` list |
| `45` | psk_key_exchange_modes | PSK with DHE |
| `50` | signature_algorithms_cert | Chrome-like defaults |
| `51` | key_share | Key shares for X25519 and P256 (from `curves`) |
| `17513` | application_settings (ALPS) | Advertises `h2` |
| `17613` | application_settings (ALPS, new codepoint) | Advertises `h2`; sent by Chrome 133+ instead of `17513` |
| `65037` | encrypted_client_hello (ECH) | GREASE ECH payload (BoringSSL-style) |
| `65281` | renegotiation_info | |
| other | GenericExtension | Sent with empty payload |

> **Runtime updates:** `preset: "custom"` is not limited to `config.yaml` — it can also be switched to at runtime via the management API (`POST /api/config` with a `custom_hello` object, see [Management API](#management-api)) or from the Chrome extension's TLS Preset dropdown, without restarting the proxy.

### Upstream proxy

By default the proxy dials the target directly, so `X-Forwarded-For` / `True-Client-IP` spoofing (above) only changes what a request *claims* — the TCP connection's real source IP is still yours. Setting `upstream.enabled: true` routes the target connection through a SOCKS5 or HTTP CONNECT proxy first, so the **real egress IP** changes too. This lets you test WAF rules that ignore spoofable headers and look at the connecting IP itself, and to separate "fingerprint is fine but the IP is bad" from "IP is clean but the fingerprint is wrong."

Only tunnel-capable schemes are supported — `socks5`, `socks5h`, and `http` (CONNECT). Both hand back a raw TCP tunnel that the proxy then wraps with uTLS itself, so the ClientHello and HTTP/2 framing this whole tool exists to control pass through completely unmodified. An `https://` (TLS-terminating) upstream is **not supported**: it would decrypt and re-establish TLS itself, replacing your uTLS fingerprint with its own.

```yaml
upstream:
  enabled: false                         # off by default; toggle at runtime without restarting
  select: "residential_us"               # proxy name | "rotate" | "random" | "" (first proxy)
  dial_timeout_ms: 15000
  suppress_ip_headers_when_active: true  # skip XFF/True-Client-IP while upstream is active — avoids a clean IP claiming a spoofed one
  proxies:
    - name: residential_us
      url: "socks5://user:pass@gw.provider.com:1080"   # hostnames are resolved by the proxy (SOCKS5h behavior), never locally
    - name: datacenter
      url: "http://user:pass@dc.provider.com:8080"
    - name: tor
      url: "socks5://127.0.0.1:9050"                   # free to try: brew install tor && brew services start tor
```

Switch proxies at runtime the same way as the TLS preset — via the Chrome extension's "Upstream proxy" toggle/dropdown, or:

```bash
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"upstream_enabled": true, "upstream_select": "residential_us"}'
```

`GET /api/upstream` and the Chrome extension's dropdown only ever show proxy **names** — URLs and credentials never leave the proxy process.

**Verifying it actually worked:** check the real egress IP (e.g. `curl --proxy http://127.0.0.1:8080 https://ifconfig.me`) before and after enabling upstream, and separately confirm the fingerprint is unaffected with [tls.peet.ws](https://tls.peet.ws) — JA3/JA4 and the HTTP/2 fingerprint should be identical with `upstream.enabled` on or off, since only the network path changed.

> **Gotcha:** a browser (unlike `curl`) keeps warm, pooled connections per origin. If you switch `select` (or toggle `enabled`) and then just reload a tab that already had a connection open, the browser may reuse that existing connection instead of opening a new one — so the change won't show up until it actually dials fresh. Test in a new Incognito window, or flush `chrome://net-internals/#sockets`, if a switch doesn't seem to take effect.

> **Don't trust a proxy just because it accepts a connection.** A SOCKS5/CONNECT handshake succeeding tells you nothing about whether the proxy is honest — a malicious one can terminate your TLS itself and hand back its own certificate instead of tunneling raw bytes, letting it read (or alter) everything you thought was end-to-end encrypted. Before relying on any proxy you didn't set up yourself, check for exactly this: hit `https://tls.peet.ws` through it and confirm (a) there's no certificate error and (b) the JA4 matches what you get with `upstream.enabled: false`. A cert error or a changed JA4 means the "proxy" is intercepting your traffic, not tunneling it — don't route anything through it.

> **Docker:** an upstream URL pointing at the host machine (e.g. a local Tor instance at `socks5://127.0.0.1:9050`) won't resolve inside the container — `127.0.0.1` there is the container's own loopback, not the host's. Use `socks5://host.docker.internal:9050` (Docker Desktop on Mac/Windows) or the container's default-gateway IP (Linux) instead.
