# Development

[← Back to README](../README.md) | [Installation and setup](setup.md) · [Configuration](configuration.md) · [Usage](usage.md) · [MCP server](mcp.md) · **Development** · [Limitations](limitations.md)

## Project structure

```
impersonate-proxy/
├── main.go                   # Entry point
├── browser/browser.go        # Browser and version each preset imitates, with sources
├── config/config.go          # YAML config struct and defaults
├── fp/dialer.go              # uTLS dialer — TLS fingerprint presets
├── h2fp/conn.go              # HTTP/2 framer — SETTINGS / WINDOW_UPDATE / pseudo-header control
├── mitm/ca.go                # MITM CA: generate, cache, and serve leaf certs
├── upstream/                 # Upstream SOCKS5/HTTP-CONNECT proxy: manager, dialers, selection
├── proxy/proxy.go            # Proxy server: CONNECT handling, protocol branch, runtime config
├── rewrite/headers.go        # HTTP header rewriting (UA, order, add/remove, IP spoof)
├── filter/filter.go          # Host filter: which targets get impersonated
├── mgmt/server.go            # Management HTTP API (/api/config, /api/upstream)
├── impersonate-mcp/          # Optional MCP server (separate Go module): drives the management API
├── chrome-extension/
│   ├── manifest.json         # Manifest V3
│   ├── popup.html            # Toolbar popup UI
│   ├── popup.css
│   ├── popup.js              # Proxy toggle + upstream toggle + management API client
│   ├── icon.svg
│   └── icon16.png, icon48.png, icon128.png  # Toolbar / Web Store icons
├── config.yaml               # Default configuration
├── config.docker.yaml        # Configuration used by docker-compose.yml
├── examples/
│   └── waf-fingerprint-test.js  # Playwright harness: cycle presets, record WAF verdicts
├── Dockerfile
├── docker-compose.yml
└── Makefile
```

## Makefile targets

| Target | Description |
|--------|-------------|
| `make build` | Compile the binary |
| `make build-mcp` | Build the optional MCP server to `impersonate-mcp/impersonate-mcp` ([see MCP server](mcp.md#mcp-server-optional)) |
| `make test-mcp` | Run the MCP server's tests |
| `make package-mcpb` | Build per-platform `.mcpb` bundles for the MCP server into `impersonate-mcp/dist/` (needs `jq`, `zip`) |
| `make run` | Build, kill any existing instance, and start |
| `make trust-ca` | Add `ca.crt` to the macOS system keychain (requires sudo) |
| `make clean` | Remove the binary, `ca.crt`, and `ca.key` |
| `make docker-build` | Build the Docker image ([see Docker](setup.md#docker)) |
| `make docker-run` | Build and start the container in the background |
| `make docker-stop` | Stop and remove the container |
