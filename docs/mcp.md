# MCP server

[← Back to README](../README.md) | [Installation and setup](setup.md) · [Configuration](configuration.md) · [Usage](usage.md) · **MCP server** · [Development](development.md) · [Limitations](limitations.md)

## MCP server (optional)

`impersonate-mcp/` is a stdio [MCP](https://modelcontextprotocol.io) server, built on the official [Go SDK](https://github.com/modelcontextprotocol/go-sdk), that lets an AI agent configure the proxy and check the result. It is a plain client of the [Management API](configuration.md#management-api) and reuses the `config` package types. It is a separate Go module: `make build` does not build it and the Docker image does not include it.

```bash
make build-mcp   # → impersonate-mcp/impersonate-mcp
make test-mcp
```

Register it with your MCP client (the proxy must be running). For Claude Code:

```bash
claude mcp add impersonate -- /path/to/impersonate-proxy/impersonate-mcp/impersonate-mcp --ca-cert /path/to/impersonate-proxy/ca.crt
```

Or in any client's JSON config:

```json
{
  "mcpServers": {
    "impersonate": {
      "command": "/path/to/impersonate-proxy/impersonate-mcp/impersonate-mcp",
      "args": ["--ca-cert", "/path/to/impersonate-proxy/ca.crt"],
      "env": { "IMPERSONATE_MGMT_URL": "http://127.0.0.1:8081" }
    }
  }
}
```

> **`command` must be the binary, not a directory.** The executable is `impersonate-mcp/impersonate-mcp` *inside* the clone; `make build-mcp` prints its absolute path when it finishes. `/path/to/impersonate-proxy` in the examples above is your clone.

### Tools

| Tool | Description |
|---|---|
| `get_config` | Return the active runtime settings (TLS preset, `custom_hello`, User-Agent, client IP, upstream state, host filter, `http2_fingerprint`, `browser_profile`, `fetch_allow_hosts`) |
| `set_tls_preset` | Switch the TLS preset (`chrome`, `firefox`, `safari`, …). The HTTP/2 fingerprint switches with it |
| `set_custom_hello` | Set an arbitrary ClientHello (cipher suites, curves, versions, extensions) and switch the preset to `custom` |
| `set_user_agent` | Set the User-Agent (`""` = leave as is, `"auto"` = derive from the preset) |
| `set_client_ip` | Set the spoofed client IP (`""` = off) |
| `set_upstream` | Enable/disable the upstream proxy and/or select one by name (or `rotate` / `random`) |
| `verify_fingerprint` | Fetch `tls.peet.ws/api/all` through the proxy and summarise `ja3_hash`, `ja4`, `akamai_fingerprint`, `user_agent` and `ip` |
| `fetch_url` | Fetch any `http(s)` URL through the proxy — with the current TLS preset, User-Agent, client IP, upstream and host filter — and return `status`, `http_version`, `final_url`, `redirects`, `headers`, `body` (text only; `Set-Cookie` values are omitted), `body_truncated`, `elapsed_ms`. Options: `method`, `headers`, `body`, `follow_redirects` (max 10), `max_body_bytes` (default 51200, max 1048576). GET and HEAD carry the preset browser's page-load headers (`Accept`, `Accept-Encoding`, `Sec-Fetch-*`, …) unless you pass your own; compressed bodies (gzip, deflate, br, zstd) are decoded. Failures are reported in the `error` field |

### Options

| Flag | Environment variable | Default | Description |
|---|---|---|---|
| `--mgmt-url` | `IMPERSONATE_MGMT_URL` | `http://127.0.0.1:8081` | Management API base URL |
| `--proxy-url` | `IMPERSONATE_PROXY_URL` | derived from the proxy's `listen` | Proxy used by `verify_fingerprint` and `fetch_url` |
| `--ca-cert` | `IMPERSONATE_CA_CERT` | system trust store | Path to the proxy's `ca.crt`, so `verify_fingerprint` and `fetch_url` trust the MITM certificate |
| `--verify-url` | `IMPERSONATE_VERIFY_URL` | `https://tls.peet.ws/api/all` | Fingerprint echo endpoint |
| `--read-only` | `IMPERSONATE_READ_ONLY` | `false` | Hide every tool that changes settings (`set_*`); `fetch_url` stays but is limited to `GET` / `HEAD` / `OPTIONS` without a body |

### Notes

- The management API has no authentication, and this server lets an agent change the proxy's settings. Keep `mgmt_listen` on loopback (a warning is logged otherwise), and use `--read-only` when the agent should only observe.
- `verify_fingerprint` sends one request to an external service (`tls.peet.ws` by default). If the [host filter](configuration.md#host-filter) excludes that host the result is not impersonated, and the tool says so in `warnings`.
- `set_upstream` can only toggle and select proxies that are already in `config.yaml`; adding proxies at runtime is not supported by the management API.
- The HTTP/2 fingerprint (`akamai_fingerprint`) follows the TLS preset, and `get_config` shows it as `http2_fingerprint`. Values pinned under `http2:` in `config.yaml` override the preset for every preset.
- `fetch_url` always goes through the proxy, so every current setting applies; it never connects to targets directly. It refuses loopback, private and link-local destinations (`127.0.0.0/8`, `10/8`, `172.16/12`, `192.168/16`, `169.254/16`, `::1`, plus `fc00::/7`, `fe80::/10`, `100.64/10` and `0.0.0.0/8`), checking both the host and every address it resolves to, and re-checks each redirect hop. `fetch_allow_hosts` (proxy `config.yaml` or `-fetch-allow-hosts`) can further limit it to listed hosts and their subdomains; `get_config` shows the list, and no tool can change it. If the proxy's configuration cannot be read, `fetch_url` refuses rather than fetching unrestricted. Limit: the name is resolved once by the MCP server and again by the proxy, so a DNS-rebinding server that answers differently the second time is not stopped by this check alone.
- Logs go to stderr; stdout is reserved for the MCP protocol.
