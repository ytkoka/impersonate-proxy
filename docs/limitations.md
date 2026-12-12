# Limitations

[← Back to README](../README.md) | [Installation and setup](setup.md) · [Configuration](configuration.md) · [Usage](usage.md) · [MCP server](mcp.md) · [Development](development.md) · **Limitations**

- **MITM only**: The proxy decrypts and re-encrypts traffic. Clients must trust the generated CA.
- **No HTTP/2 from client**: The client→proxy leg uses HTTP/1.1 (via CONNECT). Only the proxy→server leg uses HTTP/2 with custom fingerprints.
- **Request trailers**: `Transfer-Encoding: chunked` request bodies are forwarded, but their trailers are dropped.
- **`Expect: 100-continue`**: The proxy answers this itself and strips the header, so the client sends its body before the server has accepted the request.
- **WebSocket**: `wss://` is supported over HTTP/1.1 only. When the server speaks h2, the proxy opens a second connection for the upgrade with a ClientHello that offers only `http/1.1` ALPN and no ALPS extension (as browsers do for WebSocket sockets); that hello's JA3/JA4 therefore differs from the page's h2 connection, and has not been compared against a real browser capture. The upgraded stream is relayed byte for byte. Not supported: `ws://` through `CONNECT` (the tunnel assumes TLS), and WebSocket over HTTP/2 (RFC 8441).
- **Host filter and plain HTTP**: requests to hosts that are not impersonated are re-serialized by the proxy, so their header order is not preserved (HTTPS passthrough is relayed byte for byte). See [Host filter](configuration.md#host-filter).
- **Large request bodies over HTTP/2**: The body is sent as a single DATA frame without flow control, so a server can reject bodies above its frame size limit (typically 16 KB) with `FRAME_SIZE_ERROR`. HTTP/1.1 is not affected.
- **No QUIC / HTTP/3**: Out of scope.
- **User-Agent (HTTP header only)**: The proxy rewrites the `User-Agent` HTTP header, but JavaScript's `navigator.userAgent` is set by the browser independently and is unaffected. Use Chrome's `--user-agent` launch flag to override both simultaneously.
- **Upstream proxy is TCP-tunnel-only**: only `socks5` / `socks5h` / `http` (CONNECT) upstreams are supported — an upstream that terminates TLS itself is rejected at startup, since it would strip the uTLS ClientHello. See [Upstream proxy](configuration.md#upstream-proxy).
