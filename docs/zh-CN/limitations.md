# 已知限制

[← 返回 README](../../README.zh-CN.md) | [安装与配置](setup.md) · [配置](configuration.md) · [使用方法](usage.md) · [MCP 服务器](mcp.md) · [开发](development.md) · **已知限制**

- **仅支持 MITM 模式**:代理会解密并重新加密流量,客户端必须信任生成的 CA。
- **客户端不支持 HTTP/2**:客户端→代理这一段使用 HTTP/1.1(通过 CONNECT)。只有代理→服务器这一段使用带自定义指纹的 HTTP/2。
- **请求 trailer**:`Transfer-Encoding: chunked` 的请求体可以转发,但其 trailer 会被丢弃。
- **`Expect: 100-continue`**:由代理自行应答并删除该请求头,因此客户端会在服务器接受请求之前发送请求体。
- **WebSocket**:`wss://` 仅支持 HTTP/1.1。服务器使用 h2 时,代理会为升级请求另开一条连接,其 ClientHello 与浏览器的 WebSocket 连接一样只在 ALPN 中提供 `http/1.1` 且不含 ALPS 扩展,因此该连接的 JA3/JA4 与 h2 连接不同,且尚未与真实浏览器抓包对照。升级后的数据按字节原样转发。不支持:经 `CONNECT` 的 `ws://`(隧道默认为 TLS),以及基于 HTTP/2 的 WebSocket(RFC 8441)。
- **主机过滤与纯 HTTP**:发往未伪装主机的请求仍由代理重新序列化,因此请求头顺序不会保留(HTTPS 放行则按字节原样中继)。参见[主机过滤](configuration.md#主机过滤)。
- **HTTP/2 下的大请求体**:请求体以单个 DATA 帧发送且不做流量控制,超过服务器帧大小上限(通常为 16 KB)时可能被 `FRAME_SIZE_ERROR` 拒绝。HTTP/1.1 不受影响。
- **不支持 QUIC / HTTP/3**:超出本项目范围。
- **User-Agent(仅 HTTP 请求头)**:代理会改写 HTTP 的 `User-Agent` 请求头,但 JavaScript 的 `navigator.userAgent` 由浏览器自行设置,不受影响。如需同时覆盖两者,请使用 Chrome 的 `--user-agent` 启动参数。
- **上游代理仅支持 TCP 隧道**:只支持 `socks5` / `socks5h` / `http`(CONNECT)上游代理——会自行终止 TLS 的上游代理会破坏 uTLS ClientHello,因此在启动时会被拒绝。参见[上游代理](configuration.md#上游代理)。
