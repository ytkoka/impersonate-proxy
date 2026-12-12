# MCP 服务器

[← 返回 README](../../README.zh-CN.md) | [安装与配置](setup.md) · [配置](configuration.md) · [使用方法](usage.md) · **MCP 服务器** · [开发](development.md) · [已知限制](limitations.md)

## MCP 服务器(可选)

`impersonate-mcp/` 是基于官方 [Go SDK](https://github.com/modelcontextprotocol/go-sdk) 构建的 stdio 方式 [MCP](https://modelcontextprotocol.io) 服务器,让 AI 智能体可以配置代理并检查结果。它只是[管理 API](configuration.md#管理-api)的客户端,并复用 `config` 包中的类型。它是独立的 Go 模块:`make build` 不会构建它,Docker 镜像也不包含它。

```bash
make build-mcp   # → impersonate-mcp/impersonate-mcp
make test-mcp
```

将其注册到你的 MCP 客户端(需先启动代理)。以 Claude Code 为例:

```bash
claude mcp add impersonate -- /path/to/impersonate-proxy/impersonate-mcp/impersonate-mcp --ca-cert /path/to/impersonate-proxy/ca.crt
```

或在任意客户端的 JSON 配置中:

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

> **`command` 必须是可执行文件,而不是目录。** 可执行文件位于克隆目录内的 `impersonate-mcp/impersonate-mcp`,`make build-mcp` 结束时会打印其绝对路径。上面示例中的 `/path/to/impersonate-proxy` 即你的克隆目录。

### 工具

| 工具 | 说明 |
|---|---|
| `get_config` | 返回当前运行时设置(TLS 预设、`custom_hello`、User-Agent、客户端 IP、上游状态、主机过滤、`http2_fingerprint`、`browser_profile`、`fetch_allow_hosts`) |
| `set_tls_preset` | 切换 TLS 预设(`chrome`、`firefox`、`safari` 等)。HTTP/2 指纹随之切换 |
| `set_custom_hello` | 设置任意 ClientHello(密码套件、曲线、版本、扩展),并将预设切换为 `custom` |
| `set_user_agent` | 设置 User-Agent(`""` = 保持原样,`"auto"` = 根据预设自动生成) |
| `set_client_ip` | 设置伪造的客户端 IP(`""` = 关闭) |
| `set_upstream` | 启用/禁用上游代理,和/或按名称(或 `rotate` / `random`)选择 |
| `verify_fingerprint` | 通过代理获取 `tls.peet.ws/api/all`,并汇总 `ja3_hash`、`ja4`、`akamai_fingerprint`、`user_agent` 和 `ip` |
| `fetch_url` | 通过代理获取任意 `http(s)` URL(应用当前的 TLS 预设、User-Agent、客户端 IP、上游和主机过滤),返回 `status`、`http_version`、`final_url`、`redirects`、`headers`、`body`(仅文本;省略 `Set-Cookie` 的值)、`body_truncated`、`elapsed_ms`。选项:`method`、`headers`、`body`、`follow_redirects`(最多 10 次)、`max_body_bytes`(默认 51200,上限 1048576)。GET 和 HEAD 默认带有预设浏览器的页面加载请求头(`Accept`、`Accept-Encoding`、`Sec-Fetch-*` 等),除非你自己指定;压缩的响应体(gzip、deflate、br、zstd)会被解压。失败信息通过 `error` 字段返回 |

### 选项

| 参数 | 环境变量 | 默认值 | 说明 |
|---|---|---|---|
| `--mgmt-url` | `IMPERSONATE_MGMT_URL` | `http://127.0.0.1:8081` | 管理 API 的基础 URL |
| `--proxy-url` | `IMPERSONATE_PROXY_URL` | 根据代理的 `listen` 自动推导 | `verify_fingerprint` 和 `fetch_url` 使用的代理 |
| `--ca-cert` | `IMPERSONATE_CA_CERT` | 系统信任库 | 代理 `ca.crt` 的路径,使 `verify_fingerprint` 和 `fetch_url` 信任 MITM 证书 |
| `--verify-url` | `IMPERSONATE_VERIFY_URL` | `https://tls.peet.ws/api/all` | 返回指纹的回显端点 |
| `--read-only` | `IMPERSONATE_READ_ONLY` | `false` | 隐藏所有会修改设置的工具(`set_*`);`fetch_url` 仍保留,但仅限不带请求体的 `GET` / `HEAD` / `OPTIONS` |

### 注意事项

- 管理 API 没有认证,而此服务器允许智能体修改代理设置。请让 `mgmt_listen` 保持在回环地址(否则会输出警告日志);若只希望智能体观察,请使用 `--read-only`。
- `verify_fingerprint` 会向外部服务(默认 `tls.peet.ws`)发送一次请求。如果[主机过滤](configuration.md#主机过滤)排除了该主机,结果将不是伪装后的指纹,工具会在 `warnings` 中提示。
- `set_upstream` 只能切换和选择 `config.yaml` 中已定义的代理;管理 API 不支持在运行时添加代理。
- HTTP/2 指纹(`akamai_fingerprint`)跟随 TLS 预设,可通过 `get_config` 的 `http2_fingerprint` 查看。在 `config.yaml` 的 `http2:` 下固定的值会对所有预设覆盖预设的值。
- `fetch_url` 始终经过代理,因此所有当前设置都会生效;它从不直接连接目标。它会拒绝回环、私有和链路本地地址(`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`::1`,以及 `fc00::/7`、`fe80::/10`、`100.64/10`、`0.0.0.0/8`),同时检查主机名和解析出的每个 IP,并在每次重定向跳转时重新检查。`fetch_allow_hosts`(代理的 `config.yaml` 或 `-fetch-allow-hosts`)可进一步限制为所列主机及其子域名;`get_config` 会显示该列表,但任何工具都无法修改。如果读取不到代理配置,`fetch_url` 会拒绝而不是不受限地获取。局限:域名由 MCP 服务器和代理分别解析,第二次解析返回不同结果的 DNS 重绑定,仅靠此检查无法阻止。
- 日志输出到 stderr;stdout 专用于 MCP 协议。
