# 开发

[← 返回 README](../../README.zh-CN.md) | [安装与配置](setup.md) · [配置](configuration.md) · [使用方法](usage.md) · [MCP 服务器](mcp.md) · **开发** · [已知限制](limitations.md)

## 项目结构

```
impersonate-proxy/
├── main.go                   # 入口文件
├── browser/browser.go        # 各预设模仿的浏览器、版本及来源
├── config/config.go          # YAML 配置结构体与默认值
├── fp/dialer.go              # uTLS dialer — TLS 指纹预设
├── h2fp/conn.go              # HTTP/2 帧处理器 — SETTINGS / WINDOW_UPDATE / 伪首部控制
├── mitm/ca.go                # MITM CA:生成、缓存并颁发叶子证书
├── upstream/                 # 上游 SOCKS5/HTTP-CONNECT 代理:管理器、dialer、选择逻辑
├── proxy/proxy.go            # 代理服务器:CONNECT 处理、协议分支、运行时配置
├── rewrite/headers.go        # HTTP 请求头改写(UA、顺序、增删、IP 伪装)
├── filter/filter.go          # 主机过滤:决定哪些目标被伪装
├── mgmt/server.go            # 管理 HTTP API(/api/config, /api/upstream)
├── impersonate-mcp/          # 可选的 MCP 服务器(独立 Go 模块):操作管理 API
├── chrome-extension/
│   ├── manifest.json         # Manifest V3
│   ├── popup.html            # 工具栏弹出窗口 UI
│   ├── popup.css
│   ├── popup.js               # 代理开关 + 上游代理开关 + 管理 API 客户端
│   ├── icon.svg
│   └── icon16.png, icon48.png, icon128.png  # 工具栏 / Web Store 图标
├── config.yaml               # 默认配置
├── config.docker.yaml        # docker-compose.yml 使用的配置
├── examples/
│   └── waf-fingerprint-test.js  # Playwright 测试脚本:轮流切换预设并记录 WAF 判定结果
├── Dockerfile
├── docker-compose.yml
└── Makefile
```

## Makefile 目标

| 目标 | 说明 |
|--------|-------------|
| `make build` | 编译二进制文件 |
| `make build-mcp` | 将可选的 MCP 服务器构建为 `impersonate-mcp/impersonate-mcp`(参见 [MCP 服务器](mcp.md#mcp-服务器可选)) |
| `make test-mcp` | 运行 MCP 服务器的测试 |
| `make run` | 构建、结束已有实例并启动 |
| `make trust-ca` | 将 `ca.crt` 添加到 macOS 系统钥匙串(需要 sudo) |
| `make clean` | 删除二进制文件、`ca.crt` 和 `ca.key` |
| `make docker-build` | 构建 Docker 镜像(参见 [Docker](setup.md#docker)) |
| `make docker-run` | 构建并在后台启动 |
| `make docker-stop` | 停止并删除容器 |
