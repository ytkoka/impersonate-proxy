# impersonate-proxy

**让 curl、Playwright 或任意 HTTP 客户端在 TLS、HTTP/2 和请求头各层都像真实的 Chrome、Safari 或 Firefox,看看你的 WAF 和机器人检测究竟能识别出什么。**

[![Release](https://img.shields.io/github/v/release/ytkoka/impersonate-proxy?filter=v*)](https://github.com/ytkoka/impersonate-proxy/releases)
[![Docker](https://img.shields.io/badge/ghcr.io-impersonate--proxy-2496ED?logo=docker&logoColor=white)](https://github.com/ytkoka/impersonate-proxy/pkgs/container/impersonate-proxy)
[![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-extension-4285F4?logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)
[![MCP server](https://img.shields.io/badge/MCP-server-000000)](impersonate-mcp/README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[English](README.md) | [日本語](README.ja.md) | **简体中文**

```console
$ curl -s https://tls.peet.ws/api/all | jq -r .tls.ja4
t13d497h2_0d8feac7bc37_7395dae3b2f3      # macOS 上的 curl 8.7:一看就不是浏览器

$ curl -s -x http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all | jq -r .tls.ja4
t13d1517h2_8daaf6152771_cb7bf5808d99     # 与从真实浏览器测得的 Chrome 158 JA4 相同
```

## 为什么选择 impersonate-proxy?

- **无需修改代码。** 任何支持 HTTP 代理的程序都能用:curl、浏览器、Playwright、扫描器、你自己的脚本。
- **各层保持一致。** 每个预设在 TLS ClientHello(JA3 / JA4)、HTTP/2 连接(SETTINGS、WINDOW_UPDATE、伪头部顺序)、请求头顺序、User-Agent 和 Client Hints 中模仿同一个浏览器版本。各层之间的不一致是最容易被识别的机器人特征,因此一旦各层出现偏差,测试就会失败。
- **实测,而非猜测。** Chrome 158 和 Safari 26.6 于 2026-12-05 基于本机安装的浏览器实测,可用 `make measure` 重新验证。
- **运行时切换。** 通过管理 API、Chrome 扩展或面向 AI 智能体的 MCP 服务器更改指纹,无需重启。
- **自定义 JA3 / JA4。** 自行组合密码套件、曲线、版本和扩展,构建任意 ClientHello。
- **源 IP 测试。** 经由上游 SOCKS5 / HTTP CONNECT 代理(按名称、`rotate` 或 `random`)转发,或设置 `X-Forwarded-For` / `True-Client-IP`。
- **只针对部分主机。** 主机过滤只伪装你列出的主机,其余流量原样透传。

|  | impersonate-proxy | curl-impersonate | curl_cffi / tls-client | mitmproxy |
|---|:-:|:-:|:-:|:-:|
| 使用方式 | HTTP 代理,任意客户端 | curl 的定制构建 | 在代码中调用的库 | HTTP 代理,任意客户端 |
| 浏览器 TLS + HTTP/2 指纹 | ✅ | ✅ | ✅ | — |
| 无需改动客户端即可切换浏览器 | ✅ API / 扩展 / MCP | — | — | — |

## 快速开始

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
make run    # 需要 Go:构建、生成 ca.crt,并监听 127.0.0.1:8080
```

在另一个终端中查看服务器收到的内容:

```bash
curl -s -x http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all \
  | jq '{ja4: .tls.ja4, http2: .http2.akamai_fingerprint, ua: .user_agent}'
```

- **没有 Go?** 改为运行 `docker compose up -d`。CA 会写入 `./data/ca.crt`;在 Linux 上请先为容器用户创建 `./data`([Docker](docs/zh-CN/setup.md#docker))。
- **浏览器**需要把 CA 加入系统信任库:macOS 上运行 `make trust-ca`,Linux 和 Firefox 请参见[信任 CA 证书](docs/zh-CN/setup.md#3-信任-ca-证书)。

## 搭配使用

**浏览器。** 将 HTTP/HTTPS 代理设为 `127.0.0.1:8080`。[Chrome 扩展](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)可以在工具栏上开关代理,并切换预设、User-Agent、源 IP 和上游代理([详情](docs/zh-CN/usage.md#chrome-扩展))。

<img src="image/chrome-extension.png" alt="Chrome 扩展弹出窗口" width="280">

**Playwright。**

```js
const context = await browser.newContext({ proxy: { server: 'http://127.0.0.1:8080' } });
```

[`examples/waf-fingerprint-test.js`](examples/waf-fingerprint-test.js) 会依次切换各个预设,并记录 WAF 对每个预设的放行 / 拦截结果。

**脚本与 CI。** 通过管理 API 切换指纹,变更会立即作用于新连接:

```bash
curl -s -X POST http://127.0.0.1:8081/api/config -d '{"tls_preset":"safari"}'
```

**AI 智能体。** [`impersonate-mcp`](docs/zh-CN/mcp.md) 是一个 MCP 服务器,Claude 或任意 MCP 客户端都可以用它切换预设、验证指纹,并通过代理抓取页面。

## 浏览器预设

| 预设 | 模仿的浏览器 | JA4 | 来源 |
|---|---|---|---|
| `chrome` | Chrome 158,macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | 2026-12-05 实测 |
| `edge` | Edge 158,Windows | 与 `chrome` 相同 | 由 Chrome 158 推导 |
| `firefox` | Firefox 155,macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | 公开抓包 |
| `safari` | Safari 26.6.2,macOS | `t13d2013h2_a09f3c656075_7f0f34a4126d` | 2026-12-05 实测 |
| `ios` | Safari 26.0,iOS | `t13d2015h2_a09f3c656075_c258b721e490` | 公开抓包 |
| `custom` | 自定义的 ClientHello | — | [自定义 TLS 指纹](docs/zh-CN/configuration.md#自定义-tls-指纹preset-custom) |

另外还有 `random` 和 `golang`。HTTP/2 指纹、请求头顺序和来源详见[浏览器指纹对照表](docs/zh-CN/configuration.md#浏览器指纹对照表)。

## 工作原理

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

代理用自己的 CA 终止客户端的 TLS,然后以预设浏览器的 ClientHello([uTLS](https://github.com/refraction-networking/utls))和 HTTP/2 帧向目标服务器建立新连接,并在途中改写请求头。

## 文档

- [安装与配置](docs/zh-CN/setup.md):前置条件、信任 CA、Docker、清理
- [配置](docs/zh-CN/configuration.md):`config.yaml`、管理 API、主机过滤、预设、User-Agent 与 Client Hints、自定义 JA3 / JA4、上游代理
- [使用方法](docs/zh-CN/usage.md):curl、Chrome 扩展、Playwright、验证指纹
- [MCP 服务器](docs/zh-CN/mcp.md):工具、选项、安全注意事项
- [开发](docs/zh-CN/development.md):项目结构、Makefile 目标
- [已知限制](docs/zh-CN/limitations.md)

## 已知限制

- 客户端必须信任代理的 CA(这是一个 MITM 代理)。
- 代理改变的是网络层可见的内容,而不是浏览器本身:基于 JavaScript 的检测仍会看到真实的浏览器(`navigator.userAgent`、canvas 等)。
- 客户端→代理之间使用 HTTP/1.1,只有代理→服务器之间使用 HTTP/2。不支持 HTTP/3。

参见[全部限制](docs/zh-CN/limitations.md)。

## 法律声明

本工具仅用于**授权的安全测试**——例如,对你自己拥有或已获得书面明确授权的系统进行 WAF 与机器人检测配置测试。

在未获授权的系统上使用本工具,可能违反适用法律(例如美国《计算机欺诈与滥用法》、日本《禁止非法访问法》,或你所在司法辖区的同等法律)以及目标系统的服务条款。

**作者不对任何滥用行为承担责任。**

## 致谢

- [uTLS](https://github.com/refraction-networking/utls) — TLS 指纹定制
- [tls.peet.ws](https://tls.peet.ws) — 示例中使用的指纹检测 API
- [JA4+](https://github.com/FoxIO-LLC/ja4) — 指纹标准参考资料

## License

[MIT](LICENSE)
