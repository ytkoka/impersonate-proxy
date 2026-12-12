# 使用方法

[← 返回 README](../../README.zh-CN.md) | [安装与配置](setup.md) · [配置](configuration.md) · **使用方法** · [MCP 服务器](mcp.md) · [开发](development.md) · [已知限制](limitations.md)

### 启动代理

```bash
make run
# 结束占用 8080 端口的旧进程,重新构建并启动。
```

要切换指纹配置,请编辑 `config.yaml` 并重新运行 `make run`。

### curl

```bash
# 在系统已信任 CA 的情况下(执行 make trust-ca 之后):
curl --proxy http://127.0.0.1:8080 https://tls.peet.ws/api/all

# 未在系统中信任 CA — 显式指定 CA:
curl --proxy http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all
```

### Chrome 扩展

`chrome-extension/` 目录中包含一个 Manifest V3 扩展,可从浏览器工具栏控制代理。

<img src="../assets/chrome-extension-demo.gif" alt="Chrome 扩展:开启代理,将 TLS 预设切换为 Safari,将 User-Agent 设为随机并应用" width="320">

**安装步骤:**

**方式 A — Chrome 应用商店(推荐):** [![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)

**方式 B — 加载已解压的扩展程序(用于开发,或体验尚未发布的更改):**

1. 在 Chrome 中打开 `chrome://extensions`
2. 启用**开发者模式**(右上角开关)
3. 点击**加载已解压的扩展程序**,选择 `chrome-extension/` 文件夹

**控制项:**

| 控制项 | 作用 |
|---|---|
| 代理开关 | 启用/禁用 Chrome 的代理设置(将流量通过 `:8080` 路由) |
| TLS Preset | 切换 uTLS 指纹预设(chrome / firefox / safari / edge / ios / random / golang / **custom**) |
| Cipher Suites / Curves / TLS Versions / Extensions | 选择 **Custom (JA3/JA4)** 时显示 — 字段与 `config.yaml` 中的 `custom_hello` 相同,无需编辑 YAML 或重启代理即可设置任意 JA3/JA4 指纹 |
| Client IP | 为每个请求设置 `X-Forwarded-For` 和 `True-Client-IP` |
| User-Agent | 覆盖 HTTP 的 `User-Agent` 请求头。**Auto** 跟随所选的 TLS 预设(见「User-Agent 自动模式」),**Random** 每个请求从预设浏览器的 UA 中随机选择;Auto 与 Random 互斥 |
| Upstream proxy | 启用通过上游 SOCKS5/HTTP-CONNECT 代理路由,并选择使用哪一个(或 `rotate`/`random`)——参见[上游代理](configuration.md#上游代理) |
| Apply 按钮 | 将新设置 POST 到管理 API;立即生效 |
| API 字段 | 管理 API 的地址(默认 `http://127.0.0.1:8081`) |

> **User-Agent 的作用范围:** 该扩展只修改 HTTP 的 `User-Agent` **请求头**。JavaScript 的 `navigator.userAgent` 由 Chrome 自身控制,不受影响。若要同时伪装两者,请在启动 Chrome 时附加 `--user-agent="..."` 参数,并配合代理设置一起使用。

### Playwright(Node.js)

```js
const { chromium } = require('playwright');

const browser = await chromium.launch();
const context = await browser.newContext({
  proxy: { server: 'http://127.0.0.1:8080' },
});
// 如果 CA 未加入系统信任,启动前设置:
// NODE_EXTRA_CA_CERTS=./ca.crt node script.js
const page = await context.newPage();
await page.goto('https://tls.peet.ws/api/all');
```

如需查看更完整的示例——通过管理 API 轮流切换预设并记录 WAF 的放行/拦截结果——请参见 [`examples/waf-fingerprint-test.js`](../../examples/waf-fingerprint-test.js)。

### Playwright(Python)

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch()
    context = browser.new_context(proxy={"server": "http://127.0.0.1:8080"})
    page = context.new_page()
    page.goto("https://tls.peet.ws/api/all")
```

如果 CA 未在系统级别被信任,请设置 `NODE_EXTRA_CA_CERTS`(Node)或 `REQUESTS_CA_BUNDLE`(Python)。

## 验证指纹

[tls.peet.ws](https://tls.peet.ws) 会返回它收到的任何请求的完整指纹分解结果。可以通过 `jq` 或 Python 处理输出,便于阅读:

```bash
curl -s --proxy http://127.0.0.1:8080 --cacert ca.crt \
  https://tls.peet.ws/api/all | python3 -m json.tool
```

需要检查的关键字段:

| 字段 | 说明 |
|-------|-------------|
| `tls.ja3_hash` | JA3 指纹哈希 |
| `tls.ja4` | JA4 指纹字符串 |
| `http2.akamai_fingerprint` | HTTP/2 指纹字符串(SETTINGS + WINDOW_UPDATE + 伪首部顺序)— 字段名由 tls.peet.ws 的 API 定义 |
| `http1.headers` | 服务器收到的请求头顺序 |
| `user_agent` | 服务器看到的 User-Agent |
| `ip` | 服务器看到的源 IP — 可在此确认 `X-Forwarded-For` / `True-Client-IP` 的伪装效果 |
