# 配置

[← 返回 README](../../README.zh-CN.md) | [安装与配置](setup.md) · **配置** · [使用方法](usage.md) · [MCP 服务器](mcp.md) · [开发](development.md) · [已知限制](limitations.md)

在启动代理之前编辑 `config.yaml`。所有字段都有默认值——你只需要指定想要覆盖的部分。

```yaml
listen: "127.0.0.1:8080"
mgmt_listen: "127.0.0.1:8081"  # Chrome 扩展使用的管理 API(留空可禁用)
ca_cert: "ca.crt"
ca_key:  "ca.key"

tls:
  # TLS 指纹预设(控制 JA3 / JA4)
  # 可选值: chrome | firefox | safari | edge | ios | random | golang
  preset: "chrome"

http:
  # 覆盖 User-Agent(留空则原样转发客户端的 UA)
  # "auto":使用与 tls.preset 对应的 UA(random/golang/custom 时原样转发)
  # "random":从 TLS 预设的浏览器和版本的 UA 中随机选择(只改变平台)
  user_agent: "auto"

  # 伪装源 IP:将 X-Forwarded-For 和 True-Client-IP 都设置为该值,
  # 覆盖客户端可能已设置的值(留空则禁用)
  # client_ip: "1.2.3.4"

  # 按此顺序发送请求头;未列出的请求头会附加在末尾
  header_order:
    - "Host"
    - "User-Agent"
    - "Accept"
    - "Accept-Language"
    - "Accept-Encoding"
    - "Connection"

  # 添加或覆盖请求头
  add_headers:
    Accept-Language: "ja,en-US;q=0.9,en;q=0.8"

  # 转发前移除的请求头
  remove_headers: []

http2:
  enabled: true

  # HTTP/2 指纹跟随 tls.preset(见下方"浏览器指纹对照表"),切换预设时它也会随之切换。
  # 以下字段是可选的覆盖项:设置后会对所有预设固定该值。
  #
  # SETTINGS 帧条目 — id 和顺序都会影响 HTTP/2 指纹
  # RFC 7540 §11.3 的 ID:
  #   1=HEADER_TABLE_SIZE  2=ENABLE_PUSH  3=MAX_CONCURRENT_STREAMS
  #   4=INITIAL_WINDOW_SIZE  5=MAX_FRAME_SIZE  6=MAX_HEADER_LIST_SIZE
  # settings:
  #   - { id: 1, val: 65536 }    # 此处以 Chrome 的值为例
  #   - { id: 2, val: 0 }
  #   - { id: 4, val: 6291456 }
  #   - { id: 6, val: 262144 }

  # 连接级 WINDOW_UPDATE 增量
  # window_update: 15663105

  # HEADERS 帧中伪首部的顺序
  # pseudo_header_order: [method, authority, scheme, path]

  # 连接前言之后发送的 PRIORITY 帧,以及 HEADERS 帧中携带的优先级
  # (weight 为 1-256,与 tls.peet.ws 显示一致)
  # priorities: [{ stream_id: 3, depends_on: 0, weight: 201 }]
  # headers_priority: { depends_on: 0, weight: 256, exclusive: true }

  # HTTP/2 下常规请求头的顺序(http.header_order 仅用于 HTTP/1.1)。
  # 默认:预设所对应浏览器发送的顺序。
  # header_order: [user-agent, accept, accept-language, accept-encoding]

  # 第一个请求流的 ID(奇数)。默认:跟随预设的浏览器(Firefox 为 15,其他为 1)。
  # first_stream_id: 1

# Impersonate only some target hosts (default: all). Hosts that are not
# impersonated are tunnelled through untouched. Patterns: "example.com" (exact)
# or "*.example.com" (subdomains only, not example.com itself).
filter:
  mode: "off"      # off | include (only the listed hosts) | exclude (all but the listed hosts)
  hosts: []

# MCP 服务器的 fetch_url 工具可以访问的主机(参见"MCP 服务器")。每个条目允许该主机及其子域名;
# 留空表示允许任何公网主机。运行时只读:无法通过管理 API 或 MCP 修改,请在此处编辑,
# 或在启动代理时传入 `-fetch-allow-hosts a.com,b.com`。
fetch_allow_hosts: []
```

### 管理 API

代理启动后,还会在 `mgmt_listen`(默认 `127.0.0.1:8081`)上暴露一个轻量级 HTTP API。Chrome 扩展通过它在运行时读取和更新设置,而无需重启代理。你也可以直接用 curl 调用:

| 接口 | 方法 | 说明 |
|---|---|---|
| `/api/config` | `GET` | 以 JSON 返回当前设置(包含当前的 `custom_hello` 和上游代理状态) |
| `/api/config` | `POST` | 部分更新 TLS 预设 / `custom_hello` / 源 IP / User-Agent / 上游代理的启用与选择 / 主机过滤 — 未提供的字段保持不变 |
| `/api/upstream` | `GET` | 返回上游代理状态: `enabled`、`select`、已配置代理的**名称**(绝不包含 URL/凭据)、以及 IP 头抑制是否生效 |

`POST /api/config` 是真正的部分更新:只发送你想修改的字段,其余的——包括 TLS 预设和上游代理选择——都保持原样。

```bash
# 读取当前设置
curl http://127.0.0.1:8081/api/config

# 切换为 Firefox 指纹并设置伪装 IP(其他字段不受影响)
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"tls_preset":"firefox","client_ip":"203.0.113.1"}'

# 在运行时切换为任意 JA3/JA4 指纹 — 字段与 config.yaml 中的
# custom_hello 块相同,以 JSON 形式发送(参见下方的“自定义 TLS 指纹”)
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

# 启用上游代理并按名称选择 — TLS 预设、源 IP、User-Agent 保持不变
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"upstream_enabled": true, "upstream_select": "residential_us"}'

# 读取当前上游代理状态
curl -s http://127.0.0.1:8081/api/upstream
```

更改会立即对新连接生效。将 `mgmt_listen` 设置为空字符串(`""`)可完全禁用该 API。

### 主机过滤

默认会伪装所有主机。若只想伪装部分目标,请设置 `filter`:

```yaml
filter:
  mode: "include"          # off(默认) | include | exclude
  hosts:
    - "www.example.com"    # 精确匹配的主机
    - "*.example.com"      # 子域名(不含 example.com 本身)
```

- `include` 只伪装列表中的主机,`exclude` 伪装列表之外的所有主机,`off` 伪装所有主机。
- **不**伪装的主机会原样放行。对于 HTTPS,`CONNECT` 隧道按原始字节中继而不终止 TLS,因此客户端看到的是源站真实的证书(这些主机无需信任 CA)和客户端自身的 TLS 指纹,请求头也不会被改写。纯 HTTP 请求在不改写请求头的情况下转发。启用[上游代理](#上游代理)时,两者都会经由上游代理。
- 匹配时忽略大小写和端口。`example.com` 只匹配该主机;`*.example.com` 匹配任意层级的子域名,但不匹配 `example.com` 本身,因此要同时覆盖根域名时请两者都写。IP 字面量按精确匹配。端口、路径、CIDR 以及 `*` 的其他用法会在启动时或通过管理 API 被报错拒绝。
- 页面通常还会加载其他主机(CDN、挑战脚本等)。请把它们也列入,否则 WAF 看到的是伪装与真实指纹的混合。被放行的隧道会记录为 `PASSTHROUGH host:port`,便于找出这些主机。
- 运行时可通过管理 API 的 `filter_mode` 和 `filter_hosts` 修改。`filter_hosts` 会替换整个列表,被拒绝的补丁不会改变任何设置。已建立的连接不受影响。

```bash
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"filter_mode":"include","filter_hosts":["www.example.com","*.example.com"]}'
```

### 浏览器指纹对照表

每个 TLS 预设在所有层面上模仿同一个浏览器的同一个版本:TLS ClientHello、HTTP/2 连接设置、请求头和 Client Hints,以及在 `user_agent: "auto"` 时的 User-Agent。因此各层之间不会相互矛盾。版本只在 `browser/browser.go` 一处设定,并有测试检查每一层都与之一致。`get_config`(以及 `GET /api/config`)以 `browser_profile` 返回预设的浏览器、版本和各层的来源,以 `http2_fingerprint` 返回当前生效的 HTTP/2 指纹。

HTTP/2 指纹是 tls.peet.ws 以 `akamai_fingerprint` 返回的 `SETTINGS | WINDOW_UPDATE | PRIORITY 帧 | 伪头部顺序` 字符串(`m`=`:method`、`a`=`:authority`、`s`=`:scheme`、`p`=`:path`)。

| 预设 | 模仿的浏览器 | TLS(JA4) | HTTP/2 指纹 | 来源 | 实测日期 |
|---|---|---|---|---|---|
| `chrome` | Chrome 158.0.8127.108, macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | 实测 | 2026-12-05 |
| `edge` | Edge 158, Windows | 与 `chrome` 相同 | 与 `chrome` 相同 | 由 Chrome 158 推导 | — |
| `firefox` | Firefox 155, macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | 公开资料 | — |
| `safari` | Safari 26.6.2, macOS | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | 实测 | 2026-12-05 |
| `ios` | Safari 26.0, iOS | `t13d2015h2_a09f3c656075_c258b721e490` | 与 `safari` 相同 | 公开资料 | — |
| `custom`, `random`, `golang` | — | 用户定义 / 随机 / Go | 与 Chrome 相同 | 无对应的单一浏览器 | — |

**实测**指在 macOS 26.6.2 上用真实浏览器打开 `https://tls.peet.ws/api/all` 得到的值(Chrome 以 headless 运行)。**公开资料**指 [curl-impersonate](https://github.com/lexiforest/curl-impersonate) `tests/signatures` 中真实浏览器的抓包:Firefox 取自 `firefox155.yaml`,密钥共享取自完整的 `firefox_144.0.0_linux.yaml` 抓包;iOS 取自 `safari_26.0_iOS.yaml`。各层的来源记录在 `browser/browser.go` 中。

- uTLS 自带的 ClientHello 只到 Chrome 133、Firefox 120 和 Safari 16.0,因此各预设在 `fp/`(`chrome.go`、`firefox.go`、`safari.go`)中自行构建。Chrome 158 在 Chrome 133 的 ClientHello 基础上加入了 ML-DSA 签名算法和 `trust_anchors` 扩展。代理像 Chrome 一样声明 ML-DSA,但无法验证 ML-DSA 证书(目前没有已知的公开服务器使用)。
- Chrome 的 trust anchor ID 来自其根证书库,独立于浏览器版本更新:请与浏览器一同重新测量。
- iOS 26.0 的抓包与 macOS Safari 26.6 不同,不声明 X25519MLKEM768。之后的 iOS 版本可能会声明(iOS 未在本机实测)。
- Firefox 未在本机实测。155 的签名并不完整,第一个请求与完整的 Firefox 144 抓包一样放在流 15 上。

**重新测量。** `make measure`(macOS)会用已安装的 Chrome、Edge 和 Safari 打开 tls.peet.ws,再通过从当前代码构建的代理发送相同的请求头,然后比较两者:浏览器版本(与 `browser/browser.go` 比较)、JA4、peetprint、HTTP/2 指纹、请求头的顺序和值。只要有差异就以退出码 1 结束,这就是需要更新该预设各层的信号。可用 `BROWSERS=chrome make measure` 选择浏览器。Safari 需要允许终端控制它(macOS 只询问一次);Firefox 无法用这种方式测量。

**请求头。** 在 HTTP/2 下,请求携带的请求头也会按预设对应浏览器的顺序发送。例如 Safari 依次是 `sec-fetch-dest`、`user-agent`、`accept`、`sec-fetch-site`、`sec-fetch-mode`、`accept-language`、`priority`、`accept-encoding`;Chrome 以 `sec-ch-ua*` 系列开头;Firefox 以 `user-agent` 开头。代理只重新排序,从不添加请求头,所以不发送 `Accept` 的客户端依然不会发送(MCP 的 `fetch_url` 会发送浏览器页面加载用的请求头)。不在浏览器列表中的请求头按字母顺序排在后面。Firefox 与真实浏览器一样,把第一个请求放在流 15 上。顺序与上表来自相同的实测和抓包(出处记录在 `hdrprofile/hdrprofile.go`);Edge 与 Chrome 相同。可用 `http2.header_order` 覆盖;`http.header_order` 仍然只作用于 HTTP/1.1。

`config.yaml` 的 `http2:` 下设置的字段会对所有预设覆盖预设的值。如果你的 `config.yaml` 是从旧版本复制来的,仍然列出了 `settings`、`window_update` 和 `pseudo_header_order`,它们会固定为 Chrome 的值:想让它跟随预设,请删除这些字段。

### User-Agent 自动模式(`user_agent: "auto"`)

设置 `user_agent: "auto"` 后,代理会使用与当前 `tls.preset` 对应的 User-Agent,使 TLS 指纹与 UA 不会相互矛盾。切换预设(通过配置文件或 Chrome 扩展)时,UA 也会随之切换。

| `tls.preset` | 发送的 User-Agent |
|---|---|
| `chrome` | Chrome 158(macOS) |
| `firefox` | Firefox 155(macOS) |
| `safari` | Safari 26.6.2(macOS) |
| `edge` | Edge 158(Windows) |
| `ios` | iPhone / iOS 26.0 Safari |
| `random`、`golang`、`custom` | 不修改 — 原样转发客户端的 UA |

`"random"` 在每个请求中从预设浏览器的同一版本里选择 User-Agent,只改变平台:`chrome` 轮换 macOS、Windows、Linux、Android 上的 Chrome 158,`edge` 轮换 Windows、macOS 上的 Edge 158,`firefox` 轮换 macOS、Windows、Linux 上的 Firefox 155;`safari` 和 `ios` 各只有一个。因此它不会与 TLS 和 HTTP/2 指纹相矛盾。使用 `random`、`golang`、`custom` 预设时,从所有浏览器的 UA 中选择。以固定字符串指定的 User-Agent 会原样发送,但当它声明的浏览器或版本与 TLS 预设模仿的不同时,代理会在日志中输出警告。

**Client Hints。** 只要代理设置了 User-Agent(`auto`、`random` 或固定字符串),就会让 `sec-ch-ua*` 请求头与该 User-Agent 保持一致,避免代理背后的真实浏览器在另一个品牌和版本旁边发出自己的真实值。对于 Chrome 或 Edge 的 User-Agent,只要客户端发送了 `sec-ch-ua`、`sec-ch-ua-mobile` 或 `sec-ch-ua-platform` 之一,三者都会被设为该浏览器、版本和平台发送的值(品牌列表像 Chromium 一样由主版本号推导,mobile 和 platform 取自 User-Agent),高熵提示(`sec-ch-ua-full-version-list`、`-platform-version`、`-arch`、`-model` 等)因描述的是真实浏览器和机器而被删除。其他 Chromium 系浏览器(Opera 等)的 `sec-ch-ua*` 会被删除。对于 Firefox、Safari 及其他,所有 `sec-ch-*` 请求头都会被删除(它们不发送 Client Hints)。代理从不添加提示,因此不发送提示的客户端(curl)仍然不会发送;User-Agent 原样透传时,客户端自己的提示也原样透传。对于 Chromium 系 User-Agent,`sec-ch-prefers-color-scheme` 等其他 `sec-ch-*` 原样通过。与 `navigator.userAgent` 一样,JavaScript 的 `navigator.userAgentData` 不受影响。

> **注意:** `edge` 预设发送与 Chrome 相同的 ClientHello(Edge 基于 Chromium),因此其 JA3/JA4 值与 Chrome 一致。

### 自定义 TLS 指纹(`preset: "custom"`)

内置预设(`chrome`、`firefox`、`safari` 等)已覆盖大多数常见场景。如果需要匹配特定浏览器版本,或与这些预设不同的指纹,请设置 `preset: "custom"` 并提供 `custom_hello` 块。

**JA3 / JA4 与配置字段的对应关系**

| 指纹组成部分 | 配置字段 | 说明 |
|---|---|---|
| TLS 版本范围 | `versions` | 最小/最大值会自动推导 |
| 加密套件列表及顺序 | `cipher_suites` | 使用 `0x0a0a` 作为 GREASE 占位符;uTLS 会在每次连接时随机化 |
| 扩展类型 ID 及顺序 | `extensions` | 顺序直接决定 JA3 的 extensions 部分;匹配 GREASE 模式(`0xXAXA`)的值会在每次连接时随机化 |
| 支持的分组(曲线) | `curves` | 同时控制发送的密钥共享(key share) |

> JA3 和 JA4 都是单向哈希——无法从哈希值反推出原始参数。请使用 [tls.peet.ws](https://tls.peet.ws) 或 Wireshark 获取目标浏览器的实际参数,再填入 `custom_hello`。

**Chrome 131 示例**

```yaml
tls:
  preset: "custom"
  custom_hello:
    cipher_suites:      # 十六进制 ID;0x0a0a = GREASE 占位符(每次连接随机化)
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
    versions:           # 要通告的 TLS 版本
      - "1.3"
      - "1.2"
    extensions:         # 按顺序排列的扩展类型 ID(控制 JA3 的 extensions 部分)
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

**支持的扩展类型 ID**

| ID | 名称 | 说明 |
|---|---|---|
| `0xXAXA`(任意 GREASE 模式) | GREASE | 每次连接随机化 |
| `0` | server_name (SNI) | |
| `5` | status_request | OCSP 装订 |
| `10` | supported_groups | 使用 `curves` 列表 |
| `11` | ec_point_formats | 固定为:uncompressed (0) |
| `13` | signature_algorithms | 类 Chrome 默认值 |
| `16` | ALPN | 通告 `h2`、`http/1.1` |
| `18` | signed_certificate_timestamp | |
| `21` | padding | BoringSSL 风格的填充 |
| `23` | extended_master_secret | |
| `27` | compress_certificate | |
| `28` | record_size_limit | 固定为:0x4001 |
| `35` | session_ticket | |
| `43` | supported_versions | 使用 `versions` 列表 |
| `45` | psk_key_exchange_modes | PSK with DHE |
| `50` | signature_algorithms_cert | 类 Chrome 默认值 |
| `51` | key_share | 基于 `curves` 的 X25519、P256 密钥共享 |
| `17513` | application_settings (ALPS) | 通告 `h2` |
| `17613` | application_settings (ALPS,新码点) | 通告 `h2`;Chrome 133+ 使用此码点代替 `17513` |
| `65037` | encrypted_client_hello (ECH) | GREASE ECH 负载(BoringSSL 风格) |
| `65281` | renegotiation_info | |
| 其他 | GenericExtension | 以空负载发送 |

> **运行时更新:** `preset: "custom"` 并不局限于 `config.yaml`——也可以通过管理 API(见前面的“管理 API”一节,向 `POST /api/config` 发送 `custom_hello` 对象)或 Chrome 扩展的 TLS Preset 下拉菜单在运行时切换,无需重启代理。

### 上游代理

默认情况下代理直接连接目标,因此前面提到的 `X-Forwarded-For` / `True-Client-IP` 伪装只改变了请求“声称”的内容——TCP 连接的真实源 IP 仍然是你自己的。设置 `upstream.enabled: true` 后,到目标的连接会先经过一个 SOCKS5 或 HTTP CONNECT 代理,这样**真实的出口 IP** 也会改变。这样你就可以测试那些忽略可伪造请求头、直接查看连接源 IP 的 WAF 规则,并区分“指纹正常但 IP 不干净”和“IP 干净但指纹不对”这两种情况。

只支持能够建立隧道的协议——`socks5`、`socks5h` 和 `http`(CONNECT)。这两者都会返回一条原始 TCP 隧道,再由代理自身用 uTLS 包装,因此本工具要控制的 ClientHello 和 HTTP/2 帧结构会完全不变地穿过隧道。**不支持** `https://`(会终止 TLS 的)上游代理:它会自行解密并重新建立 TLS,用它自己的指纹替换掉你的 uTLS 指纹。

```yaml
upstream:
  enabled: false                         # 默认关闭;可在运行时切换,无需重启
  select: "residential_us"               # 代理名称 | "rotate" | "random" | ""(第一个代理)
  dial_timeout_ms: 15000
  suppress_ip_headers_when_active: true  # 上游代理生效时不发送 XFF/True-Client-IP——避免"干净的 IP 却声称伪造的 IP"这种矛盾
  proxies:
    - name: residential_us
      url: "socks5://user:pass@gw.provider.com:1080"   # 主机名由代理端解析(即 SOCKS5h 行为),本地绝不解析
    - name: datacenter
      url: "http://user:pass@dc.provider.com:8080"
    - name: tor
      url: "socks5://127.0.0.1:9050"                   # 可免费试用: brew install tor && brew services start tor
```

和 TLS 预设一样,也可以在运行时切换代理——通过 Chrome 扩展的"Upstream proxy"开关/下拉菜单,或者:

```bash
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"upstream_enabled": true, "upstream_select": "residential_us"}'
```

`GET /api/upstream` 和 Chrome 扩展的下拉菜单只会显示代理的**名称**——URL 和凭据永远不会离开代理进程。

**验证是否真的生效:** 在启用上游代理前后分别检查真实的出口 IP(例如 `curl --proxy http://127.0.0.1:8080 https://ifconfig.me`),并另外用 [tls.peet.ws](https://tls.peet.ws) 确认指纹未受影响——由于只是网络路径发生了变化,`upstream.enabled` 无论开启还是关闭,JA3/JA4 和 HTTP/2 指纹都应该保持一致。

> **注意:** 浏览器(不同于 curl)会保留并复用每个源的连接。如果你切换了 `select`(或切换了 `enabled`)之后,只是刷新一个已经建立过连接的标签页,浏览器可能会直接复用已有连接而不是重新建立新连接——这样一来,改动要等到真正建立新连接时才会体现出来。如果切换后似乎没有生效,可以在新的隐身窗口中测试,或者在 `chrome://net-internals/#sockets` 中清空套接字池。

> **不要因为一个代理接受了连接就信任它。** SOCKS5/CONNECT 握手成功并不能说明这个代理是诚实的——恶意代理完全可以自己终止你的 TLS 连接、返回它自己的证书,而不是老老实实地转发原始字节,这样一来,你以为端到端加密的通信其实被整个读取(甚至篡改)了。在信任任何非你自己搭建的代理之前,请务必这样检查:通过它访问 `https://tls.peet.ws`,确认 (a) 没有证书错误,并且 (b) JA4 与 `upstream.enabled: false` 时一致。只要出现证书错误或 JA4 发生变化,就说明这个"代理"是在拦截你的流量而不是转发它——不要让任何流量经过它。

> **Docker:** 指向宿主机的上游代理 URL(例如宿主机上本地 Tor 实例 `socks5://127.0.0.1:9050`)在容器内无法照原样解析——这里的 `127.0.0.1` 是容器自己的回环地址,而不是宿主机的。请改用 `socks5://host.docker.internal:9050`(Mac/Windows 上的 Docker Desktop)或容器的默认网关 IP(Linux)。
