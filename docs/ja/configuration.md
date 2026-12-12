# 設定

[← READMEに戻る](../../README.ja.md) | [インストールとセットアップ](setup.md) · **設定** · [使い方](usage.md) · [MCPサーバー](mcp.md) · [開発](development.md) · [既知の制限](limitations.md)

プロキシを起動する前に `config.yaml` を編集してください。全項目にデフォルト値があるため、変更したい項目だけを指定すれば十分です。

```yaml
listen: "127.0.0.1:8080"
mgmt_listen: "127.0.0.1:8081"  # Chrome拡張機能が使う管理API(空文字で無効化)
ca_cert: "ca.crt"
ca_key:  "ca.key"

tls:
  # TLSフィンガープリントのプリセット(JA3 / JA4を制御)
  # 選択肢: chrome | firefox | safari | edge | ios | random | golang
  preset: "chrome"

http:
  # User-Agentを上書き(空にするとクライアントのUAをそのまま通す)
  # "auto": tls.presetに対応するUAを使用(random/golang/customでは素通し)
  # "random": TLSプリセットのブラウザ・バージョンのUAからランダムに選択(プラットフォームだけを変える)
  user_agent: "auto"

  # 送信元IPを偽装: X-Forwarded-For と True-Client-IP の両方をこの値に設定し、
  # クライアントが既に設定していた値を上書きする(空にすると無効化)
  # client_ip: "1.2.3.4"

  # このヘッダー順で送出する。リストにないヘッダーは末尾に追加される
  header_order:
    - "Host"
    - "User-Agent"
    - "Accept"
    - "Accept-Language"
    - "Accept-Encoding"
    - "Connection"

  # ヘッダーを追加または上書き
  add_headers:
    Accept-Language: "ja,en-US;q=0.9,en;q=0.8"

  # 転送前に削除するヘッダー
  remove_headers: []

http2:
  enabled: true

  # HTTP/2フィンガープリントは tls.preset に連動します(下の「ブラウザ別フィンガープリント早見表」参照)。
  # プリセットを切り替えるとHTTP/2も切り替わります。以下の項目は任意の上書きで、
  # 設定すると全プリセットで固定されます。
  #
  # SETTINGSフレームのエントリ — idと順序の両方がHTTP/2フィンガープリントに影響する
  # RFC 7540 §11.3 のID:
  #   1=HEADER_TABLE_SIZE  2=ENABLE_PUSH  3=MAX_CONCURRENT_STREAMS
  #   4=INITIAL_WINDOW_SIZE  5=MAX_FRAME_SIZE  6=MAX_HEADER_LIST_SIZE
  # settings:
  #   - { id: 1, val: 65536 }    # ここではChromeの値を例示
  #   - { id: 2, val: 0 }
  #   - { id: 4, val: 6291456 }
  #   - { id: 6, val: 262144 }

  # コネクションレベルのWINDOW_UPDATE増分
  # window_update: 15663105

  # HEADERSフレーム内の疑似ヘッダーの順序
  # pseudo_header_order: [method, authority, scheme, path]

  # 接続開始直後に送るPRIORITYフレームと、HEADERSフレームに含める優先度
  # (weight は 1〜256。tls.peet.ws の表示と同じ)
  # priorities: [{ stream_id: 3, depends_on: 0, weight: 201 }]
  # headers_priority: { depends_on: 0, weight: 256, exclusive: true }

  # HTTP/2での通常リクエストヘッダーの順序(http.header_order はHTTP/1.1専用)。
  # 既定: プリセットのブラウザが送る順序。
  # header_order: [user-agent, accept, accept-language, accept-encoding]

  # 最初のリクエストストリームのID(奇数)。既定: プリセットのブラウザに合わせる(Firefoxは15、他は1)。
  # first_stream_id: 1

# Impersonate only some target hosts (default: all). Hosts that are not
# impersonated are tunnelled through untouched. Patterns: "example.com" (exact)
# or "*.example.com" (subdomains only, not example.com itself).
filter:
  mode: "off"      # off | include (only the listed hosts) | exclude (all but the listed hosts)
  hosts: []

# MCPサーバーの fetch_url ツールが接続してよいホスト(「MCPサーバー」参照)。各エントリは
# そのホストとサブドメインを許可します。空なら公開ホストすべてを許可。実行時は読み取り専用で、
# 管理APIやMCPからは変更できません。ここを編集するか、プロキシ起動時に
# `-fetch-allow-hosts a.com,b.com` を渡してください。
fetch_allow_hosts: []
```

### 管理API

プロキシ起動時、`mgmt_listen`(デフォルト `127.0.0.1:8081`)にも軽量なHTTP APIが公開されます。Chrome拡張機能はこれを使ってプロキシを再起動せずに実行時の設定を読み書きします。curlから直接呼び出すこともできます:

| エンドポイント | メソッド | 説明 |
|---|---|---|
| `/api/config` | `GET` | 現在の設定をJSONで返す(現在の `custom_hello` とアップストリームの状態を含む) |
| `/api/config` | `POST` | TLSプリセット / `custom_hello` / 送信元IP / User-Agent / アップストリームの有効化・選択 / ホストフィルタを部分的に更新する — 指定しなかったフィールドは変更されない |
| `/api/upstream` | `GET` | アップストリームの状態を返す: `enabled`、`select`、設定済みプロキシの**名前**(URLや認証情報は含まない)、IPヘッダー抑制が有効かどうか |

`POST /api/config` は本当の意味での部分更新です。変更したいフィールドだけを送れば、TLSプリセットやアップストリームの選択を含め、それ以外はそのまま維持されます。

```bash
# 現在の設定を読む
curl http://127.0.0.1:8081/api/config

# Firefoxのフィンガープリントに切り替え、偽装IPを設定(他のフィールドは変更しない)
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"tls_preset":"firefox","client_ip":"203.0.113.1"}'

# 実行時に任意のJA3/JA4フィンガープリントへ切り替える — config.yamlのcustom_helloブロックと
# 同じフィールドをJSONとして送信する(後述の「カスタムTLSフィンガープリント」を参照)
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

# アップストリームプロキシを有効化し、名前で選択する — TLSプリセット・送信元IP・
# User-Agentはそのまま維持される
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"upstream_enabled": true, "upstream_select": "residential_us"}'

# 現在のアップストリームの状態を読む
curl -s http://127.0.0.1:8081/api/upstream
```

変更は新規接続から即座に反映されます。APIを完全に無効化するには `mgmt_listen: ""` を設定してください。

### ホストフィルタ

デフォルトではすべてのホストを偽装します。一部のターゲットだけを偽装するには `filter` を設定します:

```yaml
filter:
  mode: "include"          # off(デフォルト) | include | exclude
  hosts:
    - "www.example.com"    # 完全一致のホスト
    - "*.example.com"      # サブドメイン(example.com 自体は含まない)
```

- `include` は一覧のホストだけを、`exclude` は一覧のホスト以外のすべてを偽装します。`off` はすべてを偽装します。
- 偽装**しない**ホストは何も加工せずに通します。HTTPSでは `CONNECT` トンネルをTLSを終端せずに生のバイトのまま中継するため、クライアントにはオリジンの本物の証明書が見え(これらのホストにはCAの信頼が不要)、TLSフィンガープリントもクライアント本来のものになり、ヘッダーも書き換えません。平文HTTPのリクエストはヘッダーを書き換えずに転送します。どちらも[アップストリームプロキシ](#アップストリームプロキシ)が有効なら、そこを経由します。
- 照合は大文字小文字とポートを無視します。`example.com` はそのホストだけに一致し、`*.example.com` は任意の深さのサブドメインに一致しますが `example.com` 自体には一致しません。apexも対象にするなら両方を書いてください。IPリテラルは完全一致です。ポート、パス、CIDR、その他の `*` の使い方は、起動時または管理APIでエラーとして拒否されます。
- ページは通常、他のホスト(CDN、チャレンジ用スクリプトなど)も読み込みます。それらも一覧に入れないと、WAFには偽装した通信と本来の通信が混在して見えます。素通しにしたトンネルは `PASSTHROUGH host:port` とログに出るので、洗い出しに使えます。
- 実行時は管理APIの `filter_mode` と `filter_hosts` で変更できます。`filter_hosts` は一覧全体を置き換え、拒否されたパッチは何も変更しません。確立済みの接続には影響しません。

```bash
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"filter_mode":"include","filter_hosts":["www.example.com","*.example.com"]}'
```

### ブラウザ別フィンガープリント早見表

各TLSプリセットは、TLS ClientHello、HTTP/2の接続設定、リクエストヘッダーとClient Hints、`user_agent: "auto"` ならUser-Agentまで、すべてのレイヤーで1つのブラウザの1つのバージョンを模倣します。レイヤー同士が矛盾することはありません。バージョンは `browser/browser.go` の1か所で決め、すべてのレイヤーがそれと一致することをテストで確認しています。`get_config`(と `GET /api/config`)は、プリセットのブラウザ・バージョン・各レイヤーの出典を `browser_profile` として、有効なHTTP/2フィンガープリントを `http2_fingerprint` として返します。

HTTP/2フィンガープリントは、tls.peet.ws が `akamai_fingerprint` として返す `SETTINGS | WINDOW_UPDATE | PRIORITYフレーム | 疑似ヘッダー順序` の文字列です(`m`=`:method`、`a`=`:authority`、`s`=`:scheme`、`p`=`:path`)。

| プリセット | 模倣するブラウザ | TLS(JA4) | HTTP/2フィンガープリント | 出典 | 実測日 |
|---|---|---|---|---|---|
| `chrome` | Chrome 158.0.8127.108, macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | `1:65536;2:0;4:6291456;6:262144\|15663105\|0\|m,a,s,p` | 実測 | 2026-12-05 |
| `edge` | Edge 158, Windows | `chrome` と同じ | `chrome` と同じ | Chrome 158 から導出 | — |
| `firefox` | Firefox 155, macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | `1:65536;2:0;4:131072;5:16384\|12517377\|0\|m,p,a,s` | 公開情報 | — |
| `safari` | Safari 26.6.2, macOS | `t13d2013h2_a09f3c656075_7f0f34a4126d` | `2:0;3:100;4:2097152;9:1\|10420225\|0\|m,s,a,p` | 実測 | 2026-12-05 |
| `ios` | Safari 26.0, iOS | `t13d2015h2_a09f3c656075_c258b721e490` | `safari` と同じ | 公開情報 | — |
| `custom`, `random`, `golang` | — | ユーザー定義 / ランダム / Go | Chromeと同じ | 単一のブラウザなし | — |

**実測**は、macOS 26.6.2 上の実ブラウザで `https://tls.peet.ws/api/all` を開いて得た値です(Chromeはheadless)。**公開情報**は [curl-impersonate](https://github.com/lexiforest/curl-impersonate) の `tests/signatures` にある実ブラウザのキャプチャです。Firefoxは `firefox155.yaml` に、キーシェアを完全な `firefox_144.0.0_linux.yaml` のキャプチャから補ったもの、iOSは `safari_26.0_iOS.yaml` です。各レイヤーの出典は `browser/browser.go` に記録しています。

- uTLS自身のClientHelloは Chrome 133、Firefox 120、Safari 16.0 までなので、各プリセットは `fp/`(`chrome.go`、`firefox.go`、`safari.go`)で独自に組み立てています。Chrome 158 は、Chrome 133 のClientHelloにML-DSA署名アルゴリズムと `trust_anchors` 拡張を加えたものです。プロキシはChromeと同じくML-DSAを提示しますが、ML-DSA証明書は検証できません(使っている公開サーバーは知られていません)。
- Chromeのtrust anchor IDはルートストア由来で、ブラウザのバージョンとは別に更新されます。ブラウザと一緒に再測定してください。
- iOS 26.0 のキャプチャは、macOS Safari 26.6 と違って X25519MLKEM768 を提示しません。以降のiOSでは提示する可能性があります(iOSは実測していません)。
- Firefoxは実測していません。155 のシグネチャは部分的なもので、最初のリクエストは完全な Firefox 144 のキャプチャと同じくストリーム15で送ります。

**再測定。** `make measure`(macOS)は、インストール済みのChrome・Edge・Safariで tls.peet.ws を開き、同じリクエストヘッダーをチェックアウトからビルドしたプロキシ経由でも送って、両者を比べます。比べるのは、ブラウザのバージョン(`browser/browser.go` と)、JA4、peetprint、HTTP/2フィンガープリント、ヘッダーの順序と値です。違いがあれば終了コード1で終わるので、そのプリセットのレイヤーを更新する合図になります。`BROWSERS=chrome make measure` で対象を選べます。Safariはターミナルからの操作の許可が必要です(macOSが一度だけ確認します)。Firefoxはこの方法では測れません。

**リクエストヘッダー。** HTTP/2では、リクエストが持つヘッダーも、プリセットのブラウザが送る順序で送ります。たとえばSafariは `sec-fetch-dest`、`user-agent`、`accept`、`sec-fetch-site`、`sec-fetch-mode`、`accept-language`、`priority`、`accept-encoding` の順、Chromeは `sec-ch-ua*` 系から、Firefoxは `user-agent` から始まります。行うのは並べ替えだけで、ヘッダーを追加することはありません。`Accept` を送らないクライアントは、そのままです(MCPの `fetch_url` はブラウザのページ読み込み用ヘッダーを送ります)。ブラウザの一覧にないヘッダーは、その後にアルファベット順で続きます。Firefoxは実物と同じく、最初のリクエストをストリーム15で送ります。順序は上の表と同じ実測・キャプチャに基づき(出典は `hdrprofile/hdrprofile.go` に記載)、EdgeはChromeと同じです。`http2.header_order` で上書きできます。`http.header_order` は引き続きHTTP/1.1専用です。

`config.yaml` の `http2:` に書いた項目は、すべてのプリセットでプリセットの値を上書きします。古いバージョンからコピーした `config.yaml` に `settings`・`window_update`・`pseudo_header_order` が残っている場合、それらがChromeの値を固定してしまうので、プリセットに連動させたいときは削除してください。

### User-Agent自動モード(`user_agent: "auto"`)

`user_agent: "auto"` を指定すると、現在の `tls.preset` に対応するUser-Agentが設定されます。TLSフィンガープリントとUAが食い違うことがなくなり、プリセットを切り替える(設定ファイルまたはChrome拡張機能)とUAも一緒に切り替わります。

| `tls.preset` | 送信されるUser-Agent |
|---|---|
| `chrome` | Chrome 158(macOS) |
| `firefox` | Firefox 155(macOS) |
| `safari` | Safari 26.6.2(macOS) |
| `edge` | Edge 158(Windows) |
| `ios` | iPhone / iOS 26.0 Safari |
| `random`, `golang`, `custom` | 変更しない — クライアントのUAをそのまま通す |

`"random"` は、リクエストごとにプリセットのブラウザの同じバージョンからUAを選び、プラットフォームだけを変えます。`chrome` は macOS・Windows・Linux・Android の Chrome 158、`edge` は Windows・macOS の Edge 158、`firefox` は macOS・Windows・Linux の Firefox 155 で、`safari` と `ios` は1つずつです。そのためTLSやHTTP/2のフィンガープリントと矛盾しません。`random`・`golang`・`custom` プリセットでは、すべてのブラウザのUAから選びます。User-Agentを固定文字列で指定した場合はそのまま送りますが、TLSプリセットが模倣するのと別のブラウザやバージョンを名乗っているときは、プロキシが警告をログに出します。

**Client Hints。** プロキシがUser-Agentを設定するとき(`auto`、`random`、固定文字列のいずれでも)、`sec-ch-ua*` リクエストヘッダーもそのUser-Agentに合わせます。プロキシの背後にある実ブラウザが、別のブランド・バージョンと並べて自分の本当の値を送ってしまうのを防ぐためです。ChromeまたはEdgeのUser-Agentでは、クライアントが `sec-ch-ua`、`sec-ch-ua-mobile`、`sec-ch-ua-platform` のいずれかを送っていれば、3つともそのブラウザ・バージョン・プラットフォームが送る値にします(ブランドリストはChromiumと同じくメジャーバージョンから導き、mobileとplatformはUser-Agentから決めます)。高エントロピーのヒント(`sec-ch-ua-full-version-list`、`-platform-version`、`-arch`、`-model` など)は実ブラウザと実マシンを表すため削除します。そのほかのChromium系ブラウザ(Operaなど)では `sec-ch-ua*` を削除します。Firefox、Safari、それ以外では `sec-ch-*` ヘッダーをすべて削除します(これらはClient Hintsを送りません)。ヒントを追加することはないので、何も送らないクライアント(curl)はそのままです。User-Agentを素通しする場合は、クライアント自身のヒントもそのまま通します。Chromium系のUser-Agentでは `sec-ch-prefers-color-scheme` など他の `sec-ch-*` はそのまま通します。JavaScriptの `navigator.userAgentData` は `navigator.userAgent` と同様に変わりません。

> **注意:** `edge` プリセットはChromeと同じClientHelloを送ります(EdgeはChromium系のため)。JA3/JA4の値はChromeと同じです。

### カスタムTLSフィンガープリント(`preset: "custom"`)

組み込みのプリセット(`chrome`、`firefox`、`safari` など)で大半のケースはカバーできます。特定のブラウザバージョンや、これらのプリセットとは異なるフィンガープリントに合わせたい場合は、`preset: "custom"` を設定し `custom_hello` ブロックを指定してください。

**JA3 / JA4と設定フィールドの対応**

| フィンガープリント要素 | 設定フィールド | 備考 |
|---|---|---|
| TLSバージョン範囲 | `versions` | 最小/最大は自動的に算出される |
| 暗号スイートのリストと順序 | `cipher_suites` | GREASEのプレースホルダーとして `0x0a0a` を使用。uTLSが接続ごとにランダム化する |
| 拡張タイプIDと順序 | `extensions` | 順序がJA3のextensions要素を直接左右する。GREASEパターン(`0xXAXA`)に一致する値は接続ごとにランダム化される |
| サポートするグループ(曲線) | `curves` | 送信されるキーシェアも制御する |

> JA3・JA4は一方向ハッシュのため、ハッシュ値から元の仕様を逆算することはできません。対象ブラウザの実際のパラメータは [tls.peet.ws](https://tls.peet.ws) やWiresharkで調べ、それを `custom_hello` に転記してください。

**Chrome 131の例**

```yaml
tls:
  preset: "custom"
  custom_hello:
    cipher_suites:      # 16進ID。0x0a0a = GREASEプレースホルダー(接続ごとにランダム化)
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
    versions:           # アドバタイズするTLSバージョン
      - "1.3"
      - "1.2"
    extensions:         # 拡張タイプIDを順序通りに(JA3のextensions要素を制御)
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

**対応している拡張タイプID**

| ID | 名前 | 備考 |
|---|---|---|
| `0xXAXA`(GREASEパターン全般) | GREASE | 接続ごとにランダム化 |
| `0` | server_name (SNI) | |
| `5` | status_request | OCSPステープリング |
| `10` | supported_groups | `curves` リストを使用 |
| `11` | ec_point_formats | 固定: uncompressed (0) |
| `13` | signature_algorithms | Chrome相当のデフォルト |
| `16` | ALPN | `h2`、`http/1.1` をアドバタイズ |
| `18` | signed_certificate_timestamp | |
| `21` | padding | BoringSSL方式のパディング |
| `23` | extended_master_secret | |
| `27` | compress_certificate | |
| `28` | record_size_limit | 固定: 0x4001 |
| `35` | session_ticket | |
| `43` | supported_versions | `versions` リストを使用 |
| `45` | psk_key_exchange_modes | PSK with DHE |
| `50` | signature_algorithms_cert | Chrome相当のデフォルト |
| `51` | key_share | `curves` に基づくX25519・P256のキーシェア |
| `17513` | application_settings (ALPS) | `h2` をアドバタイズ |
| `17613` | application_settings (ALPS, 新コードポイント) | `h2` をアドバタイズ。Chrome 133以降は`17513`の代わりにこちらを送信 |
| `65037` | encrypted_client_hello (ECH) | GREASE ECHペイロード(BoringSSL方式) |
| `65281` | renegotiation_info | |
| その他 | GenericExtension | 空ペイロードで送信 |

> **実行時の変更:** `preset: "custom"` は `config.yaml` に限定されません。管理API(前述の「管理API」セクションを参照。`POST /api/config` に `custom_hello` オブジェクトを送信)や、Chrome拡張機能のTLS Presetドロップダウンからも、プロキシを再起動せずに実行時に切り替えられます。

### アップストリームプロキシ

デフォルトではプロキシはターゲットに直接接続するため、`X-Forwarded-For` / `True-Client-IP` の偽装(前述)はリクエストが「主張する」内容を変えるだけで、TCP接続の実際の送信元IPは自分のままです。`upstream.enabled: true` を設定すると、ターゲットへの接続をまずSOCKS5またはHTTP CONNECTプロキシ経由にするため、**実際のegress IP**も変わります。これにより、偽装可能なヘッダーを無視して接続元IP自体を見るWAFルールをテストしたり、「フィンガープリントは正常だがIPが悪い」場合と「IPは綺麗だがフィンガープリントが変」な場合を切り分けたりできます。

対応しているのはトンネルを張れるスキーム(`socks5`、`socks5h`、`http`(CONNECT))のみです。どちらも生のTCPトンネルを返し、それをプロキシ自身がuTLSでラップするため、このツールが制御しようとしているClientHelloとHTTP/2フレーミングは一切変更されずにそのまま通過します。`https://`(TLSを終端するタイプ)のアップストリームは**サポートされていません**。TLSを自分で復号・再確立してしまい、uTLSのフィンガープリントが自分のものに置き換わってしまうためです。

```yaml
upstream:
  enabled: false                         # デフォルトはオフ。再起動なしで実行時に切り替え可能
  select: "residential_us"               # プロキシ名 | "rotate" | "random" | ""(先頭のプロキシ)
  dial_timeout_ms: 15000
  suppress_ip_headers_when_active: true  # アップストリーム有効時はXFF/True-Client-IPを送らない — 綺麗なIPが偽装ヘッダーを名乗る矛盾を防ぐ
  proxies:
    - name: residential_us
      url: "socks5://user:pass@gw.provider.com:1080"   # ホスト名はプロキシ側で解決される(SOCKS5h相当の挙動)。ローカルでは解決しない
    - name: datacenter
      url: "http://user:pass@dc.provider.com:8080"
    - name: tor
      url: "socks5://127.0.0.1:9050"                   # 無料で試せる: brew install tor && brew services start tor
```

TLSプリセットと同様に、実行時にもプロキシを切り替えられます。Chrome拡張機能の「Upstream proxy」トグル・ドロップダウンから、または:

```bash
curl -s -X POST http://127.0.0.1:8081/api/config \
  -H "Content-Type: application/json" \
  -d '{"upstream_enabled": true, "upstream_select": "residential_us"}'
```

`GET /api/upstream` とChrome拡張機能のドロップダウンには、常にプロキシの**名前**しか表示されません。URLや認証情報がプロキシプロセスの外に出ることはありません。

**実際に効いているかの確認方法:** アップストリームを有効化する前後で実際のegress IPを確認し(例: `curl --proxy http://127.0.0.1:8080 https://ifconfig.me`)、あわせて[tls.peet.ws](https://tls.peet.ws)でフィンガープリントに影響がないことも確認してください。ネットワーク経路だけが変わっているので、`upstream.enabled` のオン・オフに関わらずJA3/JA4とHTTP/2フィンガープリントは一致するはずです。

> **注意点:** ブラウザは(curlと違って)オリジンごとに接続を保持・再利用します。`select` を切り替えたり `enabled` をトグルしたりした直後に、すでに接続済みのタブをただリロードしただけだと、ブラウザが新しい接続を張らずに既存の接続を再利用してしまうことがあります。その場合、実際に新規接続が発生するまで変更が反映されているように見えません。切り替えが効いていないように見える場合は、新しいシークレットウィンドウで試すか、`chrome://net-internals/#sockets` でソケットプールをフラッシュしてください。

> **接続を受け付けたからといって、そのプロキシを信用しないでください。** SOCKS5/CONNECTのハンドシェイクが成功したからといって、そのプロキシが正直に動いているとは限りません。悪意のあるプロキシは生のバイト列をトンネリングする代わりに、自分自身でTLSを終端し、自分の証明書を返すことができます。そうなると、本来エンドツーエンドで暗号化されているはずの通信を、まるごと読まれる(あるいは改ざんされる)ことになります。自分で用意したのではないプロキシを信頼する前には、必ずこれを確認してください: そのプロキシ経由で `https://tls.peet.ws` にアクセスし、(a)証明書エラーが出ないこと、(b) `upstream.enabled: false` のときと同じJA4になることを確認します。証明書エラーが出たり、JA4が変わっていたりする場合、その「プロキシ」はトンネリングではなく通信を傍受しています — そこには何も流さないでください。

> **Docker:** ホストマシンを指すアップストリームURL(例: ローカルのTorインスタンス `socks5://127.0.0.1:9050`)は、コンテナ内ではそのままでは名前解決できません。ここでの `127.0.0.1` はホストではなくコンテナ自身のループバックだからです。代わりに `socks5://host.docker.internal:9050`(Docker DesktopのMac/Windows)や、コンテナのデフォルトゲートウェイIP(Linux)を使ってください。
