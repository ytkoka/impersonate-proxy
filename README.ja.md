# impersonate-proxy

**curl・Playwright・任意のHTTPクライアントを、TLS・HTTP/2・ヘッダーのすべての層で本物のChrome・Safari・Firefoxに見せかけ、WAFやボット検知が実際に何を検出するかを確かめるためのプロキシです。**

[![Release](https://img.shields.io/github/v/release/ytkoka/impersonate-proxy?filter=v*)](https://github.com/ytkoka/impersonate-proxy/releases)
[![Docker](https://img.shields.io/badge/ghcr.io-impersonate--proxy-2496ED?logo=docker&logoColor=white)](https://github.com/ytkoka/impersonate-proxy/pkgs/container/impersonate-proxy)
[![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-extension-4285F4?logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)
[![MCP server](https://img.shields.io/badge/MCP-server-000000)](impersonate-mcp/README.md)
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow.svg)](LICENSE)

[English](README.md) | **日本語** | [简体中文](README.zh-CN.md)

```console
$ curl -s https://tls.peet.ws/api/all | jq -r .tls.ja4
t13d497h2_0d8feac7bc37_7395dae3b2f3      # macOSのcurl 8.7: 明らかにブラウザではない

$ curl -s -x http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all | jq -r .tls.ja4
t13d1517h2_8daaf6152771_cb7bf5808d99     # 実ブラウザで計測したChrome 158と同じJA4
```

## 特長

- **コードの変更が不要。** HTTPプロキシを使えるものなら何でも動きます。curl、ブラウザ、Playwright、スキャナー、自作のスクリプトなど。
- **すべての層が一致。** 各プリセットは1つのブラウザバージョンを、TLSのClientHello(JA3 / JA4)、HTTP/2の接続(SETTINGS、WINDOW_UPDATE、疑似ヘッダー順)、ヘッダー順、User-Agent、Client Hintsのすべてで再現します。層ごとの食い違いはボットの最も見つけやすい兆候なので、ずれるとテストが失敗します。
- **推測ではなく計測。** Chrome 158とSafari 26.6は2026-12-05にインストール済みのブラウザで計測しており、`make measure` で再確認できます。
- **実行中に切り替え。** 管理API、Chrome拡張機能、AIエージェント向けのMCPサーバーからフィンガープリントを変更できます。再起動は不要です。
- **カスタムJA3 / JA4。** 暗号スイート、曲線、バージョン、拡張を指定して任意のClientHelloを組み立てられます。
- **送信元IPのテスト。** 上流のSOCKS5 / HTTP CONNECTプロキシ(名前指定、`rotate`、`random`)を経由させたり、`X-Forwarded-For` / `True-Client-IP` を設定したりできます。
- **対象ホストの限定。** ホストフィルタで指定したホストだけを偽装し、それ以外はそのまま通します。

|  | impersonate-proxy | curl-impersonate | curl_cffi / tls-client | mitmproxy |
|---|:-:|:-:|:-:|:-:|
| 使い方 | HTTPプロキシ(クライアントを問わない) | curlのビルド | コードから使うライブラリ | HTTPプロキシ(クライアントを問わない) |
| ブラウザのTLS + HTTP/2フィンガープリント | ✅ | ✅ | ✅ | — |
| クライアントを触らずにブラウザを切り替え | ✅ API / 拡張機能 / MCP | — | — | — |

## クイックスタート

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
make run    # Goが必要: ビルドしてca.crtを生成し、127.0.0.1:8080で待ち受け
```

別のターミナルで、サーバーに届く内容を確認します。

```bash
curl -s -x http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all \
  | jq '{ja4: .tls.ja4, http2: .http2.akamai_fingerprint, ua: .user_agent}'
```

- **Goがない場合**は、代わりに `docker compose up -d` を実行します。CAは `./data/ca.crt` に書き出されます。Linuxでは先にコンテナのユーザー向けに `./data` を作成してください([Docker](docs/ja/setup.md#docker))。
- **ブラウザ**ではCAをシステムの信頼ストアに入れる必要があります。macOSなら `make trust-ca`、LinuxとFirefoxは[CA証明書を信頼する](docs/ja/setup.md#3-ca証明書を信頼する)を参照してください。

## 組み合わせ方

**ブラウザ。** HTTP/HTTPSプロキシを `127.0.0.1:8080` に設定します。[Chrome拡張機能](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)を使うと、ツールバーからプロキシのON/OFF、プリセット、User-Agent、送信元IP、上流プロキシを切り替えられます([詳細](docs/ja/usage.md#chrome拡張機能))。

<img src="image/chrome-extension.png" alt="Chrome拡張機能のポップアップ" width="280">

**Playwright。**

```js
const context = await browser.newContext({ proxy: { server: 'http://127.0.0.1:8080' } });
```

[`examples/waf-fingerprint-test.js`](examples/waf-fingerprint-test.js) はプリセットを順に切り替え、それぞれに対するWAFの許可 / ブロック判定を記録します。

**スクリプトとCI。** 管理APIでフィンガープリントを切り替えます。変更は新しい接続にすぐ反映されます。

```bash
curl -s -X POST http://127.0.0.1:8081/api/config -d '{"tls_preset":"safari"}'
```

**AIエージェント。** [`impersonate-mcp`](docs/ja/mcp.md) はMCPサーバーです。ClaudeなどのMCPクライアントから、プリセットの切り替え、フィンガープリントの確認、プロキシ経由でのページ取得ができます。

## ブラウザプリセット

| プリセット | 再現するブラウザ | JA4 | 出典 |
|---|---|---|---|
| `chrome` | Chrome 158、macOS | `t13d1517h2_8daaf6152771_cb7bf5808d99` | 2026-12-05計測 |
| `edge` | Edge 158、Windows | `chrome` と同じ | Chrome 158から導出 |
| `firefox` | Firefox 155、macOS | `t13d1517h2_8daaf6152771_3cbfd9057e0d` | 公開キャプチャ |
| `safari` | Safari 26.6.2、macOS | `t13d2013h2_a09f3c656075_7f0f34a4126d` | 2026-12-05計測 |
| `ios` | Safari 26.0、iOS | `t13d2015h2_a09f3c656075_c258b721e490` | 公開キャプチャ |
| `custom` | 自分で定義したClientHello | — | [カスタムTLSフィンガープリント](docs/ja/configuration.md#カスタムtlsフィンガープリントpreset-custom) |

`random` と `golang` も使えます。HTTP/2フィンガープリント、リクエストヘッダーの順序、出典の詳細は[ブラウザ別フィンガープリント早見表](docs/ja/configuration.md#ブラウザ別フィンガープリント早見表)にあります。

## 仕組み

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

プロキシはクライアントのTLSを自前のCAで終端し、プリセットのブラウザのClientHello([uTLS](https://github.com/refraction-networking/utls))とHTTP/2フレーミングで対象サーバーへ新たに接続します。その途中でリクエストヘッダーを書き換えます。

## ドキュメント

- [インストールとセットアップ](docs/ja/setup.md): 前提条件、CAの信頼、Docker、クリーンアップ
- [設定](docs/ja/configuration.md): `config.yaml`、管理API、ホストフィルタ、プリセット、User-AgentとClient Hints、カスタムJA3 / JA4、上流プロキシ
- [使い方](docs/ja/usage.md): curl、Chrome拡張機能、Playwright、フィンガープリントの検証
- [MCPサーバー](docs/ja/mcp.md): ツール、オプション、セキュリティ上の注意
- [開発](docs/ja/development.md): プロジェクト構成、Makefileターゲット
- [既知の制限](docs/ja/limitations.md)

## 既知の制限

- クライアントはプロキシのCAを信頼している必要があります(MITMプロキシのため)。
- プロキシが変えるのはネットワークから見える部分で、ブラウザ自体ではありません。JavaScriptによる検知には本物のブラウザが見えます(`navigator.userAgent`、canvasなど)。
- クライアント→プロキシ間はHTTP/1.1で、HTTP/2を使うのはプロキシ→サーバー間だけです。HTTP/3には対応していません。

[すべての制限](docs/ja/limitations.md)を参照してください。

## 法的注意事項

本ツールは **許可されたセキュリティテストのみ** を目的としています。例えば、自分が所有するシステムや、書面による明示的なテスト許可を得ているシステムに対するWAF・ボット検知設定のテストなどです。

許可を得ていないシステムに対して本ツールを使用することは、適用される法律(米国のComputer Fraud and Abuse Act、日本の不正アクセス禁止法、または各法域における同等の法令など)や対象の利用規約に違反する可能性があります。

**作者は誤用による一切の責任を負いません。**

## 謝辞

- [uTLS](https://github.com/refraction-networking/utls) — TLSフィンガープリントのカスタマイズ
- [tls.peet.ws](https://tls.peet.ws) — 例で使用しているフィンガープリント検査API
- [JA4+](https://github.com/FoxIO-LLC/ja4) — フィンガープリント標準の参考資料

## License

[MIT](LICENSE)
