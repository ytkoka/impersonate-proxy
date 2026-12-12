# 使い方

[← READMEに戻る](../../README.ja.md) | [インストールとセットアップ](setup.md) · [設定](configuration.md) · **使い方** · [MCPサーバー](mcp.md) · [開発](development.md) · [既知の制限](limitations.md)

### プロキシを起動する

```bash
make run
# ポート8080で動いている既存プロセスを終了し、再ビルドして起動する
```

フィンガープリントのプロファイルを切り替えるには、`config.yaml` を編集して `make run` を再実行してください。

### curl

```bash
# CAをシステム全体で信頼させている場合(make trust-ca 実行後):
curl --proxy http://127.0.0.1:8080 https://tls.peet.ws/api/all

# システムに信頼させていない場合 — CAを明示的に指定:
curl --proxy http://127.0.0.1:8080 --cacert ca.crt https://tls.peet.ws/api/all
```

### Chrome拡張機能

`chrome-extension/` ディレクトリには、ブラウザのツールバーからプロキシを操作するManifest V3拡張機能が入っています。

<img src="../assets/chrome-extension-demo.gif" alt="Chrome拡張機能: プロキシをONにし、TLSプリセットをSafariに切り替え、User-AgentをRANDOMにして適用する" width="320">

**インストール:**

**方法A — Chrome Web Store(推奨):** [![Chrome Web Store](https://img.shields.io/badge/Chrome_Web_Store-4285F4?style=for-the-badge&logo=googlechrome&logoColor=white)](https://chromewebstore.google.com/detail/maodbpimhodidbmbiknomgjfhaondncn)

**方法B — パッケージ化されていない拡張機能を読み込む(開発用、または未リリースの変更を試す場合):**

1. Chromeで `chrome://extensions` を開く
2. **デベロッパーモード**を有効化(右上のトグル)
3. **パッケージ化されていない拡張機能を読み込む**をクリックし、`chrome-extension/` フォルダを選択

**操作項目:**

| 操作項目 | 内容 |
|---|---|
| プロキシトグル | Chromeのプロキシ設定を有効/無効化(`:8080` 経由でトラフィックをルーティング) |
| TLS Preset | uTLSのフィンガープリントプリセットを切り替え(chrome / firefox / safari / edge / ios / random / golang / **custom**) |
| Cipher Suites / Curves / TLS Versions / Extensions | **Custom (JA3/JA4)** 選択時に表示 — `config.yaml` の `custom_hello` と同じフィールドで、YAMLを編集したりプロキシを再起動したりせずに任意のJA3/JA4フィンガープリントを指定できる |
| Client IP | 全リクエストに `X-Forwarded-For` と `True-Client-IP` を設定 |
| User-Agent | HTTPの `User-Agent` ヘッダーを上書き。**Auto** は選択中のTLSプリセットに追従(「User-Agent自動モード」参照)、**Random** はリクエストごとにプリセットのブラウザのUAからランダム選択。AutoとRandomは同時に選べません |
| Upstream proxy | アップストリームのSOCKS5/HTTP-CONNECTプロキシ経由のルーティングを有効化し、使用するプロキシ(または `rotate`/`random`)を選択する — [アップストリームプロキシ](configuration.md#アップストリームプロキシ)を参照 |
| Applyボタン | 新しい設定を管理APIにPOSTする。即座に反映される |
| APIフィールド | 管理APIのアドレス(デフォルト `http://127.0.0.1:8081`) |

> **User-Agentの適用範囲:** この拡張機能が変更するのはHTTPの `User-Agent` **ヘッダー**のみです。JavaScriptの `navigator.userAgent` はChrome自体が制御しており、影響を受けません。両方を同時に偽装するには、プロキシ設定と併せてChromeを `--user-agent="..."` オプション付きで起動してください。

### Playwright(Node.js)

```js
const { chromium } = require('playwright');

const browser = await chromium.launch();
const context = await browser.newContext({
  proxy: { server: 'http://127.0.0.1:8080' },
});
// CAがシステムキーチェーンに入っていない場合は、起動前に設定:
// NODE_EXTRA_CA_CERTS=./ca.crt node script.js
const page = await context.newPage();
await page.goto('https://tls.peet.ws/api/all');
```

管理APIでプリセットを切り替えながら、WAFの許可/ブロック判定を記録していくような、より実践的な例は[`examples/waf-fingerprint-test.js`](../../examples/waf-fingerprint-test.js)を参照してください。

### Playwright(Python)

```python
from playwright.sync_api import sync_playwright

with sync_playwright() as p:
    browser = p.chromium.launch()
    context = browser.new_context(proxy={"server": "http://127.0.0.1:8080"})
    page = context.new_page()
    page.goto("https://tls.peet.ws/api/all")
```

CAがシステム全体で信頼されていない場合は、`NODE_EXTRA_CA_CERTS`(Node)または `REQUESTS_CA_BUNDLE`(Python)を設定してください。

## フィンガープリントの検証

[tls.peet.ws](https://tls.peet.ws) は受け取ったリクエストのフィンガープリントを詳細に返してくれます。`jq` やPythonに通すと見やすくなります:

```bash
curl -s --proxy http://127.0.0.1:8080 --cacert ca.crt \
  https://tls.peet.ws/api/all | python3 -m json.tool
```

確認すべき主なフィールド:

| フィールド | 説明 |
|-------|-------------|
| `tls.ja3_hash` | JA3フィンガープリントハッシュ |
| `tls.ja4` | JA4フィンガープリント文字列 |
| `http2.akamai_fingerprint` | HTTP/2フィンガープリント文字列(SETTINGS + WINDOW_UPDATE + 疑似ヘッダー順)— フィールド名はtls.peet.ws側のAPI仕様による |
| `http1.headers` | サーバーが受信したヘッダー名の順序 |
| `user_agent` | サーバー側から見えるUser-Agent |
| `ip` | サーバー側から見える送信元IP — `X-Forwarded-For` / `True-Client-IP` の偽装をここで確認 |
