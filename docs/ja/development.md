# 開発

[← READMEに戻る](../../README.ja.md) | [インストールとセットアップ](setup.md) · [設定](configuration.md) · [使い方](usage.md) · [MCPサーバー](mcp.md) · **開発** · [既知の制限](limitations.md)

## プロジェクト構成

```
impersonate-proxy/
├── main.go                   # エントリーポイント
├── browser/browser.go        # 各プリセットが模倣するブラウザとバージョン、出典
├── config/config.go          # YAML設定の構造体とデフォルト値
├── fp/dialer.go              # uTLSダイアラー — TLSフィンガープリントのプリセット
├── h2fp/conn.go              # HTTP/2フレーマー — SETTINGS / WINDOW_UPDATE / 疑似ヘッダー制御
├── mitm/ca.go                # MITM CA: リーフ証明書の生成・キャッシュ・発行
├── upstream/                 # アップストリームSOCKS5/HTTP-CONNECTプロキシ: マネージャー、ダイアラー、選択ロジック
├── proxy/proxy.go            # プロキシサーバー: CONNECT処理、プロトコル分岐、実行時設定
├── rewrite/headers.go        # HTTPヘッダー書き換え(UA、順序、追加/削除、IP偽装)
├── filter/filter.go          # ホストフィルタ: 偽装する対象ホストの判定
├── mgmt/server.go            # 管理HTTP API(/api/config, /api/upstream)
├── impersonate-mcp/          # オプションのMCPサーバー(独立Goモジュール): 管理APIを操作
├── chrome-extension/
│   ├── manifest.json         # Manifest V3
│   ├── popup.html            # ツールバーポップアップUI
│   ├── popup.css
│   ├── popup.js               # プロキシトグル + アップストリームトグル + 管理APIクライアント
│   ├── icon.svg
│   └── icon16.png, icon48.png, icon128.png  # ツールバー / Web Store用アイコン
├── config.yaml               # デフォルト設定
├── config.docker.yaml        # docker-compose.ymlが使用する設定
├── examples/
│   └── waf-fingerprint-test.js  # Playwrightハーネス: プリセットを切り替えながらWAFの判定結果を記録
├── Dockerfile
├── docker-compose.yml
└── Makefile
```

## Makefileターゲット

| ターゲット | 説明 |
|--------|-------------|
| `make build` | バイナリをコンパイル |
| `make build-mcp` | オプションのMCPサーバーを `impersonate-mcp/impersonate-mcp` にビルド([MCPサーバー](mcp.md#mcpサーバーオプション)参照) |
| `make test-mcp` | MCPサーバーのテストを実行 |
| `make run` | ビルドし、既存プロセスを終了させてから起動 |
| `make trust-ca` | `ca.crt` をmacOSシステムキーチェーンに追加(sudoが必要) |
| `make clean` | バイナリ、`ca.crt`、`ca.key` を削除 |
| `make docker-build` | Dockerイメージをビルド([Docker](setup.md#docker)参照) |
| `make docker-run` | ビルドしてバックグラウンドで起動 |
| `make docker-stop` | コンテナを停止・削除 |
