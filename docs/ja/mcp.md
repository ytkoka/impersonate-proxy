# MCPサーバー

[← READMEに戻る](../../README.ja.md) | [インストールとセットアップ](setup.md) · [設定](configuration.md) · [使い方](usage.md) · **MCPサーバー** · [開発](development.md) · [既知の制限](limitations.md)

## MCPサーバー(オプション)

`impersonate-mcp/` は、公式[Go SDK](https://github.com/modelcontextprotocol/go-sdk)で作った stdio 方式の [MCP](https://modelcontextprotocol.io) サーバーです。AIエージェントがプロキシの設定変更と結果確認を行えます。[管理API](configuration.md#管理api)を呼ぶだけのクライアントで、`config` パッケージの型を再利用しています。独立した Go モジュールのため、`make build` ではビルドされず、Docker イメージにも含まれません。

```bash
make build-mcp   # → impersonate-mcp/impersonate-mcp
make test-mcp
```

MCPクライアントに登録します(プロキシを起動しておく必要があります)。Claude Code の場合:

```bash
claude mcp add impersonate -- /path/to/impersonate-proxy/impersonate-mcp/impersonate-mcp --ca-cert /path/to/impersonate-proxy/ca.crt
```

その他のクライアントの JSON 設定では:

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

> **`command` にはディレクトリではなくバイナリを指定します。** 実行ファイルはクローン内の `impersonate-mcp/impersonate-mcp` で、`make build-mcp` の終了時に絶対パスが表示されます。上の例の `/path/to/impersonate-proxy` はクローン先のパスです。

### ツール

| ツール | 説明 |
|---|---|
| `get_config` | 現在の実行時設定(TLSプリセット、`custom_hello`、User-Agent、クライアントIP、アップストリーム状態、ホストフィルタ、`http2_fingerprint`、`browser_profile`、`fetch_allow_hosts`)を返す |
| `set_tls_preset` | TLSプリセット(`chrome`、`firefox`、`safari` など)を切り替える。HTTP/2フィンガープリントも連動して切り替わる |
| `set_custom_hello` | 任意のClientHello(暗号スイート・曲線・バージョン・拡張)を設定し、プリセットを `custom` にする |
| `set_user_agent` | User-Agentを設定する(`""` = そのまま、`"auto"` = プリセットから自動決定) |
| `set_client_ip` | 偽装するクライアントIPを設定する(`""` = 無効) |
| `set_upstream` | アップストリームプロキシの有効/無効、および名前(または `rotate` / `random`)での選択 |
| `verify_fingerprint` | プロキシ経由で `tls.peet.ws/api/all` を取得し、`ja3_hash`・`ja4`・`akamai_fingerprint`・`user_agent`・`ip` を要約する |
| `fetch_url` | 任意の `http(s)` URL をプロキシ経由(現在のTLSプリセット・User-Agent・クライアントIP・アップストリーム・ホストフィルタを反映)で取得し、`status`・`http_version`・`final_url`・`redirects`・`headers`・`body`(テキストのみ。`Set-Cookie` の値は省略)・`body_truncated`・`elapsed_ms` を返す。オプション: `method`・`headers`・`body`・`follow_redirects`(最大10回)・`max_body_bytes`(既定 51200、上限 1048576)。GETとHEADには、指定しない限り、プリセットのブラウザのページ読み込み用ヘッダー(`Accept`、`Accept-Encoding`、`Sec-Fetch-*` など)が付き、圧縮された本文(gzip・deflate・br・zstd)は展開される。失敗は `error` フィールドで返る |

### オプション

| フラグ | 環境変数 | デフォルト | 説明 |
|---|---|---|---|
| `--mgmt-url` | `IMPERSONATE_MGMT_URL` | `http://127.0.0.1:8081` | 管理APIのベースURL |
| `--proxy-url` | `IMPERSONATE_PROXY_URL` | プロキシの `listen` から自動決定 | `verify_fingerprint` と `fetch_url` が使うプロキシ |
| `--ca-cert` | `IMPERSONATE_CA_CERT` | システムの信頼ストア | プロキシの `ca.crt` のパス。`verify_fingerprint` と `fetch_url` がMITM証明書を信頼するために使う |
| `--verify-url` | `IMPERSONATE_VERIFY_URL` | `https://tls.peet.ws/api/all` | フィンガープリントを返すエンドポイント |
| `--read-only` | `IMPERSONATE_READ_ONLY` | `false` | 設定を変更するツール(`set_*`)をすべて隠す。`fetch_url` は残るが、ボディなしの `GET` / `HEAD` / `OPTIONS` に限定される |

### 注意点

- 管理APIには認証がなく、このサーバーはエージェントにプロキシ設定の変更を許可します。`mgmt_listen` はループバックのままにしてください(そうでない場合は警告ログが出ます)。エージェントに観測だけをさせたい場合は `--read-only` を使ってください。
- `verify_fingerprint` は外部サービス(デフォルトは `tls.peet.ws`)へ1回リクエストします。[ホストフィルタ](configuration.md#ホストフィルタ)でそのホストが対象外だと偽装されない結果になり、ツールが `warnings` で知らせます。
- `set_upstream` で操作できるのは `config.yaml` に定義済みのプロキシの切り替えと選択のみです。実行時にプロキシを追加することは管理APIがサポートしていません。
- HTTP/2フィンガープリント(`akamai_fingerprint`)はTLSプリセットに連動し、`get_config` の `http2_fingerprint` で確認できます。`config.yaml` の `http2:` に固定した値は、すべてのプリセットでプリセットの値を上書きします。
- `fetch_url` は必ずプロキシ経由で、現在の設定がすべて反映されます。ターゲットへ直接接続することはありません。ループバック・プライベート・リンクローカル宛て(`127.0.0.0/8`、`10/8`、`172.16/12`、`192.168/16`、`169.254/16`、`::1`、加えて `fc00::/7`、`fe80::/10`、`100.64/10`、`0.0.0.0/8`)は拒否します。ホスト名と、名前解決後のすべてのIPの両方を判定し、リダイレクトの各ホップでも再判定します。`fetch_allow_hosts`(プロキシの `config.yaml` または `-fetch-allow-hosts`)で、記載ホストとそのサブドメインにさらに限定できます。`get_config` で内容を確認できますが、ツールからは変更できません。プロキシの設定を読み取れない場合、`fetch_url` は無制限に取得せず拒否します。制限: 名前解決はMCPサーバーとプロキシで別々に行われるため、2回目の解決で異なる答えを返すDNSリバインディングは、この判定だけでは防げません。
- ログは stderr に出力されます。stdout は MCP プロトコル専用です。
