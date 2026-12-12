# インストールとセットアップ

[← READMEに戻る](../../README.ja.md) | **インストールとセットアップ** · [設定](configuration.md) · [使い方](usage.md) · [MCPサーバー](mcp.md) · [開発](development.md) · [既知の制限](limitations.md)

## 前提条件

- **macOS** または **Linux**(amd64 / arm64)
- **Go 1.22+**

### macOS

```bash
brew install go
```

### Linux

ディストリビューション同梱のGoは古いことが多いため、公式バイナリを直接インストールしてください:

```bash
# ダウンロードして展開(1.22.5は https://go.dev/dl/ の最新版に置き換えてください)
curl -OL https://go.dev/dl/go1.22.5.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.22.5.linux-amd64.tar.gz

# PATHに追加(恒久化するには ~/.bashrc または ~/.zshrc にこの行を追記)
export PATH=$PATH:/usr/local/go/bin
```

確認:

```bash
go version
# go version go1.22.5 linux/amd64
```

> **ARM64(Raspberry Pi、AWS Gravitonなど):** ダウンロードURL内の `linux-amd64` を `linux-arm64` に置き換えてください。

### Docker(Goツールチェーン不要)

Goをインストールせず使い捨て環境で試したい場合は、[Docker](#docker)セクションへ直接進んでください。

## セットアップ

### 1. クローンとビルド

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
make build
```

### 2. MITM CA証明書の生成

CAは初回起動時に自動生成されます。一度プロキシを起動して `ca.crt` と `ca.key` を作成してください:

```bash
make run
# 2026/04/22 12:00:00 generated CA certificate → ca.crt
# 2026/04/22 12:00:00 listening on 127.0.0.1:8080  preset=chrome
```

`Ctrl-C` で停止します。

### 3. CA証明書を信頼する

プロキシが生成するリーフ証明書をクライアントが拒否しないよう、MITM CAを信頼させる必要があります。

**macOSシステムキーチェーン**(全アプリに影響):
```bash
make trust-ca        # runs: sudo security add-trusted-cert ...
```

**Linuxシステムのトラストストア**(全アプリに影響。ca-certificatesパッケージが必要):
```bash
# Debian / Ubuntu
sudo cp ca.crt /usr/local/share/ca-certificates/impersonate-proxy.crt
sudo update-ca-certificates

# RHEL / Fedora / Amazon Linux
sudo cp ca.crt /etc/pki/ca-trust/source/anchors/impersonate-proxy.crt
sudo update-ca-trust
```

**curlのみ**(システム全体には影響しない):
```bash
curl --cacert ca.crt ...
```

**Playwright / Node.js**:
```bash
export NODE_EXTRA_CA_CERTS="$(pwd)/ca.crt"
```

**Firefox**: 設定 → プライバシーとセキュリティ → 証明書を表示 → 認証局 → `ca.crt` をインポート

## Docker

コンテナ内でプロキシを実行できます。ローカルにGo/Makeをインストールする必要はありません。

### 1. プロキシを起動する

> **Linux環境限定の注意:** コンテナは非特権ユーザー(`nonroot`、UID 65532)で動作し、CA証明書/鍵を保存する `./data` ディレクトリへの書き込み権限が必要です。`./data` が存在しない状態で初回起動すると、Dockerが自動作成するディレクトリの所有者は `root` になり他ユーザーからは書き込めないため、CA証明書の生成に失敗します。事前に正しい所有者で作成しておいてください:
> ```bash
> mkdir -p data && sudo chown 65532:65532 data
> ```
> Docker Desktop for Mac/Windowsでは、バインドマウント層が所有権を自動的にマッピングするため不要です。

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
docker compose up -d
```

イメージをローカルでビルドしてコンテナを起動します。初回起動時にMITM CAが生成され、以下のように出力されます:

```
impersonate-proxy  | generated CA certificate → /data/ca.crt (add to OS trust store to avoid cert errors)
impersonate-proxy  | listening on 0.0.0.0:8080  preset=chrome
```

クローンせずビルド済みイメージを直接使う場合:

```bash
docker run -d --name impersonate-proxy \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
  -v "$(pwd)/config.docker.yaml:/config.yaml:ro" \
  -v "$(pwd)/data:/data" \
  ghcr.io/ytkoka/impersonate-proxy:latest
```

`docker-compose.yml` は両ポートとも `127.0.0.1` にのみ公開します — ネイティブインストール時と同じループバック限定の露出範囲です(管理APIは無認証のため、独自のアクセス制御を追加しない限り `0.0.0.0` には変更しないでください)。

### 2. CA証明書を信頼する

CAはコンテナ内で生成されますが、ボリュームマウント経由でホストの `./data/ca.crt` と `./data/ca.key` に永続化されるため、コンテナの再起動・再作成をまたいで保持されます。上記の[ネイティブセットアップ](#3-ca証明書を信頼する)と同じ手順で、`./ca.crt` の代わりに `./data/ca.crt` を指定してください:

```bash
# curl
curl --proxy http://127.0.0.1:8080 --cacert ./data/ca.crt https://tls.peet.ws/api/all

# macOSシステムキーチェーン
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ./data/ca.crt
```

### 3. 設定する

`config.yaml` ではなく `config.docker.yaml`(Docker用)を編集し、再起動してください:

```bash
docker compose restart
```

`config.docker.yaml` は `config.yaml` とほぼ同一ですが、`listen`/`mgmt_listen` が `0.0.0.0` になっている点(Dockerのポート公開がプロセスに到達するために必須 — コンテナ自身の `127.0.0.1` はホストから到達できないため)と、`ca_cert`/`ca_key` が永続化ボリュームの `/data` 配下を指している点が異なります。指定可能な全項目は下記の[設定](configuration.md#設定)を参照してください。

### Makefileショートカット

| ターゲット | 説明 |
|--------|-------------|
| `make docker-build` | `docker compose build` でイメージをビルド |
| `make docker-run` | ビルドしてバックグラウンドで起動 |
| `make docker-stop` | コンテナを停止・削除 |

### 停止・クリーンアップ

```bash
docker compose down          # コンテナを停止
rm -rf data                  # 永続化したCAも削除する場合(削除後は再度信頼設定が必要)
```

## クリーンアップ

バイナリと生成されたCAファイルを削除します:

```bash
make clean
```

CAをmacOSシステムキーチェーンに追加していた場合は、**キーチェーンアクセス**(「impersonate-proxy CA」で検索)から削除するか、以下を実行してください:

```bash
sudo security delete-certificate -c "impersonate-proxy CA" /Library/Keychains/System.keychain
```
