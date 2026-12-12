# 安装与配置

[← 返回 README](../../README.zh-CN.md) | **安装与配置** · [配置](configuration.md) · [使用方法](usage.md) · [MCP 服务器](mcp.md) · [开发](development.md) · [已知限制](limitations.md)

## 前置条件

- **macOS** 或 **Linux**(amd64 / arm64)
- **Go 1.22+**

### macOS

```bash
brew install go
```

### Linux

发行版自带的 Go 版本通常较旧,建议直接安装官方二进制包:

```bash
# 下载并解压(请将 1.22.5 替换为 https://go.dev/dl/ 上的最新版本)
curl -OL https://go.dev/dl/go1.22.5.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.22.5.linux-amd64.tar.gz

# 添加到 PATH(如需永久生效,请将此行添加到 ~/.bashrc 或 ~/.zshrc)
export PATH=$PATH:/usr/local/go/bin
```

验证:

```bash
go version
# go version go1.22.5 linux/amd64
```

> **ARM64(Raspberry Pi、AWS Graviton 等):** 将下载链接中的 `linux-amd64` 替换为 `linux-arm64`。

### Docker(无需 Go 工具链)

想用一次性环境而不安装 Go?直接跳到 [Docker](#docker) 章节。

## 安装配置

### 1. 克隆并构建

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
make build
```

### 2. 生成 MITM CA 证书

CA 会在首次运行时自动生成。启动一次代理即可创建 `ca.crt` 和 `ca.key`:

```bash
make run
# 2026/04/22 12:00:00 generated CA certificate → ca.crt
# 2026/04/22 12:00:00 listening on 127.0.0.1:8080  preset=chrome
```

使用 `Ctrl-C` 停止。

### 3. 信任 CA 证书

客户端需要信任你的 MITM CA,否则会拒绝代理生成的叶子证书。

**macOS 系统钥匙串**(影响所有应用):
```bash
make trust-ca        # runs: sudo security add-trusted-cert ...
```

**Linux 系统信任库**(影响所有应用;需要 ca-certificates 包):
```bash
# Debian / Ubuntu
sudo cp ca.crt /usr/local/share/ca-certificates/impersonate-proxy.crt
sudo update-ca-certificates

# RHEL / Fedora / Amazon Linux
sudo cp ca.crt /etc/pki/ca-trust/source/anchors/impersonate-proxy.crt
sudo update-ca-trust
```

**仅 curl**(不影响系统全局):
```bash
curl --cacert ca.crt ...
```

**Playwright / Node.js**:
```bash
export NODE_EXTRA_CA_CERTS="$(pwd)/ca.crt"
```

**Firefox**: 设置 → 隐私与安全 → 查看证书 → 证书颁发机构 → 导入 `ca.crt`

## Docker

在容器中运行代理——无需在本地安装 Go/Make。

### 1. 启动代理

> **仅限 Linux:** 容器以非特权用户(`nonroot`,UID 65532)运行,需要对保存 CA 证书/密钥的 `./data` 目录有写权限。如果 `./data` 尚不存在,Docker 会自动创建它并归属 `root`,其他用户没有写权限,导致容器首次启动时无法生成 CA。请提前以正确的属主创建该目录:
> ```bash
> mkdir -p data && sudo chown 65532:65532 data
> ```
> 在 Docker Desktop for Mac/Windows 上不需要此步骤——其绑定挂载层会自动映射属主。

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
docker compose up -d
```

该命令会在本地构建镜像并启动容器。首次运行时会生成 MITM CA,并输出:

```
impersonate-proxy  | generated CA certificate → /data/ca.crt (add to OS trust store to avoid cert errors)
impersonate-proxy  | listening on 0.0.0.0:8080  preset=chrome
```

或者不克隆仓库,直接运行预构建镜像:

```bash
docker run -d --name impersonate-proxy \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
  -v "$(pwd)/config.docker.yaml:/config.yaml:ro" \
  -v "$(pwd)/data:/data" \
  ghcr.io/ytkoka/impersonate-proxy:latest
```

`docker-compose.yml` 仅将两个端口发布到 `127.0.0.1`——与原生安装相同的仅回环暴露范围(管理 API 没有身份验证,因此除非你自行添加访问控制,否则不要将其改为 `0.0.0.0`)。

### 2. 信任 CA 证书

CA 在容器内生成,但通过挂载的卷持久化到主机的 `./data/ca.crt` 和 `./data/ca.key`,因此在容器重启/重建后依然保留。按照上面[原生安装](#3-信任-ca-证书)相同的步骤信任它,只需将 `./ca.crt` 替换为 `./data/ca.crt`:

```bash
# curl
curl --proxy http://127.0.0.1:8080 --cacert ./data/ca.crt https://tls.peet.ws/api/all

# macOS 系统钥匙串
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ./data/ca.crt
```

### 3. 配置

编辑 `config.docker.yaml`(而不是 `config.yaml`——那是原生安装使用的文件),然后重启:

```bash
docker compose restart
```

`config.docker.yaml` 与 `config.yaml` 基本相同,区别在于 `listen`/`mgmt_listen` 为 `0.0.0.0`(这是 Docker 端口发布能够到达进程的必要条件——容器自身的 `127.0.0.1` 无法从主机访问),以及 `ca_cert`/`ca_key` 指向持久化卷 `/data`。所有可用字段参见下方的[配置](configuration.md#配置)。

### Makefile 快捷方式

| 目标 | 说明 |
|--------|-------------|
| `make docker-build` | 通过 `docker compose build` 构建镜像 |
| `make docker-run` | 构建并在后台启动 |
| `make docker-stop` | 停止并删除容器 |

### 停止 / 清理

```bash
docker compose down          # 停止容器
rm -rf data                  # 同时删除持久化的 CA(删除后需要重新信任)
```

## 清理

删除二进制文件和生成的 CA 文件:

```bash
make clean
```

如果你已将 CA 添加到 macOS 系统钥匙串,可以通过**钥匙串访问**(搜索“impersonate-proxy CA”)移除,或执行:

```bash
sudo security delete-certificate -c "impersonate-proxy CA" /Library/Keychains/System.keychain
```
