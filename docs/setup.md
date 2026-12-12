# Installation and setup

[← Back to README](../README.md) | **Installation and setup** · [Configuration](configuration.md) · [Usage](usage.md) · [MCP server](mcp.md) · [Development](development.md) · [Limitations](limitations.md)

## Prerequisites

- **macOS** or **Linux** (amd64 / arm64)
- **Go 1.22+**

### macOS

```bash
brew install go
```

### Linux

The distro-packaged Go is often outdated. Install the official binary directly:

```bash
# Download and extract (replace 1.22.5 with the latest from https://go.dev/dl/)
curl -OL https://go.dev/dl/go1.22.5.linux-amd64.tar.gz
sudo rm -rf /usr/local/go
sudo tar -C /usr/local -xzf go1.22.5.linux-amd64.tar.gz

# Add to PATH (add this line to ~/.bashrc or ~/.zshrc to make it permanent)
export PATH=$PATH:/usr/local/go/bin
```

Verify:

```bash
go version
# go version go1.22.5 linux/amd64
```

> **ARM64 (Raspberry Pi, AWS Graviton, etc.):** replace `linux-amd64` with `linux-arm64` in the download URL.

### Docker (no Go toolchain needed)

Prefer a disposable environment instead of installing Go? Skip straight to [Docker](#docker).

## Setup

### 1. Clone and build

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
make build
```

### 2. Generate the MITM CA certificate

The CA is generated automatically on first run. Start the proxy once to create `ca.crt` and `ca.key`:

```bash
make run
# 2026/04/22 12:00:00 generated CA certificate → ca.crt
# 2026/04/22 12:00:00 listening on 127.0.0.1:8080  preset=chrome
```

Stop it with `Ctrl-C`.

### 3. Trust the CA certificate

Clients need to trust your MITM CA so they don't reject the proxy-generated leaf certificates.

**macOS system keychain** (affects all apps):
```bash
make trust-ca        # runs: sudo security add-trusted-cert ...
```

**Linux system trust** (affects all apps; requires ca-certificates package):
```bash
# Debian / Ubuntu
sudo cp ca.crt /usr/local/share/ca-certificates/impersonate-proxy.crt
sudo update-ca-certificates

# RHEL / Fedora / Amazon Linux
sudo cp ca.crt /etc/pki/ca-trust/source/anchors/impersonate-proxy.crt
sudo update-ca-trust
```

**curl only** (no system-wide change):
```bash
curl --cacert ca.crt ...
```

**Playwright / Node.js**:
```bash
export NODE_EXTRA_CA_CERTS="$(pwd)/ca.crt"
```

**Firefox**: Preferences → Privacy & Security → View Certificates → Authorities → Import `ca.crt`

## Docker

Run the proxy in a container — no local Go/Make install required.

### 1. Start the proxy

> **Linux only:** the container runs as an unprivileged user (`nonroot`, UID 65532) and needs write access to the `./data` directory that holds the CA cert/key. If `./data` doesn't exist yet, Docker auto-creates it owned by `root` with no write access for other users, so the container will fail to generate the CA on first run. Create it with the right owner beforehand:
> ```bash
> mkdir -p data && sudo chown 65532:65532 data
> ```
> Not needed on Docker Desktop for Mac/Windows — its bind-mount layer maps ownership automatically.

```bash
git clone https://github.com/ytkoka/impersonate-proxy.git
cd impersonate-proxy
docker compose up -d
```

This builds the image locally and starts the container. On first run it generates the MITM CA and prints:

```
impersonate-proxy  | generated CA certificate → /data/ca.crt (add to OS trust store to avoid cert errors)
impersonate-proxy  | listening on 0.0.0.0:8080  preset=chrome
```

Or, to run the prebuilt image directly without cloning:

```bash
docker run -d --name impersonate-proxy \
  -p 127.0.0.1:8080:8080 -p 127.0.0.1:8081:8081 \
  -v "$(pwd)/config.docker.yaml:/config.yaml:ro" \
  -v "$(pwd)/data:/data" \
  ghcr.io/ytkoka/impersonate-proxy:latest
```

`docker-compose.yml` publishes both ports to `127.0.0.1` only — same loopback-only exposure as a native install (the management API has no authentication, so don't change this to `0.0.0.0` without adding your own access control).

### 2. Trust the CA certificate

The CA is generated inside the container but persisted to `./data/ca.crt` and `./data/ca.key` on the host via the bind-mounted volume, so it survives container restarts/rebuilds. Trust it exactly as in the [native setup](#3-trust-the-ca-certificate) above, just pointing at `./data/ca.crt` instead of `./ca.crt`:

```bash
# curl
curl --proxy http://127.0.0.1:8080 --cacert ./data/ca.crt https://tls.peet.ws/api/all

# macOS system keychain
sudo security add-trusted-cert -d -r trustRoot -k /Library/Keychains/System.keychain ./data/ca.crt
```

### 3. Configure

Edit `config.docker.yaml` (not `config.yaml` — that file is for the native install) and restart:

```bash
docker compose restart
```

`config.docker.yaml` is identical to `config.yaml` except `listen`/`mgmt_listen` are `0.0.0.0` (required for Docker's port publishing to reach the process at all — the container's own `127.0.0.1` is unreachable from the host) and `ca_cert`/`ca_key` point at `/data`, the persisted volume. See [Configuration](configuration.md#configuration) below for all available fields.

### Makefile shortcuts

| Target | Description |
|--------|-------------|
| `make docker-build` | Build the image via `docker compose build` |
| `make docker-run` | Build and start in the background |
| `make docker-stop` | Stop and remove the container |

### Stop / clean up

```bash
docker compose down          # stop the container
rm -rf data                  # also remove the persisted CA (re-trust required after)
```

## Cleanup

Remove the binary and generated CA files:

```bash
make clean
```

If you added the CA to the macOS system keychain, remove it through **Keychain Access** (search for "impersonate-proxy CA") or:

```bash
sudo security delete-certificate -c "impersonate-proxy CA" /Library/Keychains/System.keychain
```
