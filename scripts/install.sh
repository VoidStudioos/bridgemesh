#!/usr/bin/env bash
set -euo pipefail

REPO="VoidStudioos/bridgemesh"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/bridgemesh"

if [[ "$(id -u)" -ne 0 ]]; then
  echo "Please run as root (sudo)." >&2
  exit 1
fi

ARCH="$(uname -m)"
case "$ARCH" in
  x86_64|amd64) GOARCH="amd64" ;;
  aarch64|arm64) GOARCH="arm64" ;;
  *) echo "Unsupported architecture: $ARCH" >&2; exit 1 ;;
esac

echo "[1/4] Creating directories..."
mkdir -p "$CONFIG_DIR"

echo "[2/4] Downloading BridgeMesh binary (or building from source if Go is present)..."
if command -v go >/dev/null 2>&1; then
  TMPDIR="$(mktemp -d)"
  git clone --depth 1 "https://github.com/${REPO}.git" "$TMPDIR/bridgemesh"
  (cd "$TMPDIR/bridgemesh" && go build -o "${INSTALL_DIR}/bridgemesh" ./cmd/bridgemesh)
  rm -rf "$TMPDIR"
else
  echo "Install Go 1.24+ or download a prebuilt bridgemesh-linux-${GOARCH} binary from GitHub Releases."
fi

echo "[3/4] Writing systemd service..."
cat >/etc/systemd/system/bridgemesh.service <<EOF
[Unit]
Description=BridgeMesh Tunnel Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/bridgemesh serve -config ${CONFIG_DIR}/config.json -listen :7788
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

echo "[4/4] Enabling and starting bridgemesh..."
systemctl daemon-reload
systemctl enable --now bridgemesh.service
echo "Done! Panel listening on :7788"
