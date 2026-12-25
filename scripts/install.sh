#!/usr/bin/env bash
set -euo pipefail

REPO="VoidStudioos/void-tunnel"
INSTALL_DIR="/usr/local/bin"
CONFIG_DIR="/etc/void-tunnel"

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

echo "[2/4] Building Void Tunnel (${GOARCH})..."
if command -v go >/dev/null 2>&1; then
  TMPDIR="$(mktemp -d)"
  git clone --depth 1 "https://github.com/${REPO}.git" "$TMPDIR/void-tunnel"
  (cd "$TMPDIR/void-tunnel" && go build -o "${INSTALL_DIR}/void-tunnel" ./cmd/bridgemesh)
  rm -rf "$TMPDIR"
else
  echo "Install Go 1.24+ or download void-tunnel-linux-${GOARCH} from GitHub Releases."
  exit 1
fi

echo "[3/4] Writing systemd service..."
cat >/etc/systemd/system/void-tunnel.service <<EOF
[Unit]
Description=Void Tunnel Control Plane
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=${INSTALL_DIR}/void-tunnel serve -config ${CONFIG_DIR}/config.json -listen :7788
Restart=always
RestartSec=3
LimitNOFILE=1048576

[Install]
WantedBy=multi-user.target
EOF

echo "[4/4] Enabling and starting void-tunnel..."
systemctl daemon-reload
systemctl enable --now void-tunnel.service
echo "Done! Void Tunnel panel listening on :7788"
