package systemd

import (
	"fmt"
	"strings"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

// RenderUnit generates a hardened systemd unit file for a tunnel instance.
func RenderUnit(t config.Tunnel, execCmd string) string {
	desc := strings.ReplaceAll(t.Name, "\n", " ")
	return fmt.Sprintf(`[Unit]
Description=BridgeMesh Tunnel - %s (%s)
After=network-online.target
Wants=network-online.target

[Service]
Type=simple
ExecStart=%s
Restart=always
RestartSec=3
LimitNOFILE=1048576
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
`, desc, t.Driver, execCmd)
}

// SysctlProfile returns recommended Linux kernel tuning for Iran⇄Foreign tunnels (BBR + socket buffers).
func SysctlProfile() string {
	return `# BridgeMesh kernel tuning profile
net.core.default_qdisc = fq
net.ipv4.tcp_congestion_control = bbr
net.core.rmem_max = 16777216
net.core.wmem_max = 16777216
net.ipv4.tcp_rmem = 4096 87380 16777216
net.ipv4.tcp_wmem = 4096 65536 16777216
net.ipv4.tcp_fastopen = 3
net.ipv4.ip_forward = 1
net.ipv4.tcp_mtu_probing = 1
`
}
