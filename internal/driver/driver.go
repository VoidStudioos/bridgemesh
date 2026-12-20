package driver

import (
	"fmt"
	"strings"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

// Info describes a supported tunnel driver.
type Info struct {
	ID          string   `json:"id"`
	Name        string   `json:"name"`
	Repo        string   `json:"repo"`
	Transports  []string `json:"transports"`
	Description string   `json:"description"`
}

// Catalog lists all built-in drivers supported by BridgeMesh.
func Catalog() []Info {
	return []Info{
		{
			ID:          "backhaul",
			Name:        "Backhaul",
			Repo:        "https://github.com/Musixal/Backhaul",
			Transports:  []string{"tcpmux", "tcp", "ws", "wss", "wsmux", "wssmux", "udp"},
			Description: "High-speed reverse tunnel with mux_con=2 tuning for lossy Iran⇄EU links.",
		},
		{
			ID:          "rathole",
			Name:        "Rathole",
			Repo:        "https://github.com/rathole-org/rathole",
			Transports:  []string{"tcp", "noise", "tls"},
			Description: "Lightweight Rust reverse proxy with minimal CPU and memory overhead.",
		},
		{
			ID:          "nodepass",
			Name:        "NodePass",
			Repo:        "https://github.com/NodePassProject/nodepass",
			Transports:  []string{"tcp", "tls", "quic"},
			Description: "Zero-dependency TCP/UDP tunnel with built-in connection pooling.",
		},
		{
			ID:          "wattunnel",
			Name:        "WatTunnel",
			Repo:        "https://github.com/JohnWatsoon/WatTunnel",
			Transports:  []string{"tcp", "ws", "grpc", "icmp"},
			Description: "Multi-transport ChaCha20-Poly1305 tunnel with ICMP fallback.",
		},
		{
			ID:          "paqet",
			Name:        "Paqet Tunnel",
			Repo:        "https://github.com/g3ntrix/paqet-tunnel",
			Transports:  []string{"kcp-raw"},
			Description: "Encrypted KCP carried in raw TCP packets (requires raw socket support).",
		},
	}
}

// RenderConfig produces a ready-to-use config snippet for the given tunnel and role.
func RenderConfig(t config.Tunnel, role config.Role) (string, error) {
	switch strings.ToLower(t.Driver) {
	case "backhaul":
		return renderBackhaul(t, role), nil
	case "rathole":
		return renderRathole(t, role), nil
	case "nodepass":
		return renderNodePass(t, role), nil
	case "wattunnel":
		return renderWatTunnel(t, role), nil
	case "paqet":
		return renderPaqet(t, role), nil
	default:
		return "", fmt.Errorf("unsupported driver: %s", t.Driver)
	}
}

func renderBackhaul(t config.Tunnel, role config.Role) string {
	muxCon := t.Extra["mux_con"]
	if muxCon == "" {
		muxCon = "2"
	}
	transport := t.Transport
	if transport == "" {
		transport = "tcpmux"
	}
	if role == config.RoleHub {
		ports := make([]string, 0, len(t.ForwardPorts))
		for _, p := range t.ForwardPorts {
			ports = append(ports, fmt.Sprintf(`"%s"`, p))
		}
		return fmt.Sprintf(`[server]
bind_addr = "0.0.0.0:%d"
transport = "%s"
token = "%s"
mux_con = %s
skip_optz = true
ports = [%s]
`, t.ControlPort, transport, t.Token, muxCon, strings.Join(ports, ", "))
	}
	return fmt.Sprintf(`[client]
remote_addr = "%s:%d"
transport = "%s"
token = "%s"
mux_con = %s
skip_optz = true
connection_pool = 8
retry_interval = 3
`, t.RemoteAddr, t.ControlPort, transport, t.Token, muxCon)
}

func renderRathole(t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		var b strings.Builder
		fmt.Fprintf(&b, "[server]\nbind_addr = \"0.0.0.0:%d\"\ndefault_token = \"%s\"\n", t.ControlPort, t.Token)
		for i, p := range t.ForwardPorts {
			parts := strings.SplitN(p, "=", 2)
			localPort := parts[0]
			fmt.Fprintf(&b, "\n[server.services.svc_%d]\nbind_addr = \"0.0.0.0:%s\"\n", i+1, localPort)
		}
		return b.String()
	}
	var b strings.Builder
	fmt.Fprintf(&b, "[client]\nremote_addr = \"%s:%d\"\ndefault_token = \"%s\"\n", t.RemoteAddr, t.ControlPort, t.Token)
	for i, p := range t.ForwardPorts {
		parts := strings.SplitN(p, "=", 2)
		target := parts[0]
		if len(parts) == 2 {
			target = parts[1]
		}
		fmt.Fprintf(&b, "\n[client.services.svc_%d]\nlocal_addr = \"127.0.0.1:%s\"\n", i+1, target)
	}
	return b.String()
}

func renderNodePass(t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		return fmt.Sprintf("nodepass \"server://0.0.0.0:%d/0.0.0.0:0?token=%s\"\n", t.ControlPort, t.Token)
	}
	return fmt.Sprintf("nodepass \"client://%s:%d/127.0.0.1:443?token=%s\"\n", t.RemoteAddr, t.ControlPort, t.Token)
}

func renderWatTunnel(t config.Tunnel, role config.Role) string {
	transport := t.Transport
	if transport == "" {
		transport = "ws"
	}
	if role == config.RoleHub {
		return fmt.Sprintf("wattunnel server --listen 0.0.0.0:%d --transport %s --key %s\n", t.ControlPort, transport, t.Token)
	}
	return fmt.Sprintf("wattunnel client --remote %s:%d --transport %s --key %s\n", t.RemoteAddr, t.ControlPort, transport, t.Token)
}

func renderPaqet(t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		return fmt.Sprintf("paqet-tunnel server --port %d --key %s\n", t.ControlPort, t.Token)
	}
	return fmt.Sprintf("paqet-tunnel client --remote %s:%d --key %s\n", t.RemoteAddr, t.ControlPort, t.Token)
}
