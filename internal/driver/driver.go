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
	Category    string   `json:"category"` // main, reviewed
	Repo        string   `json:"repo"`
	Transports  []string `json:"transports"`
	Description string   `json:"description"`
}

// Catalog lists all built-in drivers supported by BridgeMesh, including the
// full set of Iran⇄Foreign tunnels and tools selected for this project.
func Catalog() []Info {
	return []Info{
		{
			ID:          "backhaul",
			Name:        "Backhaul",
			Category:    "main",
			Repo:        "https://github.com/Musixal/Backhaul",
			Transports:  []string{"tcpmux", "tcp", "ws", "wss", "wsmux", "wssmux", "udp"},
			Description: "High-speed reverse tunnel with mux_con=2 tuning for lossy Iran⇄EU links.",
		},
		{
			ID:          "wattunnel",
			Name:        "WatTunnel",
			Category:    "main",
			Repo:        "https://github.com/JohnWatsoon/WatTunnel",
			Transports:  []string{"tcp", "ws", "grpc", "icmp"},
			Description: "Multi-transport ChaCha20-Poly1305 tunnel with ICMP fallback.",
		},
		{
			ID:          "backpack",
			Name:        "BackPack",
			Category:    "main",
			Repo:        "https://github.com/AminMGMT/BackPack",
			Transports:  []string{"tcp", "tcpmux", "stealth", "udp", "quic", "wss", "icmp"},
			Description: "Multi-transport reverse tunnel engine for restricted links.",
		},
		{
			ID:          "eck",
			Name:        "ECK-Tunnel",
			Category:    "main",
			Repo:        "https://github.com/Tili1420/ECK-Tunnel",
			Transports:  []string{"tcp", "kcp", "ws"},
			Description: "Encrypted tunnel optimized for Iran⇄Foreign bridging.",
		},
		{
			ID:          "nodepass",
			Name:        "NodePass",
			Category:    "main",
			Repo:        "https://github.com/NodePassProject/nodepass",
			Transports:  []string{"tcp", "tls", "quic"},
			Description: "Zero-dependency TCP/UDP tunnel with built-in connection pooling.",
		},
		{
			ID:          "rathole",
			Name:        "Rathole",
			Category:    "main",
			Repo:        "https://github.com/rathole-org/rathole",
			Transports:  []string{"tcp", "noise", "tls"},
			Description: "Lightweight Rust reverse proxy with minimal CPU and memory overhead.",
		},
		{
			ID:          "waterwall",
			Name:        "WaterWall",
			Category:    "main",
			Repo:        "https://github.com/radkesvat/WaterWall",
			Transports:  []string{"tcp", "reality", "ws", "udp"},
			Description: "Composable DPI-resistant tunneling framework.",
		},
		{
			ID:          "chisel",
			Name:        "Chisel",
			Category:    "main",
			Repo:        "https://github.com/Azumi67/Chisel_multipleServers",
			Transports:  []string{"ws", "wss"},
			Description: "TCP/UDP tunnel transported over HTTP/WebSocket secured via SSH.",
		},
		{
			ID:          "paqet",
			Name:        "Paqet Tunnel",
			Category:    "reviewed",
			Repo:        "https://github.com/g3ntrix/paqet-tunnel",
			Transports:  []string{"kcp-raw"},
			Description: "Encrypted KCP carried in raw TCP packets (requires raw socket support).",
		},
		{
			ID:          "picotun",
			Name:        "PicoTun",
			Category:    "reviewed",
			Repo:        "https://github.com/amir6dev/PicoTun",
			Transports:  []string{"ws", "wss"},
			Description: "Reverse-tunnel multiplexer with browser-like WebSocket framing.",
		},
		{
			ID:          "gost",
			Name:        "GOST",
			Category:    "reviewed",
			Repo:        "https://github.com/go-gost/gost",
			Transports:  []string{"tcp", "tls", "ws", "wss", "grpc", "quic", "relay"},
			Description: "GO Simple Tunnel with flexible forwarding and chaining.",
		},
		{
			ID:          "mqvpn",
			Name:        "mqvpn",
			Category:    "reviewed",
			Repo:        "https://github.com/mp0rta/mqvpn",
			Transports:  []string{"quic"},
			Description: "Multipath QUIC VPN tunnel.",
		},
		{
			ID:          "udpspeeder",
			Name:        "UDPspeeder",
			Category:    "reviewed",
			Repo:        "https://github.com/wangyu-/UDPspeeder",
			Transports:  []string{"udp-fec"},
			Description: "FEC tunnel that improves latency and loss resilience for UDP.",
		},
		{
			ID:          "tinyfecvpn",
			Name:        "tinyfecvpn",
			Category:    "reviewed",
			Repo:        "https://github.com/wangyu-/tinyfecvpn",
			Transports:  []string{"udp-fec"},
			Description: "Lightweight VPN with built-in Forward Error Correction.",
		},
		{
			ID:          "udplex",
			Name:        "UDPlex",
			Category:    "reviewed",
			Repo:        "https://github.com/tao08141/UDPlex",
			Transports:  []string{"udp"},
			Description: "High-throughput UDP forwarder and load-balancer.",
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
	case "backpack":
		return renderGenericCLI("backpack", t, role), nil
	case "eck":
		return renderGenericCLI("eck-tunnel", t, role), nil
	case "waterwall":
		return renderWaterWall(t, role), nil
	case "chisel":
		return renderChisel(t, role), nil
	case "picotun":
		return renderGenericCLI("picotun", t, role), nil
	case "gost":
		return renderGost(t, role), nil
	case "mqvpn":
		return renderGenericCLI("mqvpn", t, role), nil
	case "udpspeeder":
		return renderGenericCLI("speederv2", t, role), nil
	case "tinyfecvpn":
		return renderGenericCLI("tinyfecvpn", t, role), nil
	case "udplex":
		return renderGenericCLI("udplex", t, role), nil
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

func renderWaterWall(t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		return fmt.Sprintf(`{
  "name": "bridgemesh-%s-hub",
  "mode": "server",
  "listen": "0.0.0.0:%d",
  "transport": "%s"
}
`, t.ID, t.ControlPort, t.Transport)
	}
	return fmt.Sprintf(`{
  "name": "bridgemesh-%s-spoke",
  "mode": "client",
  "remote": "%s:%d",
  "transport": "%s"
}
`, t.ID, t.RemoteAddr, t.ControlPort, t.Transport)
}

func renderChisel(t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		return fmt.Sprintf("chisel server --port %d --reverse --auth user:%s\n", t.ControlPort, t.Token)
	}
	return fmt.Sprintf("chisel client --auth user:%s http://%s:%d R:443:127.0.0.1:443\n", t.Token, t.RemoteAddr, t.ControlPort)
}

func renderGost(t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		return fmt.Sprintf("gost -L relay+tls://:%d?auth=%s\n", t.ControlPort, t.Token)
	}
	return fmt.Sprintf("gost -L tcp://:443 -F relay+tls://%s:%d?auth=%s\n", t.RemoteAddr, t.ControlPort, t.Token)
}

func renderGenericCLI(bin string, t config.Tunnel, role config.Role) string {
	if role == config.RoleHub {
		return fmt.Sprintf("%s -s -l 0.0.0.0:%d -k %s\n", bin, t.ControlPort, t.Token)
	}
	return fmt.Sprintf("%s -c -r %s:%d -k %s\n", bin, t.RemoteAddr, t.ControlPort, t.Token)
}
