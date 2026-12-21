package discovery

import (
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"strings"
)

// DiscoveredItem describes an existing tunnel, engine binary, or outbound service detected read-only on the host.
type DiscoveredItem struct {
	Kind       string `json:"kind"`        // tunnel-config, running-service, binary, outbound
	Engine     string `json:"engine"`      // backpack, wattun, waterwall, psiroute, xray, backhaul, ...
	Name       string `json:"name"`
	Detail     string `json:"detail"`
	ConfigPath string `json:"config_path,omitempty"`
	Active     bool   `json:"active"`
}

// ScanHost performs a 100% read-only inspection of installed binaries, configs, and active tunnel/outbound services.
func ScanHost() []DiscoveredItem {
	var out []DiscoveredItem

	// 1. Check installed tunnel binaries
	bins := []string{"backpack", "wattun", "backhaul", "rathole", "nodepass", "xray", "gost", "chisel", "psiphon-core"}
	for _, b := range bins {
		if p, err := exec.LookPath(b); err == nil {
			out = append(out, DiscoveredItem{
				Kind: "binary", Engine: b, Name: b, Detail: p, Active: true,
			})
		} else if _, err := os.Stat("/usr/local/bin/" + b); err == nil {
			out = append(out, DiscoveredItem{
				Kind: "binary", Engine: b, Name: b, Detail: "/usr/local/bin/" + b, Active: true,
			})
		}
	}

	if runtime.GOOS != "linux" {
		return out
	}

	// 2. Read-only scan of /etc/backpack/*.toml
	if matches, err := filepath.Glob("/etc/backpack/*.toml"); err == nil {
		for _, m := range matches {
			base := strings.TrimSuffix(filepath.Base(m), ".toml")
			unitActive := isSystemdActive("backpack-" + base + ".service")
			detail := summarizeFilePorts(m)
			out = append(out, DiscoveredItem{
				Kind: "tunnel-config", Engine: "backpack", Name: "BackPack: " + base,
				Detail: detail, ConfigPath: m, Active: unitActive,
			})
		}
	}

	// 3. Read-only scan of /etc/wattun/*.yml
	if matches, err := filepath.Glob("/etc/wattun/*.yml"); err == nil {
		for _, m := range matches {
			base := strings.TrimSuffix(filepath.Base(m), ".yml")
			unitActive := isSystemdActive("wattun-" + base + ".service") || isSystemdActive("wattun.service")
			detail := summarizeFilePorts(m)
			out = append(out, DiscoveredItem{
				Kind: "tunnel-config", Engine: "wattun", Name: "WatTunnel: " + base,
				Detail: detail, ConfigPath: m, Active: unitActive,
			})
		}
	}

	// 4. Detect running services (WaterWall, PsiRoute, Xray, BackPack WebUI, WatTunnel Panel)
	if raw, err := exec.Command("ps", "-eo", "comm,args").Output(); err == nil {
		lines := strings.Split(string(raw), "\n")
		seen := map[string]bool{}
		for _, ln := range lines {
			low := strings.ToLower(ln)
			switch {
			case strings.Contains(low, "waterwall") && !seen["waterwall"]:
				seen["waterwall"] = true
				out = append(out, DiscoveredItem{
					Kind: "running-service", Engine: "waterwall", Name: "WaterWall Core",
					Detail: strings.TrimSpace(ln), Active: true,
				})
			case strings.Contains(low, "psiphon-core") && !seen[ln]:
				seen[ln] = true
				out = append(out, DiscoveredItem{
					Kind: "outbound", Engine: "psiroute", Name: "PsiRoute / Psiphon Outbound",
					Detail: strings.TrimSpace(ln), Active: true,
				})
			}
		}
	}

	return out
}

func isSystemdActive(unit string) bool {
	err := exec.Command("systemctl", "is-active", "--quiet", unit).Run()
	return err == nil
}

func summarizeFilePorts(path string) string {
	data, err := os.ReadFile(path)
	if err != nil {
		return path
	}
	s := string(data)
	var transport, peer string
	portLines := 0
	for _, line := range strings.Split(s, "\n") {
		t := strings.TrimSpace(line)
		if strings.HasPrefix(t, "transport") || strings.HasPrefix(t, "carrier:") {
			transport = t
		} else if strings.HasPrefix(t, "bind_addr") || strings.HasPrefix(t, "remote_addr") || strings.HasPrefix(t, "peer:") {
			peer = t
		} else if strings.HasPrefix(t, "- ") || (strings.HasPrefix(t, "\"") && strings.HasSuffix(t, "\",")) {
			portLines++
		}
	}
	parts := []string{}
	if transport != "" {
		parts = append(parts, transport)
	}
	if peer != "" {
		parts = append(parts, peer)
	}
	if portLines > 0 {
		parts = append(parts, itoa(portLines)+" ports")
	}
	if len(parts) == 0 {
		return filepath.Base(path)
	}
	return strings.Join(parts, " • ")
}

func itoa(n int) string {
	if n == 0 {
		return "0"
	}
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
