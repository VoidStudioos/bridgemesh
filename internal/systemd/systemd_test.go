package systemd

import (
	"strings"
	"testing"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

func TestRenderUnit(t *testing.T) {
	unit := RenderUnit(config.Tunnel{Name: "Main", Driver: "backhaul"}, "/usr/local/bin/backhaul -c /etc/backhaul/main.toml")
	if !strings.Contains(unit, "[Service]") || !strings.Contains(unit, "LimitNOFILE=1048576") {
		t.Fatalf("unexpected unit output: %s", unit)
	}
}

func TestSysctlProfile(t *testing.T) {
	p := SysctlProfile()
	if !strings.Contains(p, "tcp_congestion_control = bbr") {
		t.Fatalf("expected BBR setting in sysctl profile")
	}
}
