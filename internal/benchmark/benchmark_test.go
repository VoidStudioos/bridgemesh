package benchmark

import (
	"testing"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

func TestRunAllOrdersByPriority(t *testing.T) {
	tunnels := []config.Tunnel{
		{ID: "p3", Name: "Third", Driver: "rathole", RemoteAddr: "127.0.0.1", ControlPort: 1, Priority: 3},
		{ID: "p1", Name: "First", Driver: "backhaul", RemoteAddr: "127.0.0.1", ControlPort: 1, Priority: 1},
		{ID: "p2", Name: "Second", Driver: "nodepass", RemoteAddr: "127.0.0.1", ControlPort: 1, Priority: 2},
	}
	res := RunAll(tunnels, 1, 50*time.Millisecond)
	if len(res) != 3 {
		t.Fatalf("expected 3 results, got %d", len(res))
	}
	if res[0].TunnelID != "p1" || res[1].TunnelID != "p2" || res[2].TunnelID != "p3" {
		t.Fatalf("unexpected order: %s, %s, %s", res[0].TunnelID, res[1].TunnelID, res[2].TunnelID)
	}
}
