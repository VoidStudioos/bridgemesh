package health

import (
	"fmt"
	"net"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

// Result holds the outcome of probing a single tunnel.
type Result struct {
	TunnelID  string `json:"tunnel_id"`
	Name      string `json:"name"`
	Healthy   bool   `json:"healthy"`
	LatencyMs int64  `json:"latency_ms"`
	Error     string `json:"error,omitempty"`
}

// ProbeTCP performs a fast TCP dial check against the tunnel's control endpoint.
func ProbeTCP(t config.Tunnel, timeout time.Duration) Result {
	res := Result{TunnelID: t.ID, Name: t.Name}
	if t.RemoteAddr == "" || t.ControlPort <= 0 {
		res.Error = "missing remote_addr or control_port"
		return res
	}
	addr := net.JoinHostPort(t.RemoteAddr, fmt.Sprintf("%d", t.ControlPort))
	start := time.Now()
	conn, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		res.Error = err.Error()
		return res
	}
	_ = conn.Close()
	res.Healthy = true
	res.LatencyMs = time.Since(start).Milliseconds()
	return res
}

// SelectBest picks the healthiest, lowest-latency enabled tunnel.
// It preserves currentID unless it is unhealthy or another tunnel is clearly better (1.5x faster).
func SelectBest(tunnels []config.Tunnel, currentID string) (string, bool) {
	var best *config.Tunnel
	var current *config.Tunnel
	for i := range tunnels {
		t := &tunnels[i]
		if !t.Enabled {
			continue
		}
		if t.ID == currentID {
			current = t
		}
		if !t.Healthy {
			continue
		}
		if best == nil ||
			t.LastLatencyMs < best.LastLatencyMs ||
			(t.LastLatencyMs == best.LastLatencyMs && t.Priority < best.Priority) {
			best = t
		}
	}
	if best == nil {
		return currentID, false
	}
	if current != nil && current.Healthy && current.ID != best.ID {
		// Only switch on a clear >=1.5x latency improvement to avoid flapping.
		if float64(current.LastLatencyMs) < float64(best.LastLatencyMs)*1.5 {
			return currentID, false
		}
	}
	return best.ID, best.ID != currentID
}
