package benchmark

import (
	"fmt"
	"net"
	"sort"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

// Result holds latency, jitter, loss, and stability score for a target endpoint.
type Result struct {
	TunnelID       string  `json:"tunnel_id,omitempty"`
	Name           string  `json:"name,omitempty"`
	Driver         string  `json:"driver,omitempty"`
	Target         string  `json:"target"`
	Reachable      bool    `json:"reachable"`
	AvgRTTMs       float64 `json:"avg_rtt_ms"`
	MinRTTMs       float64 `json:"min_rtt_ms"`
	MaxRTTMs       float64 `json:"max_rtt_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	Samples        int     `json:"samples"`
	PacketLoss     float64 `json:"packet_loss_pct"`
	StabilityScore int     `json:"stability_score"` // 0..100
	Error          string  `json:"error,omitempty"`
}

// RunTCP probes a TCP host:port multiple times and computes RTT, jitter, loss, and stability score.
func RunTCP(host string, port, samples int, timeout time.Duration) Result {
	if samples <= 0 {
		samples = 5
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	addr := net.JoinHostPort(host, fmt.Sprintf("%d", port))
	res := Result{Target: addr, Samples: samples}

	var okCount int
	var sum, minRTT, maxRTT float64
	for i := 0; i < samples; i++ {
		start := time.Now()
		conn, err := net.DialTimeout("tcp", addr, timeout)
		if err != nil {
			res.Error = err.Error()
			continue
		}
		_ = conn.Close()
		rtt := float64(time.Since(start).Microseconds()) / 1000.0
		sum += rtt
		if okCount == 0 || rtt < minRTT {
			minRTT = rtt
		}
		if rtt > maxRTT {
			maxRTT = rtt
		}
		okCount++
	}
	res.PacketLoss = float64(samples-okCount) / float64(samples) * 100.0
	if okCount > 0 {
		res.Reachable = true
		res.AvgRTTMs = sum / float64(okCount)
		res.MinRTTMs = minRTT
		res.MaxRTTMs = maxRTT
		res.JitterMs = maxRTT - minRTT
		res.Error = ""
		score := 100.0 - res.PacketLoss*0.8 - res.JitterMs*0.2
		if score < 0 {
			score = 0
		}
		res.StabilityScore = int(score)
	}
	return res
}

// RunAll benchmarks every tunnel sequentially in ascending Priority order.
func RunAll(tunnels []config.Tunnel, samples int, timeout time.Duration) []Result {
	ordered := make([]config.Tunnel, len(tunnels))
	copy(ordered, tunnels)
	sort.SliceStable(ordered, func(i, j int) bool {
		return ordered[i].Priority < ordered[j].Priority
	})
	out := make([]Result, 0, len(ordered))
	for _, t := range ordered {
		r := RunTCP(t.RemoteAddr, t.ControlPort, samples, timeout)
		r.TunnelID = t.ID
		r.Name = t.Name
		r.Driver = t.Driver
		out = append(out, r)
	}
	return out
}
