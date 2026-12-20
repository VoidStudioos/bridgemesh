package benchmark

import (
	"fmt"
	"net"
	"time"
)

// Result holds latency and connection throughput metadata for a target endpoint.
type Result struct {
	Target     string  `json:"target"`
	Reachable  bool    `json:"reachable"`
	AvgRTTMs   float64 `json:"avg_rtt_ms"`
	MinRTTMs   float64 `json:"min_rtt_ms"`
	MaxRTTMs   float64 `json:"max_rtt_ms"`
	Samples    int     `json:"samples"`
	PacketLoss float64 `json:"packet_loss_pct"`
	Error      string  `json:"error,omitempty"`
}

// RunTCP probes a TCP host:port multiple times and computes min/avg/max RTT and loss.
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
	if okCount > 0 {
		res.Reachable = true
		res.AvgRTTMs = sum / float64(okCount)
		res.MinRTTMs = minRTT
		res.MaxRTTMs = maxRTT
		res.Error = ""
	}
	res.PacketLoss = float64(samples-okCount) / float64(samples) * 100.0
	return res
}
