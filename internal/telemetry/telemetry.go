package telemetry

import (
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"time"
)

// Snapshot represents live machine telemetry for the top strip.
type Snapshot struct {
	Hostname      string  `json:"hostname"`
	OS            string  `json:"os"`
	Arch          string  `json:"arch"`
	CPUs          int     `json:"cpus"`
	Goroutines    int     `json:"goroutines"`
	MemUsedMB     uint64  `json:"mem_used_mb"`
	MemTotalMB    uint64  `json:"mem_total_mb"`
	ProcessRAMMB  float64 `json:"process_ram_mb"`
	NetRXMbps     float64 `json:"net_rx_mbps"`
	NetTXMbps     float64 `json:"net_tx_mbps"`
	TotalRXGB     float64 `json:"total_rx_gb"`
	TotalTXGB     float64 `json:"total_tx_gb"`
	BBR           bool    `json:"bbr"`
	UptimeSeconds int64   `json:"uptime_seconds"`
}

var (
	startedAt = time.Now()
	netMu     sync.Mutex
	prevRX    uint64
	prevTX    uint64
	prevAt    time.Time
)

// Collect reads live host telemetry without spawning external processes.
func Collect() Snapshot {
	host, _ := os.Hostname()
	var ms runtime.MemStats
	runtime.ReadMemStats(&ms)

	snap := Snapshot{
		Hostname:      host,
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		CPUs:          runtime.NumCPU(),
		Goroutines:    runtime.NumGoroutine(),
		ProcessRAMMB:  float64(ms.Sys) / (1024 * 1024),
		UptimeSeconds: int64(time.Since(startedAt).Seconds()),
	}

	if runtime.GOOS == "linux" {
		snap.MemUsedMB, snap.MemTotalMB = readLinuxMem()
		rx, tx := readLinuxNetBytes()
		snap.TotalRXGB = float64(rx) / (1024 * 1024 * 1024)
		snap.TotalTXGB = float64(tx) / (1024 * 1024 * 1024)

		netMu.Lock()
		now := time.Now()
		if !prevAt.IsZero() && rx >= prevRX && tx >= prevTX {
			dt := now.Sub(prevAt).Seconds()
			if dt > 0.1 {
				snap.NetRXMbps = float64(rx-prevRX) * 8.0 / (dt * 1_000_000)
				snap.NetTXMbps = float64(tx-prevTX) * 8.0 / (dt * 1_000_000)
			}
		}
		prevRX, prevTX, prevAt = rx, tx, now
		netMu.Unlock()

		if cc, err := os.ReadFile("/proc/sys/net/ipv4/tcp_congestion_control"); err == nil {
			snap.BBR = strings.Contains(strings.ToLower(string(cc)), "bbr")
		}
	}
	return snap
}

func readLinuxMem() (usedMB, totalMB uint64) {
	raw, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0
	}
	var totalKB, availKB uint64
	for _, line := range strings.Split(string(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		val, _ := strconv.ParseUint(fields[1], 10, 64)
		switch fields[0] {
		case "MemTotal:":
			totalKB = val
		case "MemAvailable:":
			availKB = val
		}
	}
	if totalKB > 0 {
		totalMB = totalKB / 1024
		if totalKB > availKB {
			usedMB = (totalKB - availKB) / 1024
		}
	}
	return
}

func readLinuxNetBytes() (rx, tx uint64) {
	raw, err := os.ReadFile("/proc/net/dev")
	if err != nil {
		return 0, 0
	}
	for _, line := range strings.Split(string(raw), "\n") {
		idx := strings.IndexByte(line, ':')
		if idx < 0 {
			continue
		}
		iface := strings.TrimSpace(line[:idx])
		if iface == "lo" {
			continue
		}
		fields := strings.Fields(line[idx+1:])
		if len(fields) >= 9 {
			r, _ := strconv.ParseUint(fields[0], 10, 64)
			t, _ := strconv.ParseUint(fields[8], 10, 64)
			rx += r
			tx += t
		}
	}
	return
}
