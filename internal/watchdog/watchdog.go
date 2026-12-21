package watchdog

import (
	"context"
	"sync"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/health"
)

// Sample records a single probe tick for historical tracking.
type Sample struct {
	Timestamp time.Time       `json:"timestamp"`
	ActiveID  string          `json:"active_id"`
	Switched  bool            `json:"switched"`
	Results   []health.Result `json:"results"`
}

// Watchdog runs periodic health checks, updates tunnel status, selects the best
// tunnel when AutoFailover is enabled, and remembers the last healthy tunnel for rollback.
type Watchdog struct {
	store    *config.Store
	interval time.Duration
	timeout  time.Duration
	maxHist  int

	mu             sync.RWMutex
	history        []Sample
	lastHealthyID  string
	lastSwitchTime time.Time
	onSwitch       func(prevID, nextID string)
}

// SetOnSwitch registers a callback invoked whenever AutoFailover switches active tunnels.
func (w *Watchdog) SetOnSwitch(fn func(prevID, nextID string)) {
	w.mu.Lock()
	w.onSwitch = fn
	w.mu.Unlock()
}

// New creates a new Watchdog.
func New(store *config.Store, interval, timeout time.Duration) *Watchdog {
	if interval <= 0 {
		interval = 30 * time.Second
	}
	if timeout <= 0 {
		timeout = 2 * time.Second
	}
	return &Watchdog{
		store:    store,
		interval: interval,
		timeout:  timeout,
		maxHist:  288, // 24h at 5m intervals, or ~2.4h at 30s
	}
}

// Start runs the probe loop until ctx is canceled.
func (w *Watchdog) Start(ctx context.Context) {
	ticker := time.NewTicker(w.interval)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
			w.RunOnce()
		}
	}
}

// RunOnce executes a single probe cycle across all configured tunnels.
func (w *Watchdog) RunOnce() Sample {
	cfg := w.store.Get()
	results := make([]health.Result, 0, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		if !t.Enabled {
			continue
		}
		results = append(results, health.ProbeTCP(t, w.timeout))
	}

	var active string
	var switched bool
	_ = w.store.Update(func(c *config.Config) {
		for _, res := range results {
			for i := range c.Tunnels {
				if c.Tunnels[i].ID == res.TunnelID {
					c.Tunnels[i].Healthy = res.Healthy
					c.Tunnels[i].LastLatencyMs = res.LatencyMs
					c.Tunnels[i].UpdatedAt = time.Now()
				}
			}
		}
		if c.AutoFailover {
			prev := c.ActiveTunnelID
			active, switched = health.SelectBest(c.Tunnels, prev)
			if switched {
				w.mu.Lock()
				w.lastHealthyID = prev
				w.lastSwitchTime = time.Now()
				cb := w.onSwitch
				w.mu.Unlock()
				c.ActiveTunnelID = active
				if cb != nil {
					go cb(prev, active)
				}
			}
		} else {
			active = c.ActiveTunnelID
		}
	})

	s := Sample{
		Timestamp: time.Now(),
		ActiveID:  active,
		Switched:  switched,
		Results:   results,
	}
	w.mu.Lock()
	w.history = append(w.history, s)
	if len(w.history) > w.maxHist {
		w.history = w.history[len(w.history)-w.maxHist:]
	}
	w.mu.Unlock()
	return s
}

// History returns a copy of recent probe samples.
func (w *Watchdog) History() []Sample {
	w.mu.RLock()
	defer w.mu.RUnlock()
	out := make([]Sample, len(w.history))
	copy(out, w.history)
	return out
}

// Rollback restores the previously active tunnel ID if one was recorded.
func (w *Watchdog) Rollback() (string, bool) {
	w.mu.Lock()
	target := w.lastHealthyID
	w.mu.Unlock()
	if target == "" {
		return "", false
	}
	_ = w.store.Update(func(c *config.Config) {
		c.ActiveTunnelID = target
	})
	return target, true
}
