package watchdog

import (
	"path/filepath"
	"testing"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/config"
)

func TestWatchdogRunOnceAndHistory(t *testing.T) {
	store, err := config.Load(filepath.Join(t.TempDir(), "config.json"))
	if err != nil {
		t.Fatalf("load store: %v", err)
	}
	_ = store.Update(func(c *config.Config) {
		c.Tunnels = append(c.Tunnels, config.Tunnel{
			ID: "t1", Name: "Test", Driver: "backhaul", Enabled: true, RemoteAddr: "127.0.0.1", ControlPort: 1,
		})
	})
	w := New(store, time.Minute, 100*time.Millisecond)
	s := w.RunOnce()
	if len(s.Results) == 0 {
		t.Fatalf("expected at least 1 probe result")
	}
	if len(w.History()) != 1 {
		t.Fatalf("expected history length 1, got %d", len(w.History()))
	}
}
