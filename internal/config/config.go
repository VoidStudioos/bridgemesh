package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Role defines whether this node acts as the Iran hub or a foreign spoke.
type Role string

const (
	RoleHub   Role = "hub"
	RoleSpoke Role = "spoke"
)

// Tunnel represents a configured tunnel instance managed by a driver.
type Tunnel struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	Driver        string            `json:"driver"` // backhaul, rathole, nodepass, wattunnel, paqet
	Transport     string            `json:"transport"`
	Enabled       bool              `json:"enabled"`
	Priority      int               `json:"priority"`
	RemoteAddr    string            `json:"remote_addr"`
	ControlPort   int               `json:"control_port"`
	ForwardPorts  []string          `json:"forward_ports"`
	Token         string            `json:"token"`
	Extra         map[string]string `json:"extra,omitempty"`
	LastLatencyMs int64             `json:"last_latency_ms"`
	Healthy       bool              `json:"healthy"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// OutboundProfile represents an outbound / multi-region proxy profile on the foreign node.
type OutboundProfile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // psiroute, regionhop, vps-psiphon, direct
	Region  string `json:"region"`
	Addr    string `json:"addr"`
	Enabled bool   `json:"enabled"`
}

// Config is the persistent state of a BridgeMesh node.
type Config struct {
	NodeName       string            `json:"node_name"`
	Role           Role              `json:"role"`
	ListenAddr     string            `json:"listen_addr"`
	PublicAddr     string            `json:"public_addr"`
	ActiveTunnelID string            `json:"active_tunnel_id"`
	AutoFailover   bool              `json:"auto_failover"`
	Tunnels        []Tunnel          `json:"tunnels"`
	Outbounds      []OutboundProfile `json:"outbounds"`
}

// Store wraps Config with thread-safe persistence.
type Store struct {
	mu   sync.RWMutex
	path string
	cfg  Config
}

// DefaultConfig returns a sensible starter configuration.
func DefaultConfig() Config {
	return Config{
		NodeName:     "node-1",
		Role:         RoleHub,
		ListenAddr:   ":7788",
		PublicAddr:   "127.0.0.1",
		AutoFailover: true,
		Tunnels: []Tunnel{
			{
				ID:           "bh-main",
				Name:         "Backhaul Main (TCP Mux)",
				Driver:       "backhaul",
				Transport:    "tcpmux",
				Enabled:      true,
				Priority:     1,
				RemoteAddr:   "127.0.0.1",
				ControlPort:  3080,
				ForwardPorts: []string{"443=443", "8443=8443"},
				Token:        "change-me",
				Extra:        map[string]string{"mux_con": "2", "skip_optz": "true"},
				UpdatedAt:    time.Now(),
			},
		},
		Outbounds: []OutboundProfile{
			{
				ID:      "out-direct",
				Name:    "Direct Internet",
				Kind:    "direct",
				Region:  "NL",
				Enabled: true,
			},
		},
	}
}

// Load reads config from path, creating defaults if missing.
func Load(path string) (*Store, error) {
	s := &Store{path: path, cfg: DefaultConfig()}
	data, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return s, nil
		}
		return nil, err
	}
	if err := json.Unmarshal(data, &s.cfg); err != nil {
		return nil, err
	}
	return s, nil
}

// Get returns a copy of the current configuration.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.cfg
}

// Update atomically modifies the configuration and saves it to disk.
func (s *Store) Update(fn func(*Config)) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	fn(&s.cfg)
	return s.saveLocked()
}

func (s *Store) saveLocked() error {
	if err := os.MkdirAll(filepath.Dir(s.path), 0o755); err != nil {
		return err
	}
	data, err := json.MarshalIndent(s.cfg, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(s.path, data, 0o600)
}
