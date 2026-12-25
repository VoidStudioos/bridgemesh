package config

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Role defines whether this node acts as the Iran Entry (hub) or Kharej Exit (spoke).
type Role string

const (
	RoleHub   Role = "hub"   // Iran Entry server
	RoleSpoke Role = "spoke" // Kharej Exit server
)

// Tunnel represents a configured tunnel instance (either live native engine or external core).
type Tunnel struct {
	ID            string            `json:"id"`
	Name          string            `json:"name"`
	ModeID        string            `json:"mode_id,omitempty"`   // e.g. bm-rev-stealth, bp-rev-chameleon, wt-dir-udp-dns
	Driver        string            `json:"driver"`              // bridgemesh, backpack, wattun, backhaul, rathole, nodepass, ...
	Direction     string            `json:"direction,omitempty"` // reverse, direct, l3-direct, bonded, kernel
	Transport     string            `json:"transport"`
	Cover         string            `json:"cover,omitempty"`
	Preset        string            `json:"preset,omitempty"` // balance, turbo, aggressive, gaming, low-ram
	NativeLive    bool              `json:"native_live"`
	PoolSize      int               `json:"pool_size,omitempty"`
	Enabled       bool              `json:"enabled"`
	Priority      int               `json:"priority"`
	RemoteAddr    string            `json:"remote_addr"`
	ControlPort   int               `json:"control_port"`
	ForwardPorts  []string          `json:"forward_ports"`
	Token         string            `json:"token"`
	Extra         map[string]string `json:"extra,omitempty"`
	LastLatencyMs int64             `json:"last_latency_ms"`
	DownloadMbps  float64           `json:"download_mbps,omitempty"`
	UploadMbps    float64           `json:"upload_mbps,omitempty"`
	Stability     int               `json:"stability,omitempty"`
	Healthy       bool              `json:"healthy"`
	UpdatedAt     time.Time         `json:"updated_at"`
}

// OutboundProfile represents an outbound / multi-region proxy profile on the foreign node.
type OutboundProfile struct {
	ID      string `json:"id"`
	Name    string `json:"name"`
	Kind    string `json:"kind"` // psiroute, regionhop, vps-psiphon, xpsiphon, direct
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
	PeerAddr       string            `json:"peer_addr,omitempty"`  // e.g. 176.117.107.180:7788
	PeerToken      string            `json:"peer_token,omitempty"` // shared peer auth secret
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

// DefaultConfig returns a clean starter configuration without fake broken placeholder tunnels.
func DefaultConfig() Config {
	return Config{
		NodeName:     "bridgemesh-node",
		Role:         RoleHub,
		ListenAddr:   ":7788",
		PublicAddr:   "127.0.0.1",
		AutoFailover: true,
		Tunnels:      []Tunnel{},
		Outbounds: []OutboundProfile{
			{
				ID:      "out-direct",
				Name:    "Direct Exit",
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

// Get returns a deep-enough copy of the current configuration.
func (s *Store) Get() Config {
	s.mu.RLock()
	defer s.mu.RUnlock()
	c := s.cfg
	c.Tunnels = append([]Tunnel(nil), s.cfg.Tunnels...)
	c.Outbounds = append([]OutboundProfile(nil), s.cfg.Outbounds...)
	return c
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
