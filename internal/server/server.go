package server

import (
	"crypto/subtle"
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/backup"
	"github.com/VoidStudioos/bridgemesh/internal/benchmark"
	"github.com/VoidStudioos/bridgemesh/internal/bundle"
	"github.com/VoidStudioos/bridgemesh/internal/carrier"
	"github.com/VoidStudioos/bridgemesh/internal/cluster"
	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/driver"
	"github.com/VoidStudioos/bridgemesh/internal/outbound"
	"github.com/VoidStudioos/bridgemesh/internal/systemd"
	"github.com/VoidStudioos/bridgemesh/internal/watchdog"
)

//go:embed web/*
var webFS embed.FS

// Server exposes the BridgeMesh REST API and embedded dashboard.
type Server struct {
	store     *config.Store
	secret    string
	authToken string
	wd        *watchdog.Watchdog
	cluster   *cluster.Registry
	mux       *http.ServeMux
}

// New creates a new HTTP server backed by store.
func New(store *config.Store, secret string) *Server {
	return NewWithOptions(store, secret, "", watchdog.New(store, 30*time.Second, 2*time.Second))
}

// NewWithOptions creates a server with optional bearer auth token and shared watchdog.
func NewWithOptions(store *config.Store, secret, authToken string, wd *watchdog.Watchdog) *Server {
	s := &Server{
		store:     store,
		secret:    secret,
		authToken: authToken,
		wd:        wd,
		cluster:   cluster.NewRegistry(),
		mux:       http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if s.authToken != "" && strings.HasPrefix(r.URL.Path, "/api/") {
		got := strings.TrimPrefix(r.Header.Get("Authorization"), "Bearer ")
		if subtle.ConstantTimeCompare([]byte(got), []byte(s.authToken)) != 1 {
			writeJSON(w, http.StatusUnauthorized, map[string]string{"error": "unauthorized"})
			return
		}
	}
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/drivers", s.handleDrivers)
	s.mux.HandleFunc("/api/outbounds", s.handleOutbounds)
	s.mux.HandleFunc("/api/probe", s.handleProbe)
	s.mux.HandleFunc("/api/watchdog/history", s.handleHistory)
	s.mux.HandleFunc("/api/watchdog/rollback", s.handleRollback)
	s.mux.HandleFunc("/api/sysctl", s.handleSysctl)
	s.mux.HandleFunc("/api/bundle", s.handleBundle)
	s.mux.HandleFunc("/api/carriers", s.handleCarrier)
	s.mux.HandleFunc("/api/benchmark", s.handleBenchmark)
	s.mux.HandleFunc("/api/benchmark/all", s.handleBenchmarkAll)
	s.mux.HandleFunc("/api/backup", s.handleBackup)
	s.mux.HandleFunc("/api/cluster/nodes", s.handleClusterNodes)
	s.mux.HandleFunc("/api/tunnels", s.handleTunnels)
	s.mux.HandleFunc("/api/tunnels/", s.handleTunnelItem)

	sub, _ := fs.Sub(webFS, "web")
	s.mux.Handle("/", http.FileServer(http.FS(sub)))
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Get())
}

func (s *Server) handleDrivers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, driver.Catalog())
}

func (s *Server) handleOutbounds(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, map[string]any{
			"templates": outbound.Templates(),
			"active":    s.store.Get().Outbounds,
		})
	case http.MethodPost:
		var o config.OutboundProfile
		if err := json.NewDecoder(r.Body).Decode(&o); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if o.ID == "" {
			o.ID = "out-" + time.Now().Format("150405")
		}
		if err := s.store.Update(func(c *config.Config) {
			c.Outbounds = append(c.Outbounds, o)
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, o)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleTunnels(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.store.Get().Tunnels)
	case http.MethodPost:
		var t config.Tunnel
		if err := json.NewDecoder(r.Body).Decode(&t); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if t.Driver == "" || t.ControlPort <= 0 {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "driver and control_port are required"})
			return
		}
		if t.ID == "" {
			t.ID = t.Driver + "-" + time.Now().Format("150405")
		}
		if t.Token == "" {
			if tok, err := bundle.GenerateToken(16); err == nil {
				t.Token = tok
			}
		}
		t.Enabled = true
		t.UpdatedAt = time.Now()
		if err := s.store.Update(func(c *config.Config) {
			c.Tunnels = append(c.Tunnels, t)
		}); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusCreated, t)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleTunnelItem(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/tunnels/")
	if strings.HasSuffix(path, "/config") {
		id := strings.TrimSuffix(path, "/config")
		cfg := s.store.Get()
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				out, err := driver.RenderConfig(t, cfg.Role)
				if err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
					return
				}
				writeJSON(w, http.StatusOK, map[string]string{"config": out})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	if strings.HasSuffix(path, "/systemd") {
		id := strings.TrimSuffix(path, "/systemd")
		cfg := s.store.Get()
		for _, t := range cfg.Tunnels {
			if t.ID == id {
				execCmd := "/usr/local/bin/" + t.Driver
				writeJSON(w, http.StatusOK, map[string]string{"unit": systemd.RenderUnit(t, execCmd)})
				return
			}
		}
		writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
		return
	}
	if r.Method == http.MethodDelete {
		id := path
		removed := false
		_ = s.store.Update(func(c *config.Config) {
			next := make([]config.Tunnel, 0, len(c.Tunnels))
			for _, t := range c.Tunnels {
				if t.ID == id {
					removed = true
					continue
				}
				next = append(next, t)
			}
			c.Tunnels = next
			if c.ActiveTunnelID == id {
				c.ActiveTunnelID = ""
			}
		})
		if !removed {
			writeJSON(w, http.StatusNotFound, map[string]string{"error": "tunnel not found"})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"deleted": id})
		return
	}
	http.NotFound(w, r)
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	sample := s.wd.RunOnce()
	writeJSON(w, http.StatusOK, sample)
}

func (s *Server) handleHistory(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.wd.History())
}

func (s *Server) handleRollback(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	target, ok := s.wd.Rollback()
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no previous tunnel recorded"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"active_tunnel_id": target})
}

func (s *Server) handleSysctl(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"sysctl": systemd.SysctlProfile()})
}

func (s *Server) handleBundle(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cfg := s.store.Get()
	if len(cfg.Tunnels) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "no tunnel configured"})
		return
	}
	t := cfg.Tunnels[0]
	token := t.Token
	if token == "" || token == "change-me" {
		if gen, err := bundle.GenerateToken(16); err == nil {
			token = gen
		}
	}
	b, err := bundle.Encode(bundle.Payload{
		HubAddr:      cfg.PublicAddr,
		Driver:       t.Driver,
		Transport:    t.Transport,
		ControlPort:  t.ControlPort,
		ForwardPorts: t.ForwardPorts,
		Token:        token,
	}, s.secret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"bundle": b})
}

func (s *Server) handleCarrier(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusOK, []carrier.Kind{carrier.Direct, carrier.WSS, carrier.SixTo4, carrier.FourIn6})
		return
	}
	var spec carrier.Spec
	if err := json.NewDecoder(r.Body).Decode(&spec); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	out, err := carrier.RenderCommands(spec)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{
		"commands": out,
		"l2tp":     carrier.RenderL2TPPassThrough(spec.Name, "10.10.10.2"),
	})
}

func (s *Server) handleBenchmark(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	var req struct {
		Host    string `json:"host"`
		Port    int    `json:"port"`
		Samples int    `json:"samples"`
	}
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil || req.Host == "" || req.Port <= 0 {
		writeJSON(w, http.StatusBadRequest, map[string]string{"error": "host and port are required"})
		return
	}
	res := benchmark.RunTCP(req.Host, req.Port, req.Samples, 2*time.Second)
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleBenchmarkAll(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cfg := s.store.Get()
	results := benchmark.RunAll(cfg.Tunnels, 5, 2*time.Second)
	writeJSON(w, http.StatusOK, results)
}

func (s *Server) handleBackup(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		snap, err := backup.Export(s.store.Get(), "0.3.0")
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, snap)
	case http.MethodPost:
		var snap backup.Snapshot
		if err := json.NewDecoder(r.Body).Decode(&snap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := backup.Verify(snap); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": err.Error()})
			return
		}
		if err := s.store.Update(func(c *config.Config) { *c = snap.Config }); err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]string{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusOK, map[string]string{"status": "restored"})
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func (s *Server) handleClusterNodes(w http.ResponseWriter, r *http.Request) {
	switch r.Method {
	case http.MethodGet:
		writeJSON(w, http.StatusOK, s.cluster.List())
	case http.MethodPost:
		var n cluster.Node
		if err := json.NewDecoder(r.Body).Decode(&n); err != nil || n.ID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]string{"error": "node id is required"})
			return
		}
		s.cluster.Upsert(n)
		writeJSON(w, http.StatusCreated, n)
	default:
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
	}
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
