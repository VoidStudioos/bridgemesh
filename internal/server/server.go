package server

import (
	"embed"
	"encoding/json"
	"io/fs"
	"net/http"
	"strings"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/bundle"
	"github.com/VoidStudioos/bridgemesh/internal/config"
	"github.com/VoidStudioos/bridgemesh/internal/driver"
	"github.com/VoidStudioos/bridgemesh/internal/health"
	"github.com/VoidStudioos/bridgemesh/internal/outbound"
)

//go:embed web/*
var webFS embed.FS

// Server exposes the BridgeMesh REST API and embedded dashboard.
type Server struct {
	store  *config.Store
	secret string
	mux    *http.ServeMux
}

// New creates a new HTTP server backed by store.
func New(store *config.Store, secret string) *Server {
	s := &Server{
		store:  store,
		secret: secret,
		mux:    http.NewServeMux(),
	}
	s.routes()
	return s
}

func (s *Server) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	s.mux.ServeHTTP(w, r)
}

func (s *Server) routes() {
	s.mux.HandleFunc("/api/status", s.handleStatus)
	s.mux.HandleFunc("/api/drivers", s.handleDrivers)
	s.mux.HandleFunc("/api/outbounds", s.handleOutboundTemplates)
	s.mux.HandleFunc("/api/probe", s.handleProbe)
	s.mux.HandleFunc("/api/bundle", s.handleBundle)
	s.mux.HandleFunc("/api/tunnels/", s.handleTunnelConfig)

	sub, _ := fs.Sub(webFS, "web")
	s.mux.Handle("/", http.FileServer(http.FS(sub)))
}

func (s *Server) handleStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.Get())
}

func (s *Server) handleDrivers(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, driver.Catalog())
}

func (s *Server) handleOutboundTemplates(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, outbound.Templates())
}

func (s *Server) handleProbe(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodPost {
		writeJSON(w, http.StatusMethodNotAllowed, map[string]string{"error": "method not allowed"})
		return
	}
	cfg := s.store.Get()
	results := make([]health.Result, 0, len(cfg.Tunnels))
	for _, t := range cfg.Tunnels {
		results = append(results, health.ProbeTCP(t, 2*time.Second))
	}
	var active string
	var switched bool
	_ = s.store.Update(func(c *config.Config) {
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
			active, switched = health.SelectBest(c.Tunnels, c.ActiveTunnelID)
			c.ActiveTunnelID = active
		} else {
			active = c.ActiveTunnelID
		}
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"results":          results,
		"active_tunnel_id": active,
		"switched":         switched,
	})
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

func (s *Server) handleTunnelConfig(w http.ResponseWriter, r *http.Request) {
	path := strings.TrimPrefix(r.URL.Path, "/api/tunnels/")
	if !strings.HasSuffix(path, "/config") {
		http.NotFound(w, r)
		return
	}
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
}

func writeJSON(w http.ResponseWriter, status int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(v)
}
