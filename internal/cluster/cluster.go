package cluster

import (
	"encoding/json"
	"os"
	"path/filepath"
	"sync"
	"time"
)

// Node represents a managed peer (hub or spoke) in a BridgeMesh cluster.
type Node struct {
	ID       string    `json:"id"`
	Name     string    `json:"name"`
	Role     string    `json:"role"` // hub, spoke
	Addr     string    `json:"addr"`
	Region   string    `json:"region"`
	Online   bool      `json:"online"`
	LastSeen time.Time `json:"last_seen"`
}

// Registry tracks cluster nodes with optional JSON persistence.
type Registry struct {
	mu    sync.RWMutex
	path  string
	nodes map[string]Node
}

// NewRegistry creates an empty in-memory cluster registry.
func NewRegistry() *Registry {
	return &Registry{nodes: make(map[string]Node)}
}

// OpenRegistry loads a persistent JSON registry from path (creating empty if missing).
func OpenRegistry(path string) *Registry {
	r := &Registry{path: path, nodes: make(map[string]Node)}
	if data, err := os.ReadFile(path); err == nil {
		var list []Node
		if json.Unmarshal(data, &list) == nil {
			for _, n := range list {
				r.nodes[n.ID] = n
			}
		}
	}
	return r
}

// Upsert adds or updates a node and persists to disk if configured.
func (r *Registry) Upsert(n Node) {
	r.mu.Lock()
	if n.LastSeen.IsZero() {
		n.LastSeen = time.Now()
	}
	r.nodes[n.ID] = n
	r.saveLocked()
	r.mu.Unlock()
}

// List returns all registered nodes.
func (r *Registry) List() []Node {
	r.mu.RLock()
	defer r.mu.RUnlock()
	out := make([]Node, 0, len(r.nodes))
	for _, n := range r.nodes {
		out = append(out, n)
	}
	return out
}

// Remove deletes a node by ID and persists to disk if configured.
func (r *Registry) Remove(id string) bool {
	r.mu.Lock()
	_, ok := r.nodes[id]
	delete(r.nodes, id)
	if ok {
		r.saveLocked()
	}
	r.mu.Unlock()
	return ok
}

func (r *Registry) saveLocked() {
	if r.path == "" {
		return
	}
	_ = os.MkdirAll(filepath.Dir(r.path), 0o755)
	list := make([]Node, 0, len(r.nodes))
	for _, n := range r.nodes {
		list = append(list, n)
	}
	if data, err := json.MarshalIndent(list, "", "  "); err == nil {
		_ = os.WriteFile(r.path, data, 0o600)
	}
}
