package cluster

import (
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

// Registry tracks cluster nodes in memory.
type Registry struct {
	mu    sync.RWMutex
	nodes map[string]Node
}

// NewRegistry creates an empty cluster registry.
func NewRegistry() *Registry {
	return &Registry{nodes: make(map[string]Node)}
}

// Upsert adds or updates a node.
func (r *Registry) Upsert(n Node) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if n.LastSeen.IsZero() {
		n.LastSeen = time.Now()
	}
	r.nodes[n.ID] = n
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

// Remove deletes a node by ID.
func (r *Registry) Remove(id string) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	_, ok := r.nodes[id]
	delete(r.nodes, id)
	return ok
}
