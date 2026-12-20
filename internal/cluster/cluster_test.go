package cluster

import "testing"

func TestRegistry(t *testing.T) {
	r := NewRegistry()
	r.Upsert(Node{ID: "ir-1", Name: "Iran Hub 1", Role: "hub", Addr: "198.51.100.1", Online: true})
	if len(r.List()) != 1 {
		t.Fatalf("expected 1 node")
	}
	if !r.Remove("ir-1") || len(r.List()) != 0 {
		t.Fatalf("expected node to be removed")
	}
}
