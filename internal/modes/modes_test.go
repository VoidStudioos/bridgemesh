package modes

import "testing"

func TestAllModesValidAndOrdered(t *testing.T) {
	all := All()
	if len(all) < 45 {
		t.Fatalf("expected at least 45 modes, got %d", len(all))
	}
	seen := make(map[string]bool)
	nativeCount := 0
	revCount := 0
	dirCount := 0
	for i, m := range all {
		if seen[m.ID] {
			t.Fatalf("duplicate mode ID: %s", m.ID)
		}
		seen[m.ID] = true
		if i > 0 && m.Priority <= all[i-1].Priority {
			t.Fatalf("modes not strictly priority-ordered at %s", m.ID)
		}
		if m.NativeRunnable {
			nativeCount++
		}
		if m.Direction == "reverse" {
			revCount++
		}
		if m.Direction == "direct" || m.Direction == "l3-direct" {
			dirCount++
		}
		for _, role := range []string{"hub", "spoke"} {
			cfg := RenderExternalConfig(m, role, "213.176.79.139", 3080, "tok123", []string{"443=443"})
			if cfg == "" {
				t.Fatalf("empty config for %s (%s)", m.ID, role)
			}
		}
	}
	if nativeCount < 14 || revCount < 15 || dirCount < 10 {
		t.Fatalf("unexpected counts: native=%d rev=%d dir=%d", nativeCount, revCount, dirCount)
	}
}
