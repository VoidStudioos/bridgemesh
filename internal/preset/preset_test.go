package preset

import "testing"

func TestPresetsLookup(t *testing.T) {
	all := All()
	if len(all) < 5 {
		t.Fatalf("expected at least 5 presets, got %d", len(all))
	}
	for _, id := range []string{"balance", "turbo", "aggressive", "gaming", "low-ram"} {
		p, ok := Find(id)
		if !ok {
			t.Fatalf("missing preset %s", id)
		}
		if p.PoolSize <= 0 || p.SORcvBuf <= 0 || p.SOSndBuf <= 0 {
			t.Fatalf("invalid preset values for %s: %+v", id, p)
		}
	}
	if _, ok := Find("does-not-exist"); ok {
		t.Fatalf("expected false for unknown preset")
	}
}
