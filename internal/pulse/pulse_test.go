package pulse

import "testing"

func TestRotatorNeverRepeatsConsecutiveCover(t *testing.T) {
	r := NewRotator(DefaultCovers(), 0)
	prev, gen := r.NextCover()
	if gen != 1 {
		t.Fatalf("expected generation 1, got %d", gen)
	}
	for i := 0; i < 50; i++ {
		next, g := r.NextCover()
		if g != uint64(i+2) {
			t.Fatalf("expected generation %d, got %d", i+2, g)
		}
		if next == prev {
			t.Fatalf("cover repeated consecutively: %s", next)
		}
		prev = next
	}
}
