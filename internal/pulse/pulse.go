package pulse

import (
	"crypto/rand"
	"sync"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
)

// DefaultCovers lists the AEAD wire covers rotated by Pulse-Rotate.
func DefaultCovers() []dataplane.TransportWire {
	return []dataplane.TransportWire{
		dataplane.WireStealth,
		dataplane.WireScrap,
		dataplane.WireSplash,
		dataplane.WireDNSShape,
		dataplane.WireLedger,
		dataplane.WireWatTunnel,
	}
}

// Rotator manages non-repeating cover rotation for long-lived Bridge connections.
// It never selects the same cover twice in a row and tracks generation numbers for zero-drop drain.
type Rotator struct {
	mu         sync.Mutex
	covers     []dataplane.TransportWire
	last       dataplane.TransportWire
	interval   time.Duration
	generation uint64
	rotatedAt  time.Time
}

// NewRotator creates a cover rotator with the given rotation interval.
func NewRotator(covers []dataplane.TransportWire, interval time.Duration) *Rotator {
	if len(covers) == 0 {
		covers = DefaultCovers()
	}
	if interval <= 0 {
		interval = 90 * time.Second
	}
	return &Rotator{
		covers:    covers,
		interval:  interval,
		rotatedAt: time.Now(),
	}
}

// NextCover selects a new wire cover guaranteed not to match the previous one (when >= 2 covers exist).
func (r *Rotator) NextCover() (dataplane.TransportWire, uint64) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.covers) == 1 {
		r.generation++
		r.last = r.covers[0]
		r.rotatedAt = time.Now()
		return r.last, r.generation
	}
	var b [1]byte
	for i := 0; i < 16; i++ {
		_, _ = rand.Read(b[:])
		pick := r.covers[int(b[0])%len(r.covers)]
		if pick != r.last {
			r.last = pick
			r.generation++
			r.rotatedAt = time.Now()
			return pick, r.generation
		}
	}
	// Deterministic fallback
	for _, c := range r.covers {
		if c != r.last {
			r.last = c
			r.generation++
			r.rotatedAt = time.Now()
			return c, r.generation
		}
	}
	r.generation++
	return r.covers[0], r.generation
}

// ShouldRotate reports whether the current cover generation has exceeded its rotation interval.
func (r *Rotator) ShouldRotate() bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	return time.Since(r.rotatedAt) >= r.interval
}
