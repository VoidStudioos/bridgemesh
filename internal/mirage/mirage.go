package mirage

import (
	"crypto/rand"
	"encoding/binary"
	"errors"
	"io"
	"net"
	"sync"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
)

// Spec defines an asymmetric split-direction tunnel where Upload (client -> server)
// and Download (server -> client) traverse two different wire transports bound by a SessionID.
type Spec struct {
	SessionID uint64
	UpWire    dataplane.TransportWire // e.g. scrap / dns-shape / stealth
	DownWire  dataplane.TransportWire // e.g. wss / tls / chameleon
	Token     string
	Timeout   time.Duration
}

// NewSessionID generates a random non-zero 64-bit session identifier.
func NewSessionID() (uint64, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return 0, err
	}
	id := binary.BigEndian.Uint64(b[:])
	if id == 0 {
		id = 1
	}
	return id, nil
}

// DialSplit establishes an asymmetric Mirage-Split pair of connections to upAddr (using UpWire)
// and downAddr (using DownWire), returning a single unified net.Conn-like bidirectional bridge.
func DialSplit(upAddr, downAddr string, spec Spec) (io.ReadWriteCloser, error) {
	if spec.Timeout <= 0 {
		spec.Timeout = 5 * time.Second
	}
	if spec.SessionID == 0 {
		id, err := NewSessionID()
		if err != nil {
			return nil, err
		}
		spec.SessionID = id
	}
	if spec.UpWire == "" {
		spec.UpWire = dataplane.WireScrap
	}
	if spec.DownWire == "" {
		spec.DownWire = dataplane.WireStealth
	}

	upConn, err := dataplane.WrapDial(upAddr, spec.UpWire, spec.Token, "", 0, spec.Timeout)
	if err != nil {
		return nil, err
	}
	downConn, err := dataplane.WrapDial(downAddr, spec.DownWire, spec.Token, "", 0, spec.Timeout)
	if err != nil {
		_ = upConn.Close()
		return nil, err
	}

	var tag [9]byte
	binary.BigEndian.PutUint64(tag[0:8], spec.SessionID)
	tag[8] = 'U'
	if _, err := upConn.Write(tag[:]); err != nil {
		_ = upConn.Close()
		_ = downConn.Close()
		return nil, err
	}
	tag[8] = 'D'
	if _, err := downConn.Write(tag[:]); err != nil {
		_ = upConn.Close()
		_ = downConn.Close()
		return nil, err
	}

	return &SplitConn{up: upConn, down: downConn, SessionID: spec.SessionID}, nil
}

// SplitConn writes over the Upload leg and reads over the Download leg.
type SplitConn struct {
	up        net.Conn
	down      net.Conn
	SessionID uint64
}

func (s *SplitConn) Read(p []byte) (int, error)  { return s.down.Read(p) }
func (s *SplitConn) Write(p []byte) (int, error) { return s.up.Write(p) }
func (s *SplitConn) Close() error {
	e1 := s.up.Close()
	e2 := s.down.Close()
	if e1 != nil {
		return e1
	}
	return e2
}

// Hub pairs incoming Upload and Download legs by their 8-byte SessionID on the server side.
type Hub struct {
	mu      sync.Mutex
	pending map[uint64]*partialSession
	readyCh chan *SplitConn
}

type partialSession struct {
	up   net.Conn
	down net.Conn
}

// NewHub creates a Mirage-Split pairing hub.
func NewHub() *Hub {
	return &Hub{
		pending: make(map[uint64]*partialSession),
		readyCh: make(chan *SplitConn, 64),
	}
}

// AcceptLeg registers an already wire-unwrapped leg (either 'U' or 'D') into the session hub.
func (h *Hub) AcceptLeg(c net.Conn) error {
	var tag [9]byte
	if _, err := io.ReadFull(c, tag[:]); err != nil {
		_ = c.Close()
		return err
	}
	sid := binary.BigEndian.Uint64(tag[0:8])
	dir := tag[8]
	if sid == 0 || (dir != 'U' && dir != 'D') {
		_ = c.Close()
		return errors.New("invalid mirage leg tag")
	}

	h.mu.Lock()
	ps, ok := h.pending[sid]
	if !ok {
		ps = &partialSession{}
		h.pending[sid] = ps
	}
	if dir == 'U' {
		ps.up = c
	} else {
		ps.down = c
	}
	if ps.up != nil && ps.down != nil {
		delete(h.pending, sid)
		sc := &SplitConn{up: ps.down, down: ps.up, SessionID: sid} // Server reads client's 'U', writes to client's 'D'
		h.mu.Unlock()
		h.readyCh <- sc
		return nil
	}
	h.mu.Unlock()
	return nil
}

// Accept blocks until a matched asymmetric SplitConn pair is ready.
func (h *Hub) Accept() *SplitConn {
	return <-h.readyCh
}
