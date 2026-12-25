package sarab

import (
	"context"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"runtime"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Path represents one of up to 4 redundant forwarding paths per port (IPv4 or IPv6 standby).
type Path struct {
	Addr     string `json:"addr"` // host:port (supports [ipv6]:port)
	IsIPv6   bool   `json:"is_ipv6"`
	Priority int    `json:"priority"`
	Healthy  bool   `json:"healthy"`
}

// KernelStatus reports whether the host meets Sarab eBPF (Linux 6.6+) requirements.
type KernelStatus struct {
	OS            string `json:"os"`
	KernelRelease string `json:"kernel_release"`
	Major         int    `json:"major"`
	Minor         int    `json:"minor"`
	EBPFReady     bool   `json:"ebpf_ready"` // Linux >= 6.6 and /sys/fs/bpf exists
	BPFFSMounted  bool   `json:"bpf_fs_mounted"`
	FastPathMode  string `json:"fast_path_mode"` // "ebpf-ready" or "per-user-fast-relay"
}

// CheckKernel inspects the local OS kernel version and BPF filesystem availability.
func CheckKernel() KernelStatus {
	st := KernelStatus{
		OS:           runtime.GOOS,
		FastPathMode: "per-user-fast-relay",
	}
	if runtime.GOOS != "linux" {
		return st
	}
	if data, err := os.ReadFile("/proc/sys/kernel/osrelease"); err == nil {
		st.KernelRelease = strings.TrimSpace(string(data))
		st.Major, st.Minor = ParseKernelVersion(st.KernelRelease)
	}
	if _, err := os.Stat("/sys/fs/bpf"); err == nil {
		st.BPFFSMounted = true
	}
	if (st.Major > 6 || (st.Major == 6 && st.Minor >= 6)) && st.BPFFSMounted {
		st.EBPFReady = true
		st.FastPathMode = "ebpf-ready"
	}
	return st
}

// ParseKernelVersion extracts major.minor from strings like "6.8.0-45-generic" or "5.15.0-119-generic".
func ParseKernelVersion(rel string) (major, minor int) {
	parts := strings.SplitN(strings.TrimSpace(rel), ".", 3)
	if len(parts) < 2 {
		return 0, 0
	}
	major, _ = strconv.Atoi(parts[0])
	// Strip suffixes like "6-arch1"
	mStr := parts[1]
	for i := 0; i < len(mStr); i++ {
		if mStr[i] < '0' || mStr[i] > '9' {
			mStr = mStr[:i]
			break
		}
	}
	minor, _ = strconv.Atoi(mStr)
	return major, minor
}

// HandshakeHeader builds a key-masked 26-byte connection start header:
// [8B random nonce][2B targetPort XOR][16B HMAC-SHA256 tag]
// Only the start of each connection is masked; payload passes through cleanly without double-encryption overhead.
func HandshakeHeader(key string, targetPort uint16) ([]byte, error) {
	var nonce [8]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	mask := sha256.Sum256(append([]byte(key), nonce[:]...))
	var portB [2]byte
	binary.BigEndian.PutUint16(portB[:], targetPort)
	portB[0] ^= mask[0]
	portB[1] ^= mask[1]

	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(nonce[:])
	mac.Write(portB[:])
	tag := mac.Sum(nil)[:16]

	out := make([]byte, 26)
	copy(out[0:8], nonce[:])
	copy(out[8:10], portB[:])
	copy(out[10:26], tag)
	return out, nil
}

// VerifyHeader checks the 26-byte key-masked header and recovers the original target port.
func VerifyHeader(hdr []byte, key string) (uint16, error) {
	if len(hdr) != 26 {
		return 0, errors.New("invalid sarab header length")
	}
	nonce := hdr[0:8]
	portB := hdr[8:10]
	gotTag := hdr[10:26]

	mac := hmac.New(sha256.New, []byte(key))
	mac.Write(nonce)
	mac.Write(portB)
	expected := mac.Sum(nil)[:16]
	if !hmac.Equal(gotTag, expected) {
		return 0, errors.New("sarab handshake key mismatch")
	}
	mask := sha256.Sum256(append([]byte(key), nonce...))
	orig := [2]byte{portB[0] ^ mask[0], portB[1] ^ mask[1]}
	return binary.BigEndian.Uint16(orig[:]), nil
}

// Config configures a Sarab per-user multi-path bridge.
type Config struct {
	ListenAddr string
	TargetPort uint16
	Key        string
	Paths      []Path // Up to 4 paths per port (IPv4 + IPv6 standby)
	Timeout    time.Duration
}

// Relay runs a per-user isolated forwarder with automatic multi-path failover (no shared tcpmux HOL blocking).
type Relay struct {
	cfg      Config
	ln       net.Listener
	cancel   context.CancelFunc
	pathIdx  atomic.Uint64
	active   atomic.Int64
	total    atomic.Uint64
	mu       sync.RWMutex
	failover atomic.Uint64
}

// NewRelay constructs a Sarab multi-path relay.
func NewRelay(cfg Config) *Relay {
	if cfg.Timeout <= 0 {
		cfg.Timeout = 3 * time.Second
	}
	if len(cfg.Paths) > 4 {
		cfg.Paths = cfg.Paths[:4]
	}
	for i := range cfg.Paths {
		cfg.Paths[i].Healthy = true
	}
	return &Relay{cfg: cfg}
}

// StartEntry starts the Iran entry listener that opens an isolated connection per user across the 4-path pool.
func (r *Relay) StartEntry() (string, error) {
	ln, err := net.Listen("tcp", r.cfg.ListenAddr)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.ln = ln
	r.cancel = cancel
	go r.acceptEntry(ctx)
	return ln.Addr().String(), nil
}

// StartExit starts the foreign exit listener that verifies the masked start header and forwards directly to 127.0.0.1:targetPort.
func (r *Relay) StartExit() (string, error) {
	ln, err := net.Listen("tcp", r.cfg.ListenAddr)
	if err != nil {
		return "", err
	}
	ctx, cancel := context.WithCancel(context.Background())
	r.ln = ln
	r.cancel = cancel
	go r.acceptExit(ctx)
	return ln.Addr().String(), nil
}

// Stop closes the listener and halts accepting new connections.
func (r *Relay) Stop() {
	if r.cancel != nil {
		r.cancel()
	}
	if r.ln != nil {
		_ = r.ln.Close()
	}
}

// Stats returns active connection count, total connections, and path failovers.
func (r *Relay) Stats() (active, total, failovers uint64) {
	return uint64(r.active.Load()), r.total.Load(), r.failover.Load()
}

func (r *Relay) acceptEntry(ctx context.Context) {
	for {
		uc, err := r.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go r.handleEntryConn(uc)
	}
}

func (r *Relay) handleEntryConn(uc net.Conn) {
	defer uc.Close()
	if len(r.cfg.Paths) == 0 {
		return
	}
	hdr, err := HandshakeHeader(r.cfg.Key, r.cfg.TargetPort)
	if err != nil {
		return
	}

	var remote net.Conn
	start := int(r.pathIdx.Add(1)-1) % len(r.cfg.Paths)
	for attempt := 0; attempt < len(r.cfg.Paths); attempt++ {
		idx := (start + attempt) % len(r.cfg.Paths)
		p := r.cfg.Paths[idx]
		c, dialErr := net.DialTimeout("tcp", p.Addr, r.cfg.Timeout)
		if dialErr != nil {
			r.failover.Add(1)
			r.setPathHealth(idx, false)
			continue
		}
		if tc, ok := c.(*net.TCPConn); ok {
			_ = tc.SetNoDelay(true)
		}
		_ = c.SetWriteDeadline(time.Now().Add(r.cfg.Timeout))
		if _, wErr := c.Write(hdr); wErr != nil {
			_ = c.Close()
			r.failover.Add(1)
			r.setPathHealth(idx, false)
			continue
		}
		_ = c.SetWriteDeadline(time.Time{})
		r.setPathHealth(idx, true)
		remote = c
		break
	}
	if remote == nil {
		return
	}
	defer remote.Close()
	r.pipe(uc, remote)
}

func (r *Relay) acceptExit(ctx context.Context) {
	for {
		rc, err := r.ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go r.handleExitConn(rc)
	}
}

func (r *Relay) handleExitConn(rc net.Conn) {
	defer rc.Close()
	_ = rc.SetReadDeadline(time.Now().Add(r.cfg.Timeout))
	var hdr [26]byte
	if _, err := io.ReadFull(rc, hdr[:]); err != nil {
		return
	}
	_ = rc.SetReadDeadline(time.Time{})
	targetPort, err := VerifyHeader(hdr[:], r.cfg.Key)
	if err != nil || targetPort == 0 {
		return
	}
	backend, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), r.cfg.Timeout)
	if err != nil {
		return
	}
	defer backend.Close()
	r.pipe(rc, backend)
}

func (r *Relay) setPathHealth(idx int, ok bool) {
	r.mu.Lock()
	if idx >= 0 && idx < len(r.cfg.Paths) {
		r.cfg.Paths[idx].Healthy = ok
	}
	r.mu.Unlock()
}

var copyBufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func (r *Relay) pipe(a, b net.Conn) {
	r.active.Add(1)
	r.total.Add(1)
	defer r.active.Add(-1)

	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		bp := copyBufPool.Get().(*[]byte)
		defer copyBufPool.Put(bp)
		_, _ = io.CopyBuffer(dst, src, *bp)
		_ = dst.SetReadDeadline(time.Now())
	}
	go cp(b, a)
	go cp(a, b)
	wg.Wait()
}
