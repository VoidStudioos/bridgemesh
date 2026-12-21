package dataplane

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

// Direction specifies how the tunnel leg is established.
type Direction string

const (
	DirectionReverse Direction = "reverse" // Kharej dials Iran pool; Iran exposes forwarded ports
	DirectionDirect  Direction = "direct"  // Iran exposes forwarded ports and dials Kharej per stream
)

// PortMap maps a listen port on Entry (Iran) to a target port on Exit (Kharej, 127.0.0.1).
type PortMap struct {
	ListenPort uint16
	TargetPort uint16
}

// ParsePortMaps parses specs like ["443", "8443=443", "14000:4000", "1100-1102"].
func ParsePortMaps(specs []string) []PortMap {
	var out []PortMap
	for _, raw := range specs {
		s := strings.TrimSpace(raw)
		if s == "" {
			continue
		}
		s = strings.ReplaceAll(s, ":", "=")
		parts := strings.SplitN(s, "=", 2)
		if strings.Contains(parts[0], "-") && len(parts) == 1 {
			rng := strings.SplitN(parts[0], "-", 2)
			start, e1 := strconv.Atoi(rng[0])
			end, e2 := strconv.Atoi(rng[1])
			if e1 == nil && e2 == nil && start > 0 && end >= start && end-start <= 500 {
				for p := start; p <= end; p++ {
					out = append(out, PortMap{ListenPort: uint16(p), TargetPort: uint16(p)})
				}
			}
			continue
		}
		lp, err := strconv.Atoi(parts[0])
		if err != nil || lp <= 0 || lp > 65535 {
			continue
		}
		tp := lp
		if len(parts) == 2 {
			if v, err := strconv.Atoi(parts[1]); err == nil && v > 0 && v <= 65535 {
				tp = v
			}
		}
		out = append(out, PortMap{ListenPort: uint16(lp), TargetPort: uint16(tp)})
	}
	return out
}

// Stats holds live runtime metrics for a running BridgeMesh native tunnel instance.
type Stats struct {
	Running           bool      `json:"running"`
	State             string    `json:"state"`
	ActiveConns       int64     `json:"active_conns"`
	TotalConns        uint64    `json:"total_conns"`
	PoolReady         int       `json:"pool_ready"`
	BytesTX           uint64    `json:"bytes_tx"`
	BytesRX           uint64    `json:"bytes_rx"`
	StartedAt         time.Time `json:"started_at"`
	LastError         string    `json:"last_error,omitempty"`
}

// TunnelSpec configures a live native BridgeMesh tunnel instance.
type TunnelSpec struct {
	ID          string
	Role        string // "hub" (Iran Entry) or "spoke" (Kharej Exit)
	Direction   Direction
	Wire        TransportWire
	SNI         string
	BindAddr    string // e.g. "0.0.0.0"
	RemoteAddr  string // peer IP
	ControlPort int
	PoolSize    int
	Token       string
	Ports       []PortMap
}

// Runner manages active in-process native tunnel instances cleanly via contexts.
type Runner struct {
	mu        sync.RWMutex
	instances map[string]*Instance
}

// NewRunner returns an initialized tunnel Runner.
func NewRunner() *Runner {
	return &Runner{instances: make(map[string]*Instance)}
}

// Instance represents one live running native tunnel.
type Instance struct {
	spec        TunnelSpec
	cancel      context.CancelFunc
	listeners   []net.Listener
	poolCh      chan net.Conn
	activeConns atomic.Int64
	totalConns  atomic.Uint64
	bytesTX     atomic.Uint64
	bytesRX     atomic.Uint64
	startedAt   time.Time
	errMu       sync.RWMutex
	lastErr     string
}

// Start launches (or restarts) a native tunnel instance.
func (r *Runner) Start(spec TunnelSpec) error {
	r.Stop(spec.ID)
	if spec.PoolSize <= 0 {
		spec.PoolSize = 8
	}
	if spec.BindAddr == "" {
		spec.BindAddr = "0.0.0.0"
	}
	ctx, cancel := context.WithCancel(context.Background())
	inst := &Instance{
		spec:      spec,
		cancel:    cancel,
		poolCh:    make(chan net.Conn, spec.PoolSize*2),
		startedAt: time.Now(),
	}

	if err := inst.start(ctx); err != nil {
		cancel()
		inst.closeAll()
		return err
	}

	r.mu.Lock()
	r.instances[spec.ID] = inst
	r.mu.Unlock()
	return nil
}

// Stop terminates a running tunnel instance and releases all sockets.
func (r *Runner) Stop(id string) bool {
	r.mu.Lock()
	inst, ok := r.instances[id]
	if ok {
		delete(r.instances, id)
	}
	r.mu.Unlock()
	if ok {
		inst.cancel()
		inst.closeAll()
	}
	return ok
}

// GetStats returns live stats for id.
func (r *Runner) GetStats(id string) Stats {
	r.mu.RLock()
	inst, ok := r.instances[id]
	r.mu.RUnlock()
	if !ok {
		return Stats{Running: false, State: "stopped"}
	}
	inst.errMu.RLock()
	lastErr := inst.lastErr
	inst.errMu.RUnlock()
	return Stats{
		Running:     true,
		State:       "running",
		ActiveConns: inst.activeConns.Load(),
		TotalConns:  inst.totalConns.Load(),
		PoolReady:   len(inst.poolCh),
		BytesTX:     inst.bytesTX.Load(),
		BytesRX:     inst.bytesRX.Load(),
		StartedAt:   inst.startedAt,
		LastError:   lastErr,
	}
}

func (inst *Instance) setErr(err error) {
	if err == nil {
		return
	}
	inst.errMu.Lock()
	inst.lastErr = err.Error()
	inst.errMu.Unlock()
}

func (inst *Instance) closeAll() {
	for _, ln := range inst.listeners {
		_ = ln.Close()
	}
	for {
		select {
		case c := <-inst.poolCh:
			_ = c.Close()
		default:
			return
		}
	}
}

func (inst *Instance) start(ctx context.Context) error {
	isHub := inst.spec.Role == "hub"
	switch inst.spec.Direction {
	case DirectionDirect:
		if isHub {
			// Iran Entry listens on forwarded ports and dials Kharej ControlPort directly per connection.
			for _, pm := range inst.spec.Ports {
				ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, pm.ListenPort))
				if err != nil {
					return fmt.Errorf("listen port %d: %w", pm.ListenPort, err)
				}
				inst.listeners = append(inst.listeners, ln)
				go inst.serveDirectEntry(ctx, ln, pm.TargetPort)
			}
		} else {
			// Kharej Exit listens on ControlPort and dials local 127.0.0.1:targetPort.
			ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, inst.spec.ControlPort))
			if err != nil {
				return fmt.Errorf("listen control port %d: %w", inst.spec.ControlPort, err)
			}
			inst.listeners = append(inst.listeners, ln)
			go inst.serveDirectExit(ctx, ln)
		}
		return nil

	default: // DirectionReverse
		if isHub {
			// Iran Entry listens on ControlPort for Kharej pool connections AND listens on forwarded user ports.
			ctrlLn, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, inst.spec.ControlPort))
			if err != nil {
				return fmt.Errorf("listen reverse control port %d: %w", inst.spec.ControlPort, err)
			}
			inst.listeners = append(inst.listeners, ctrlLn)
			go inst.acceptReversePool(ctx, ctrlLn)

			for _, pm := range inst.spec.Ports {
				ln, err := net.Listen("tcp", fmt.Sprintf("%s:%d", inst.spec.BindAddr, pm.ListenPort))
				if err != nil {
					return fmt.Errorf("listen forwarded port %d: %w", pm.ListenPort, err)
				}
				inst.listeners = append(inst.listeners, ln)
				go inst.serveReverseEntry(ctx, ln, pm.TargetPort)
			}
		} else {
			// Kharej Exit maintains a warm pool of outbound connections dialed to Iran ControlPort.
			for i := 0; i < inst.spec.PoolSize; i++ {
				go inst.maintainReverseWorker(ctx)
			}
		}
		return nil
	}
}

func (inst *Instance) serveDirectEntry(ctx context.Context, ln net.Listener, targetPort uint16) {
	remote := net.JoinHostPort(inst.spec.RemoteAddr, strconv.Itoa(inst.spec.ControlPort))
	for {
		userConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(uc net.Conn) {
			tunConn, err := WrapDial(remote, inst.spec.Wire, inst.spec.Token, inst.spec.SNI, targetPort, 5*time.Second)
			if err != nil {
				inst.setErr(err)
				_ = uc.Close()
				return
			}
			inst.relay(uc, tunConn)
		}(userConn)
	}
}

func (inst *Instance) serveDirectExit(ctx context.Context, ln net.Listener) {
	for {
		raw, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(rc net.Conn) {
			tunConn, targetPort, err := WrapAccept(rc, inst.spec.Wire, inst.spec.Token, 5*time.Second)
			if err != nil {
				inst.setErr(err)
				return
			}
			if targetPort == 0 {
				_ = tunConn.Close()
				return
			}
			backend, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 4*time.Second)
			if err != nil {
				inst.setErr(err)
				_ = tunConn.Close()
				return
			}
			inst.relay(tunConn, backend)
		}(raw)
	}
}

func (inst *Instance) acceptReversePool(ctx context.Context, ctrlLn net.Listener) {
	for {
		raw, err := ctrlLn.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(rc net.Conn) {
			tunConn, _, err := WrapAccept(rc, inst.spec.Wire, inst.spec.Token, 6*time.Second)
			if err != nil {
				inst.setErr(err)
				return
			}
			select {
			case inst.poolCh <- tunConn:
			default:
				_ = tunConn.Close()
			}
		}(raw)
	}
}

func (inst *Instance) serveReverseEntry(ctx context.Context, ln net.Listener, targetPort uint16) {
	for {
		userConn, err := ln.Accept()
		if err != nil {
			if ctx.Err() != nil {
				return
			}
			continue
		}
		go func(uc net.Conn) {
			var tunConn net.Conn
			select {
			case tunConn = <-inst.poolCh:
			case <-time.After(6 * time.Second):
				inst.setErr(fmt.Errorf("reverse pool exhausted waiting for kharej worker"))
				_ = uc.Close()
				return
			case <-ctx.Done():
				_ = uc.Close()
				return
			}
			// Send 2-byte dispatch header telling Kharej worker which local targetPort to dial!
			var hdr [2]byte
			binary.BigEndian.PutUint16(hdr[:], targetPort)
			_ = tunConn.SetWriteDeadline(time.Now().Add(3 * time.Second))
			if _, err := tunConn.Write(hdr[:]); err != nil {
				_ = tunConn.Close()
				_ = uc.Close()
				return
			}
			_ = tunConn.SetWriteDeadline(time.Time{})
			inst.relay(uc, tunConn)
		}(userConn)
	}
}

func (inst *Instance) maintainReverseWorker(ctx context.Context) {
	remote := net.JoinHostPort(inst.spec.RemoteAddr, strconv.Itoa(inst.spec.ControlPort))
	for {
		if ctx.Err() != nil {
			return
		}
		tunConn, err := WrapDial(remote, inst.spec.Wire, inst.spec.Token, inst.spec.SNI, 0, 6*time.Second)
		if err != nil {
			inst.setErr(err)
			select {
			case <-ctx.Done():
				return
			case <-time.After(2 * time.Second):
				continue
			}
		}
		// Wait until Iran dispatches a 2-byte targetPort on this pooled connection.
		var hdr [2]byte
		if _, err := io.ReadFull(tunConn, hdr[:]); err != nil {
			_ = tunConn.Close()
			continue
		}
		targetPort := binary.BigEndian.Uint16(hdr[:])
		if targetPort == 0 {
			_ = tunConn.Close()
			continue
		}
		backend, err := net.DialTimeout("tcp", fmt.Sprintf("127.0.0.1:%d", targetPort), 4*time.Second)
		if err != nil {
			inst.setErr(err)
			_ = tunConn.Close()
			continue
		}
		inst.relay(tunConn, backend)
	}
}

var bufPool = sync.Pool{
	New: func() any {
		b := make([]byte, 64*1024)
		return &b
	},
}

func (inst *Instance) relay(a, b net.Conn) {
	inst.activeConns.Add(1)
	inst.totalConns.Add(1)
	defer func() {
		inst.activeConns.Add(-1)
		_ = a.Close()
		_ = b.Close()
	}()

	var wg sync.WaitGroup
	wg.Add(2)
	copyDir := func(dst, src net.Conn, counter *atomic.Uint64) {
		defer wg.Done()
		bp := bufPool.Get().(*[]byte)
		defer bufPool.Put(bp)
		n, _ := io.CopyBuffer(dst, src, *bp)
		if n > 0 {
			counter.Add(uint64(n))
		}
		_ = dst.SetReadDeadline(time.Now())
	}
	go copyDir(b, a, &inst.bytesTX)
	go copyDir(a, b, &inst.bytesRX)
	wg.Wait()
}
