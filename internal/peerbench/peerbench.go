package peerbench

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/binary"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"math"
	"net"
	"net/http"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
	"github.com/VoidStudioos/bridgemesh/internal/modes"
)

const (
	cmdPing     byte = 0x01
	cmdDownload byte = 0x02
	cmdUpload   byte = 0x03
	cmdDone     byte = 0x04
)

// ModeBenchResult records the real measured performance and stability of one tunnel mode.
type ModeBenchResult struct {
	Rank           int     `json:"rank"`
	Priority       int     `json:"priority"`
	ModeID         string  `json:"mode_id"`
	Name           string  `json:"name"`
	Engine         string  `json:"engine"`
	Direction      string  `json:"direction"` // reverse | direct
	Transport      string  `json:"transport"`
	Cover          string  `json:"cover"`
	Reachable      bool    `json:"reachable"`
	SurvivedDPI    bool    `json:"survived_dpi"`
	DownloadMbps   float64 `json:"download_mbps"`
	UploadMbps     float64 `json:"upload_mbps"`
	AvgRTTMs       float64 `json:"avg_rtt_ms"`
	MinRTTMs       float64 `json:"min_rtt_ms"`
	MaxRTTMs       float64 `json:"max_rtt_ms"`
	JitterMs       float64 `json:"jitter_ms"`
	PacketLossPct  float64 `json:"packet_loss_pct"`
	StabilityScore int     `json:"stability_score"` // 0..100
	Grade          string  `json:"grade"`           // S, A, B, C, FAIL
	TestedAt       string  `json:"tested_at"`
	Error          string  `json:"error,omitempty"`
}

// JobStatus tracks a live sequential priority benchmark run.
type JobStatus struct {
	Running         bool              `json:"running"`
	DirectionFilter string            `json:"direction_filter"`
	CurrentIndex    int               `json:"current_index"`
	TotalModes      int               `json:"total_modes"`
	CurrentModeID   string            `json:"current_mode_id,omitempty"`
	CurrentModeName string            `json:"current_mode_name,omitempty"`
	PeerTarget      string            `json:"peer_target"`
	BestModeID      string            `json:"best_mode_id,omitempty"`
	BestModeName    string            `json:"best_mode_name,omitempty"`
	StartedAt       time.Time         `json:"started_at"`
	FinishedAt      time.Time         `json:"finished_at,omitempty"`
	Results         []ModeBenchResult `json:"results"`
}

// ListenReq asks a peer node to open a temporary benchmark listener.
type ListenReq struct {
	Wire      dataplane.TransportWire `json:"wire"`
	Token     string                  `json:"token"`
	PortHint  int                     `json:"port_hint,omitempty"`
}

// ListenResp returns the bound port of the temporary benchmark listener.
type ListenResp struct {
	Port  int    `json:"port"`
	Error string `json:"error,omitempty"`
}

// DialReq asks a peer node (e.g. Kharej) to dial into this node (Iran) to benchmark a Reverse mode!
type DialReq struct {
	TargetHost   string                  `json:"target_host"`
	TargetPort   int                     `json:"target_port"`
	Wire         dataplane.TransportWire `json:"wire"`
	Token        string                  `json:"token"`
	PayloadBytes int                     `json:"payload_bytes"`
}

var randBlock []byte
var randOnce sync.Once

func getHighEntropyBlock(size int) []byte {
	randOnce.Do(func() {
		randBlock = make([]byte, 2*1024*1024) // 2 MB uncompressible block
		_, _ = rand.Read(randBlock)
	})
	if size <= len(randBlock) {
		return randBlock[:size]
	}
	return randBlock
}

// StartEphemeralServer opens a temporary 20-second listener that serves the benchmark wire protocol.
func StartEphemeralServer(bindHost string, portHint int, wire dataplane.TransportWire, token string) (int, func(), error) {
	if bindHost == "" {
		bindHost = "0.0.0.0"
	}
	var ln net.Listener
	var err error
	if portHint > 0 {
		ln, err = net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, portHint))
	}
	if ln == nil {
		// Pick from dedicated high ephemeral range 39300..39390 first, fallback to :0
		for p := 39300; p <= 39390; p++ {
			if l, e := net.Listen("tcp", fmt.Sprintf("%s:%d", bindHost, p)); e == nil {
				ln = l
				err = nil
				break
			}
		}
		if ln == nil {
			ln, err = net.Listen("tcp", bindHost+":0")
		}
	}
	if err != nil {
		return 0, nil, err
	}
	port := ln.Addr().(*net.TCPAddr).Port
	timer := time.AfterFunc(25*time.Second, func() { _ = ln.Close() })
	cleanup := func() {
		timer.Stop()
		_ = ln.Close()
	}

	go func() {
		defer cleanup()
		for {
			raw, err := ln.Accept()
			if err != nil {
				return
			}
			go serveBenchConn(raw, wire, token)
		}
	}()
	return port, cleanup, nil
}

func serveBenchConn(raw net.Conn, wire dataplane.TransportWire, token string) {
	defer raw.Close()
	conn, _, err := dataplane.WrapAccept(raw, wire, token, 6*time.Second)
	if err != nil {
		return
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(20 * time.Second))

	var cmd [1]byte
	drainBuf := make([]byte, 64*1024)
	for {
		if _, err := io.ReadFull(conn, cmd[:]); err != nil {
			return
		}
		switch cmd[0] {
		case cmdPing:
			var seq [8]byte
			if _, err := io.ReadFull(conn, seq[:]); err != nil {
				return
			}
			var resp [9]byte
			resp[0] = 0x81
			copy(resp[1:], seq[:])
			if _, err := conn.Write(resp[:]); err != nil {
				return
			}
		case cmdDownload:
			var szB [4]byte
			if _, err := io.ReadFull(conn, szB[:]); err != nil {
				return
			}
			total := int(binary.BigEndian.Uint32(szB[:]))
			if total <= 0 || total > 16*1024*1024 {
				total = 1024 * 1024
			}
			blk := getHighEntropyBlock(64 * 1024)
			rem := total
			for rem > 0 {
				chunk := len(blk)
				if rem < chunk {
					chunk = rem
				}
				if _, err := conn.Write(blk[:chunk]); err != nil {
					return
				}
				rem -= chunk
			}
		case cmdUpload:
			var szB [4]byte
			if _, err := io.ReadFull(conn, szB[:]); err != nil {
				return
			}
			total := int(binary.BigEndian.Uint32(szB[:]))
			if total <= 0 || total > 16*1024*1024 {
				return
			}
			start := time.Now()
			rem := total
			for rem > 0 {
				chunk := len(drainBuf)
				if rem < chunk {
					chunk = rem
				}
				n, err := io.ReadFull(conn, drainBuf[:chunk])
				rem -= n
				if err != nil {
					return
				}
			}
			var ack [9]byte
			ack[0] = 0x83
			binary.BigEndian.PutUint64(ack[1:], uint64(time.Since(start).Microseconds()))
			if _, err := conn.Write(ack[:]); err != nil {
				return
			}
		case cmdDone:
			return
		default:
			return
		}
	}
}

// ExecuteClientProbe dials targetHost:targetPort using wire, runs 8 RTT pings + Download + Upload stream test, and computes real metrics.
func ExecuteClientProbe(targetHost string, targetPort int, wire dataplane.TransportWire, token string, payloadBytes int) ModeBenchResult {
	res := ModeBenchResult{TestedAt: time.Now().Format("15:04:05"), Grade: "FAIL"}
	if payloadBytes <= 0 {
		payloadBytes = 1024 * 1024 // 1 MB default per direction (~2 MB total > 3KB DPI gate)
	}
	addr := net.JoinHostPort(targetHost, strconv.Itoa(targetPort))

	// 1. Establish wire-wrapped session
	conn, err := dataplane.WrapDial(addr, wire, token, "", 0, 6*time.Second)
	if err != nil {
		res.Error = err.Error()
		res.PacketLossPct = 100
		return res
	}
	defer conn.Close()
	res.Reachable = true

	// 2. Run 8 application-layer Ping frames for accurate RTT, Jitter, and frame loss
	const samples = 8
	var rtts []float64
	for i := 0; i < samples; i++ {
		_ = conn.SetDeadline(time.Now().Add(3 * time.Second))
		var req [9]byte
		req[0] = cmdPing
		binary.BigEndian.PutUint64(req[1:], uint64(i+1))
		t0 := time.Now()
		if _, err := conn.Write(req[:]); err != nil {
			break
		}
		var resp [9]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil || resp[0] != 0x81 {
			break
		}
		rtts = append(rtts, float64(time.Since(t0).Microseconds())/1000.0)
	}
	if len(rtts) == 0 {
		res.Error = "handshake passed but frame ping dropped (DPI freeze)"
		res.PacketLossPct = 100
		return res
	}
	res.PacketLossPct = float64(samples-len(rtts)) / float64(samples) * 100.0
	minR, maxR, sumR := rtts[0], rtts[0], 0.0
	for _, v := range rtts {
		sumR += v
		if v < minR {
			minR = v
		}
		if v > maxR {
			maxR = v
		}
	}
	res.AvgRTTMs = round2(sumR / float64(len(rtts)))
	res.MinRTTMs = round2(minR)
	res.MaxRTTMs = round2(maxR)
	res.JitterMs = round2(maxR - minR)

	// 3. Real Download Stream Test (>3KB DPI check + Mbps)
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	var dlReq [5]byte
	dlReq[0] = cmdDownload
	binary.BigEndian.PutUint32(dlReq[1:], uint32(payloadBytes))
	dlStart := time.Now()
	if _, err := conn.Write(dlReq[:]); err != nil {
		res.Error = "download request write failed: " + err.Error()
		return res
	}
	rxBuf := make([]byte, 64*1024)
	rem := payloadBytes
	readTotal := 0
	for rem > 0 {
		chunk := len(rxBuf)
		if rem < chunk {
			chunk = rem
		}
		n, err := io.ReadFull(conn, rxBuf[:chunk])
		readTotal += n
		rem -= n
		if err != nil {
			res.Error = fmt.Sprintf("stream reset after %d KB (DPI cut)", readTotal/1024)
			return res
		}
	}
	dlSec := time.Since(dlStart).Seconds()
	if dlSec < 0.0005 {
		dlSec = 0.0005
	}
	res.DownloadMbps = round2((float64(payloadBytes) * 8.0) / (dlSec * 1_000_000))
	res.SurvivedDPI = true

	// 4. Real Upload Stream Test (Mbps)
	_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
	var ulReq [5]byte
	ulReq[0] = cmdUpload
	binary.BigEndian.PutUint32(ulReq[1:], uint32(payloadBytes))
	ulStart := time.Now()
	if _, err := conn.Write(ulReq[:]); err != nil {
		res.Error = "upload header failed: " + err.Error()
		return res
	}
	txBlk := getHighEntropyBlock(64 * 1024)
	rem = payloadBytes
	for rem > 0 {
		chunk := len(txBlk)
		if rem < chunk {
			chunk = rem
		}
		if _, err := conn.Write(txBlk[:chunk]); err != nil {
			res.Error = "upload stream cut: " + err.Error()
			return res
		}
		rem -= chunk
	}
	var ulAck [9]byte
	if _, err := io.ReadFull(conn, ulAck[:]); err != nil || ulAck[0] != 0x83 {
		res.Error = "upload verify ack failed"
		return res
	}
	ulSec := time.Since(ulStart).Seconds()
	if ulSec < 0.0005 {
		ulSec = 0.0005
	}
	res.UploadMbps = round2((float64(payloadBytes) * 8.0) / (ulSec * 1_000_000))
	_, _ = conn.Write([]byte{cmdDone})

	// 5. Compute realistic Stability Score (0..100) & Grade
	score := 100.0
	score -= res.PacketLossPct * 0.85
	score -= math.Min(35, res.JitterMs*0.35)
	if res.AvgRTTMs > 120 {
		score -= math.Min(15, (res.AvgRTTMs-120)*0.08)
	}
	if res.DownloadMbps < 5 || res.UploadMbps < 5 {
		score -= 15
	}
	if score < 5 {
		score = 5
	}
	res.StabilityScore = int(math.Round(score))
	switch {
	case res.StabilityScore >= 92:
		res.Grade = "S"
	case res.StabilityScore >= 80:
		res.Grade = "A"
	case res.StabilityScore >= 65:
		res.Grade = "B"
	default:
		res.Grade = "C"
	}
	return res
}

// Manager coordinates sequential priority-ordered route scan & speed benchmark jobs.
type Manager struct {
	mu     sync.RWMutex
	status JobStatus
	cancel context.CancelFunc
}

// NewManager creates an idle benchmark job manager.
func NewManager() *Manager {
	return &Manager{}
}

// Status returns a snapshot of the current/last benchmark job.
func (m *Manager) Status() JobStatus {
	m.mu.RLock()
	defer m.mu.RUnlock()
	cp := m.status
	cp.Results = append([]ModeBenchResult(nil), m.status.Results...)
	return cp
}

// Stop cancels a running benchmark job if active.
func (m *Manager) Stop() {
	m.mu.Lock()
	cancel := m.cancel
	m.status.Running = false
	m.mu.Unlock()
	if cancel != nil {
		cancel()
	}
}

// StartJob launches a background sequential priority benchmark against peerAPIAddr (e.g. "176.117.107.180:7788")
// using localPublicIP (e.g. "213.176.79.139") for Reverse callbacks.
func (m *Manager) StartJob(peerAPIAddr, peerToken, localPublicIP, directionFilter string, payloadBytes int) error {
	return m.StartJobWithModes(peerAPIAddr, peerToken, localPublicIP, directionFilter, nil, payloadBytes)
}

// StartJobWithModes launches a sequential priority benchmark restricted to modeIDs when non-empty.
func (m *Manager) StartJobWithModes(peerAPIAddr, peerToken, localPublicIP, directionFilter string, modeIDs []string, payloadBytes int) error {
	peerAPIAddr = strings.TrimSpace(peerAPIAddr)
	if peerAPIAddr == "" {
		return errors.New("آدرس پنل سرور مقابل (Peer Address) تنظیم نشده است")
	}
	m.Stop()

	allow := make(map[string]bool, len(modeIDs))
	for _, id := range modeIDs {
		if trimmed := strings.TrimSpace(id); trimmed != "" {
			allow[trimmed] = true
		}
	}

	// Select runnable modes in strict Priority ascending order
	all := modes.All()
	var selected []modes.ModeSpec
	for _, spec := range all {
		if !spec.NativeRunnable {
			continue
		}
		if len(allow) > 0 {
			if !allow[spec.ID] {
				continue
			}
		} else if directionFilter != "" && directionFilter != "all" && string(spec.NativeDirection) != directionFilter {
			continue
		}
		selected = append(selected, spec)
	}
	sort.SliceStable(selected, func(i, j int) bool {
		return selected[i].Priority < selected[j].Priority
	})
	if len(selected) == 0 {
		return errors.New("هیچ تانلی با این فیلتر پیدا نشد")
	}

	ctx, cancel := context.WithCancel(context.Background())
	m.mu.Lock()
	m.cancel = cancel
	m.status = JobStatus{
		Running:         true,
		DirectionFilter: directionFilter,
		TotalModes:      len(selected),
		PeerTarget:      peerAPIAddr,
		StartedAt:       time.Now(),
		Results:         make([]ModeBenchResult, 0, len(selected)),
	}
	m.mu.Unlock()

	go m.runSequential(ctx, selected, peerAPIAddr, peerToken, localPublicIP, payloadBytes)
	return nil
}

func (m *Manager) runSequential(ctx context.Context, list []modes.ModeSpec, peerAPIAddr, peerToken, localPublicIP string, payloadBytes int) {
	defer func() {
		m.mu.Lock()
		m.status.Running = false
		m.status.CurrentModeID = ""
		m.status.CurrentModeName = ""
		m.status.FinishedAt = time.Now()
		m.mu.Unlock()
	}()

	peerHost := extractHost(peerAPIAddr)
	baseURL := normalizePeerURL(peerAPIAddr)

	for idx, spec := range list {
		if ctx.Err() != nil {
			return
		}
		m.mu.Lock()
		m.status.CurrentIndex = idx + 1
		m.status.CurrentModeID = spec.ID
		m.status.CurrentModeName = spec.Name
		m.mu.Unlock()

		res := m.testOneMode(baseURL, peerHost, peerToken, localPublicIP, spec, payloadBytes)
		res.Priority = spec.Priority
		res.ModeID = spec.ID
		res.Name = spec.Name
		res.Engine = spec.Engine
		res.Direction = spec.Direction
		res.Transport = spec.Transport
		res.Cover = spec.Cover

		m.mu.Lock()
		m.status.Results = append(m.status.Results, res)
		recomputeBestLocked(&m.status)
		m.mu.Unlock()
	}
}

func (m *Manager) testOneMode(baseURL, peerHost, peerToken, localPublicIP string, spec modes.ModeSpec, payloadBytes int) ModeBenchResult {
	tok := "bm-bench-" + strconv.FormatInt(time.Now().UnixNano(), 36)
	client := &http.Client{Timeout: 25 * time.Second}

	if spec.NativeDirection == dataplane.DirectionDirect {
		// Direct (This server -> Remote Peer): ask remote peer to listen, then dial remote peer!
		body, _ := json.Marshal(ListenReq{Wire: spec.NativeWire, Token: tok})
		req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/peer/bench-listen", bytes.NewReader(body))
		req.Header.Set("Content-Type", "application/json")
		if peerToken != "" {
			req.Header.Set("X-Peer-Token", peerToken)
		}
		resp, err := client.Do(req)
		if err != nil {
			return ModeBenchResult{Error: "خطا در ارتباط با پنل سرور مقابل: " + err.Error(), PacketLossPct: 100, Grade: "FAIL", TestedAt: time.Now().Format("15:04:05")}
		}
		var lr ListenResp
		_ = json.NewDecoder(resp.Body).Decode(&lr)
		_ = resp.Body.Close()
		if resp.StatusCode >= 300 || lr.Port <= 0 {
			return ModeBenchResult{Error: "سرور مقابل پورت تست باز نکرد: " + lr.Error, PacketLossPct: 100, Grade: "FAIL", TestedAt: time.Now().Format("15:04:05")}
		}
		return ExecuteClientProbe(peerHost, lr.Port, spec.NativeWire, tok, payloadBytes)
	}

	// Reverse (Remote Peer -> This server): open ephemeral listener locally, ask Remote Peer to dial us!
	callbackHost := strings.TrimSpace(localPublicIP)
	if callbackHost == "" || callbackHost == "0.0.0.0" {
		callbackHost = "127.0.0.1"
	}
	port, cleanup, err := StartEphemeralServer("0.0.0.0", 0, spec.NativeWire, tok)
	if err != nil {
		return ModeBenchResult{Error: "خطا در باز کردن پورت معکوس: " + err.Error(), PacketLossPct: 100, Grade: "FAIL", TestedAt: time.Now().Format("15:04:05")}
	}
	defer cleanup()

	body, _ := json.Marshal(DialReq{
		TargetHost:   callbackHost,
		TargetPort:   port,
		Wire:         spec.NativeWire,
		Token:        tok,
		PayloadBytes: payloadBytes,
	})
	req, _ := http.NewRequest(http.MethodPost, baseURL+"/api/peer/bench-dial", bytes.NewReader(body))
	req.Header.Set("Content-Type", "application/json")
	if peerToken != "" {
		req.Header.Set("X-Peer-Token", peerToken)
	}
	resp, err := client.Do(req)
	if err != nil {
		return ModeBenchResult{Error: "پاسخی از تست معکوس سرور مقابل نیامد: " + err.Error(), PacketLossPct: 100, Grade: "FAIL", TestedAt: time.Now().Format("15:04:05")}
	}
	var remoteRes ModeBenchResult
	_ = json.NewDecoder(resp.Body).Decode(&remoteRes)
	_ = resp.Body.Close()
	// Note: when remote peer (Kharej) ran ExecuteClientProbe against us (Iran), remote's Upload = Kharej->Iran (Iran Download), remote's Download = Iran->Kharej (Iran Upload)!
	remoteRes.DownloadMbps, remoteRes.UploadMbps = remoteRes.UploadMbps, remoteRes.DownloadMbps
	return remoteRes
}

func recomputeBestLocked(st *JobStatus) {
	type scored struct {
		idx   int
		value float64
	}
	var order []scored
	for i, r := range st.Results {
		val := -1.0
		if r.Reachable && r.SurvivedDPI {
			// Weighted composite score: Stability (60%) + Speed (30%) - Latency penalty (10%)
			avgMbps := (r.DownloadMbps + r.UploadMbps) / 2.0
			val = float64(r.StabilityScore)*10.0 + math.Min(500, avgMbps)*0.8 - math.Min(200, r.AvgRTTMs)*0.5
		}
		order = append(order, scored{idx: i, value: val})
	}
	sort.SliceStable(order, func(i, j int) bool {
		return order[i].value > order[j].value
	})
	for rank, item := range order {
		if item.value > 0 {
			st.Results[item.idx].Rank = rank + 1
			if rank == 0 {
				st.BestModeID = st.Results[item.idx].ModeID
				st.BestModeName = st.Results[item.idx].Name
			}
		} else {
			st.Results[item.idx].Rank = 0
		}
	}
}

func normalizePeerURL(addr string) string {
	if strings.HasPrefix(addr, "http://") || strings.HasPrefix(addr, "https://") {
		return strings.TrimRight(addr, "/")
	}
	if ip := net.ParseIP(addr); ip != nil {
		return "http://" + net.JoinHostPort(ip.String(), "7788")
	}
	if !strings.Contains(addr, ":") {
		addr = net.JoinHostPort(addr, "7788")
	}
	return "http://" + addr
}

func extractHost(addr string) string {
	s := strings.TrimPrefix(strings.TrimPrefix(addr, "http://"), "https://")
	if idx := strings.IndexByte(s, '/'); idx >= 0 {
		s = s[:idx]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.Trim(s, "[]")
}

func round2(v float64) float64 {
	return math.Round(v*100) / 100
}
