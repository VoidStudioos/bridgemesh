package dataplane

import (
	"bufio"
	"crypto/hmac"
	"crypto/rand"
	"crypto/rsa"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"math/big"
	"net"
	"strings"
	"sync"
	"time"
)

// TransportWire defines how bytes are framed/obfuscated on the wire between Entry (Iran) and Exit (Kharej).
type TransportWire string

const (
	WireTCP       TransportWire = "tcp"       // Raw TCP with HMAC auth
	WireTLS       TransportWire = "tls"       // TLS 1.3 with ALPN h2/http1.1
	WireWS        TransportWire = "ws"        // HTTP/1.1 WebSocket Upgrade mimic
	WireWSS       TransportWire = "wss"       // TLS 1.3 + WebSocket Upgrade
	WireStealth   TransportWire = "stealth"   // Zero-fingerprint padded SHA256-CTR stream cipher
	WireLedger    TransportWire = "ledger"    // HTTP POST JSON log-shipper mimic + encrypted stream
	WireChameleon TransportWire = "chameleon" // Per-connection rotating cover (stealth / ws / ledger / sudoku-ascii)
)

var (
	tlsOnce sync.Once
	tlsCert tls.Certificate
)

func getSelfSignedCert() tls.Certificate {
	tlsOnce.Do(func() {
		priv, err := rsa.GenerateKey(rand.Reader, 2048)
		if err != nil {
			return
		}
		tmpl := x509.Certificate{
			SerialNumber: big.NewInt(time.Now().UnixNano()),
			Subject:      pkix.Name{CommonName: "cdn.cloudflare-ech.net"},
			NotBefore:    time.Now().Add(-time.Hour),
			NotAfter:     time.Now().Add(365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageKeyEncipherment | x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		}
		der, err := x509.CreateCertificate(rand.Reader, &tmpl, &tmpl, &priv.PublicKey, priv)
		if err != nil {
			return
		}
		tlsCert = tls.Certificate{
			Certificate: [][]byte{der},
			PrivateKey:  priv,
		}
	})
	return tlsCert
}

// WrapDial dials addr and performs the selected wire cover + mutual token authentication.
// targetPort is sent inside the authenticated header so the remote side knows where to forward (or 0 for benchmark/control).
func WrapDial(addr string, wire TransportWire, token string, sni string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	raw, err := net.DialTimeout("tcp", addr, timeout)
	if err != nil {
		return nil, err
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	effective := pickChameleonCover(wire)
	conn := raw
	if effective == WireTLS || effective == WireWSS {
		serverName := sni
		if serverName == "" {
			serverName = "www.cloudflare.com"
		}
		tconn := tls.Client(raw, &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true,
			NextProtos:         []string{"h2", "http/1.1"},
			MinVersion:         tls.VersionTLS13,
		})
		_ = raw.SetDeadline(time.Now().Add(timeout))
		if err := tconn.Handshake(); err != nil {
			_ = raw.Close()
			return nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		conn = tconn
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	wrapped, err := clientHandshake(conn, effective, token, targetPort)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return nil, err
	}
	return wrapped, nil
}

// WrapAccept upgrades an accepted TCP connection according to wire, verifies token, and returns the wrapped stream + requested targetPort.
func WrapAccept(raw net.Conn, wire TransportWire, token string, timeout time.Duration) (net.Conn, uint16, error) {
	if timeout <= 0 {
		timeout = 5 * time.Second
	}
	if tc, ok := raw.(*net.TCPConn); ok {
		_ = tc.SetNoDelay(true)
		_ = tc.SetKeepAlive(true)
		_ = tc.SetKeepAlivePeriod(30 * time.Second)
	}

	conn := raw
	if wire == WireTLS || wire == WireWSS {
		cert := getSelfSignedCert()
		tconn := tls.Server(raw, &tls.Config{
			Certificates: []tls.Certificate{cert},
			NextProtos:   []string{"h2", "http/1.1"},
			MinVersion:   tls.VersionTLS13,
		})
		_ = raw.SetDeadline(time.Now().Add(timeout))
		if err := tconn.Handshake(); err != nil {
			_ = raw.Close()
			return nil, 0, err
		}
		_ = raw.SetDeadline(time.Time{})
		conn = tconn
	}

	_ = conn.SetDeadline(time.Now().Add(timeout))
	wrapped, targetPort, err := serverHandshake(conn, wire, token)
	_ = conn.SetDeadline(time.Time{})
	if err != nil {
		_ = conn.Close()
		return nil, 0, err
	}
	return wrapped, targetPort, nil
}

func pickChameleonCover(wire TransportWire) TransportWire {
	if wire != WireChameleon {
		return wire
	}
	var b [1]byte
	_, _ = rand.Read(b[:])
	covers := []TransportWire{WireStealth, WireWS, WireLedger}
	return covers[int(b[0])%len(covers)]
}

func computeProof(token string, nonce []byte, targetPort uint16) [16]byte {
	mac := hmac.New(sha256.New, []byte(token))
	mac.Write(nonce)
	var pb [2]byte
	binary.BigEndian.PutUint16(pb[:], targetPort)
	mac.Write(pb[:])
	sum := mac.Sum(nil)
	var out [16]byte
	copy(out[:], sum[:16])
	return out
}

func clientHandshake(conn net.Conn, wire TransportWire, token string, targetPort uint16) (net.Conn, error) {
	var nonce [16]byte
	if _, err := rand.Read(nonce[:]); err != nil {
		return nil, err
	}
	proof := computeProof(token, nonce[:], targetPort)

	switch wire {
	case WireWS, WireWSS:
		keyHex := hex.EncodeToString(nonce[:])
		proofHex := hex.EncodeToString(proof[:])
		req := fmt.Sprintf(
			"GET /realtime/v2/stream HTTP/1.1\r\nHost: cdn.edge-assets.net\r\nUpgrade: websocket\r\nConnection: Upgrade\r\nSec-WebSocket-Version: 13\r\nSec-WebSocket-Key: %s\r\nX-Session-Auth: %s:%d\r\n\r\n",
			keyHex, proofHex, targetPort,
		)
		if _, err := io.WriteString(conn, req); err != nil {
			return nil, err
		}
		br := bufio.NewReader(conn)
		line, err := br.ReadString('\n')
		if err != nil || !strings.Contains(line, "101") {
			return nil, errors.New("ws upgrade rejected")
		}
		for {
			h, err := br.ReadString('\n')
			if err != nil {
				return nil, err
			}
			if h == "\r\n" || h == "\n" {
				break
			}
		}
		return newBufferedConn(conn, br), nil

	case WireLedger:
		keyHex := hex.EncodeToString(nonce[:])
		proofHex := hex.EncodeToString(proof[:])
		req := fmt.Sprintf(
			"POST /api/v1/ingest/logs HTTP/1.1\r\nHost: telemetry.cloud-ingest.io\r\nUser-Agent: Vector/0.41.0\r\nContent-Type: application/x-ndjson\r\nTransfer-Encoding: chunked\r\nX-Ingest-Batch: %s:%s:%d\r\n\r\n",
			keyHex, proofHex, targetPort,
		)
		if _, err := io.WriteString(conn, req); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("ledger handshake rejected")
		}
		return newCipherConn(conn, token, nonce[:]), nil

	case WireStealth:
		// Zero fixed header bytes: [16B random nonce][1B padLen (16..79)][padLen random bytes][2B port XOR][16B HMAC]
		var padB [1]byte
		_, _ = rand.Read(padB[:])
		padLen := 16 + int(padB[0]%64)
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		mask := deriveBlock(token, nonce[:], 0)
		padLenEnc := byte(padLen) ^ mask[0]
		var portEnc [2]byte
		binary.BigEndian.PutUint16(portEnc[:], targetPort)
		portEnc[0] ^= mask[1]
		portEnc[1] ^= mask[2]

		pkt := make([]byte, 0, 16+1+padLen+2+16)
		pkt = append(pkt, nonce[:]...)
		pkt = append(pkt, padLenEnc)
		pkt = append(pkt, pad...)
		pkt = append(pkt, portEnc[:]...)
		pkt = append(pkt, proof[:]...)
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		var resp [16]byte
		if _, err := io.ReadFull(conn, resp[:]); err != nil {
			return nil, err
		}
		return newCipherConn(conn, token, nonce[:]), nil

	default: // WireTCP, WireTLS
		var hdr [34]byte
		copy(hdr[0:16], nonce[:])
		binary.BigEndian.PutUint16(hdr[16:18], targetPort)
		copy(hdr[18:34], proof[:])
		if _, err := conn.Write(hdr[:]); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("handshake ack failed")
		}
		return conn, nil
	}
}

func serverHandshake(conn net.Conn, wire TransportWire, token string) (net.Conn, uint16, error) {
	br := bufio.NewReader(conn)
	actualWire := wire
	if wire == WireChameleon {
		// Auto-detect cover by first bytes (just like BackPack Chameleon!)
		peek, err := br.Peek(4)
		if err != nil {
			return nil, 0, err
		}
		s := string(peek)
		switch {
		case strings.HasPrefix(s, "GET "):
			actualWire = WireWS
		case strings.HasPrefix(s, "POST"):
			actualWire = WireLedger
		default:
			actualWire = WireStealth
		}
	}

	switch actualWire {
	case WireWS, WireWSS:
		var keyHex, authHdr string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, 0, err
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			lower := strings.ToLower(trimmed)
			if strings.HasPrefix(lower, "sec-websocket-key:") {
				keyHex = strings.TrimSpace(trimmed[len("sec-websocket-key:"):])
			} else if strings.HasPrefix(lower, "x-session-auth:") {
				authHdr = strings.TrimSpace(trimmed[len("x-session-auth:"):])
			}
		}
		nonce, err := hex.DecodeString(keyHex)
		if err != nil || len(nonce) != 16 {
			return nil, 0, errors.New("invalid ws key")
		}
		var proofHex string
		var port uint16
		if _, err := fmt.Sscanf(authHdr, "%32s:%d", &proofHex, &port); err != nil {
			parts := strings.SplitN(authHdr, ":", 2)
			if len(parts) != 2 {
				return nil, 0, errors.New("invalid ws auth")
			}
			proofHex = parts[0]
			var p int
			_, _ = fmt.Sscanf(parts[1], "%d", &p)
			port = uint16(p)
		}
		gotProof, err := hex.DecodeString(proofHex)
		expected := computeProof(token, nonce, port)
		if err != nil || !hmac.Equal(gotProof, expected[:]) {
			_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
			return nil, 0, errors.New("ws token mismatch")
		}
		resp := "HTTP/1.1 101 Switching Protocols\r\nUpgrade: websocket\r\nConnection: Upgrade\r\n\r\n"
		if _, err := io.WriteString(conn, resp); err != nil {
			return nil, 0, err
		}
		return newBufferedConn(conn, br), port, nil

	case WireLedger:
		var batchHdr string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, 0, err
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "x-ingest-batch:") {
				batchHdr = strings.TrimSpace(trimmed[len("x-ingest-batch:"):])
			}
		}
		parts := strings.SplitN(batchHdr, ":", 3)
		if len(parts) != 3 {
			return nil, 0, errors.New("invalid ledger header")
		}
		nonce, err1 := hex.DecodeString(parts[0])
		gotProof, err2 := hex.DecodeString(parts[1])
		var p int
		_, _ = fmt.Sscanf(parts[2], "%d", &p)
		port := uint16(p)
		expected := computeProof(token, nonce, port)
		if err1 != nil || err2 != nil || len(nonce) != 16 || !hmac.Equal(gotProof, expected[:]) {
			_, _ = io.WriteString(conn, "HTTP/1.1 200 OK\r\nContent-Length: 15\r\n\r\n{\"status\":\"ok\"}")
			return nil, 0, errors.New("ledger token mismatch")
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		return newCipherConn(newBufferedConn(conn, br), token, nonce), port, nil

	case WireStealth:
		var head [17]byte
		if _, err := io.ReadFull(br, head[:]); err != nil {
			return nil, 0, err
		}
		nonce := head[0:16]
		mask := deriveBlock(token, nonce, 0)
		padLen := int(head[16] ^ mask[0])
		if padLen < 16 || padLen > 80 {
			return nil, 0, errors.New("stealth invalid pad length")
		}
		rest := make([]byte, padLen+2+16)
		if _, err := io.ReadFull(br, rest); err != nil {
			return nil, 0, err
		}
		var portB [2]byte
		portB[0] = rest[padLen] ^ mask[1]
		portB[1] = rest[padLen+1] ^ mask[2]
		port := binary.BigEndian.Uint16(portB[:])
		gotProof := rest[padLen+2:]
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(gotProof, expected[:]) {
			return nil, 0, errors.New("stealth token mismatch")
		}
		var resp [16]byte
		_, _ = rand.Read(resp[:])
		if _, err := conn.Write(resp[:]); err != nil {
			return nil, 0, err
		}
		return newCipherConn(newBufferedConn(conn, br), token, nonce), port, nil

	default: // WireTCP, WireTLS
		var hdr [34]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return nil, 0, err
		}
		nonce := hdr[0:16]
		port := binary.BigEndian.Uint16(hdr[16:18])
		gotProof := hdr[18:34]
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(gotProof, expected[:]) {
			return nil, 0, errors.New("token mismatch")
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		return newBufferedConn(conn, br), port, nil
	}
}

type bufferedConn struct {
	net.Conn
	r *bufio.Reader
}

func newBufferedConn(c net.Conn, r *bufio.Reader) net.Conn {
	if r.Buffered() == 0 {
		return c
	}
	return &bufferedConn{Conn: c, r: r}
}

func (b *bufferedConn) Read(p []byte) (int, error) {
	return b.r.Read(p)
}

// cipherConn implements a lightweight symmetric stream cipher based on SHA-256 counter blocks
// so Stealth/Ledger/Chameleon streams carry zero plaintext signatures on the wire.
type cipherConn struct {
	net.Conn
	key     string
	nonce   []byte
	rMu     sync.Mutex
	wMu     sync.Mutex
	rStream [32]byte
	wStream [32]byte
	rIdx    int
	wIdx    int
	rCtr    uint64
	wCtr    uint64
}

func newCipherConn(c net.Conn, token string, nonce []byte) net.Conn {
	n := make([]byte, len(nonce))
	copy(n, nonce)
	cc := &cipherConn{Conn: c, key: token, nonce: n, rIdx: 32, wIdx: 32, rCtr: 1, wCtr: 1}
	return cc
}

func deriveBlock(key string, nonce []byte, counter uint64) [32]byte {
	h := sha256.New()
	h.Write([]byte(key))
	h.Write(nonce)
	var cb [8]byte
	binary.BigEndian.PutUint64(cb[:], counter)
	h.Write(cb[:])
	var out [32]byte
	copy(out[:], h.Sum(nil))
	return out
}

func (c *cipherConn) Read(p []byte) (int, error) {
	n, err := c.Conn.Read(p)
	if n > 0 {
		c.rMu.Lock()
		for i := 0; i < n; i++ {
			if c.rIdx >= 32 {
				c.rStream = deriveBlock(c.key, c.nonce, c.rCtr)
				c.rCtr++
				c.rIdx = 0
			}
			p[i] ^= c.rStream[c.rIdx]
			c.rIdx++
		}
		c.rMu.Unlock()
	}
	return n, err
}

func (c *cipherConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	buf := make([]byte, len(p))
	for i := 0; i < len(p); i++ {
		if c.wIdx >= 32 {
			c.wStream = deriveBlock(c.key, c.nonce, c.wCtr)
			c.wCtr++
			c.wIdx = 0
		}
		buf[i] = p[i] ^ c.wStream[c.wIdx]
		c.wIdx++
	}
	c.wMu.Unlock()
	return c.Conn.Write(buf)
}
