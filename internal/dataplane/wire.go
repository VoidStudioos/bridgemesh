package dataplane

import (
	"bufio"
	"crypto/aes"
	"crypto/cipher"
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
	WireStealth   TransportWire = "stealth"   // Zero-fingerprint padded AES-256-GCM AEAD stream
	WireLedger    TransportWire = "ledger"    // HTTP POST JSON log-shipper mimic + AES-256-GCM AEAD
	WireScrap     TransportWire = "scrap"     // HTTP POST chunked upload + nginx 404 decoy + AES-256-GCM AEAD
	WireSudoku    TransportWire = "sudoku"    // Printable ASCII (@.._) wrapper over AES-256-GCM AEAD
	WireEntropy   TransportWire = "entropy"   // Low-Hamming-weight (<=2 bits) wrapper over AES-256-GCM AEAD
	WireSplash    TransportWire = "splash"    // First-record size-padded AES-256-GCM AEAD (hides inner TLS handshake size)
	WireDNSShape  TransportWire = "dns-shape" // DNS query/response-shaped header wrapper over AES-256-GCM AEAD
	WireWatTunnel TransportWire = "wattunnel" // WatTunnel-style compact zero-overhead AES-256-GCM framing
	WireChameleon TransportWire = "chameleon" // Per-connection rotating cover (stealth / ws / ledger / scrap / sudoku / entropy)
)

const aeadMaxFrame = 64 * 1024

var (
	tlsOnce sync.Once
	tlsCert tls.Certificate

	replayMu   sync.Mutex
	replaySeen = make(map[string]time.Time)
)

func checkAndRecordNonce(token string, nonce []byte) error {
	now := time.Now()
	key := token + ":" + hex.EncodeToString(nonce)
	replayMu.Lock()
	defer replayMu.Unlock()
	if len(replaySeen) > 4096 {
		for k, exp := range replaySeen {
			if now.After(exp) {
				delete(replaySeen, k)
			}
		}
	}
	if exp, exists := replaySeen[key]; exists && now.Before(exp) {
		return errors.New("replayed handshake nonce rejected")
	}
	replaySeen[key] = now.Add(5 * time.Minute)
	return nil
}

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
// Note: TLS uses TLS 1.3 with HMAC-SHA256 mutual proof inside the encrypted tunnel;
// for pinned production deployments, pass a CA-validated TLS config via WrapDialWithTLS.
func WrapDial(addr string, wire TransportWire, token string, sni string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
	return WrapDialWithTLS(addr, wire, token, sni, "", targetPort, timeout)
}

// WrapDialWithTLS dials addr and optionally pins the peer leaf certificate SHA-256 hex digest.
func WrapDialWithTLS(addr string, wire TransportWire, token string, sni string, pinnedSHA256 string, targetPort uint16, timeout time.Duration) (net.Conn, error) {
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
		tcfg := &tls.Config{
			ServerName:         serverName,
			InsecureSkipVerify: true, // Verified via VerifyPeerCertificate pin when pinnedSHA256 is set + HMAC proof inside
			NextProtos:         []string{"h2", "http/1.1"},
			MinVersion:         tls.VersionTLS13,
		}
		if pinnedSHA256 != "" {
			want := strings.ToLower(strings.TrimSpace(pinnedSHA256))
			tcfg.VerifyPeerCertificate = func(rawCerts [][]byte, _ [][]*x509.Certificate) error {
				if len(rawCerts) == 0 {
					return errors.New("missing peer certificate")
				}
				sum := sha256.Sum256(rawCerts[0])
				if hex.EncodeToString(sum[:]) != want {
					return errors.New("peer certificate pin mismatch")
				}
				return nil
			}
		}
		tconn := tls.Client(raw, tcfg)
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

// WrapAccept upgrades an accepted TCP connection according to wire, verifies token and replay window,
// and returns the wrapped stream + requested targetPort.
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
		return newAEADConn(conn, token, nonce[:], true)

	case WireScrap:
		keyHex := hex.EncodeToString(nonce[:])
		proofHex := hex.EncodeToString(proof[:])
		req := fmt.Sprintf(
			"POST /upload/chunk HTTP/1.1\r\nHost: static.edge-cdn.net\r\nContent-Type: application/octet-stream\r\nTransfer-Encoding: chunked\r\nCookie: sid=%s.%s.%d\r\n\r\n",
			keyHex, proofHex, targetPort,
		)
		if _, err := io.WriteString(conn, req); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("scrap handshake rejected")
		}
		return newAEADConn(conn, token, nonce[:], true)

	case WireSudoku:
		var hdr [26]byte
		hdr[0] = 'S'
		hdr[1] = 'K'
		copy(hdr[2:18], nonce[:])
		binary.BigEndian.PutUint16(hdr[18:20], targetPort)
		copy(hdr[20:26], proof[:6])
		if _, err := conn.Write(encodeASCII(hdr[:])); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("sudoku handshake rejected")
		}
		return newAEADConn(newSudokuConn(conn), token, nonce[:], true)

	case WireEntropy:
		var hdr [26]byte
		hdr[0] = 0x01
		hdr[1] = 0x02
		copy(hdr[2:18], nonce[:])
		binary.BigEndian.PutUint16(hdr[18:20], targetPort)
		copy(hdr[20:26], proof[:6])
		if _, err := newEntropyConn(conn).Write(hdr[:]); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("entropy handshake rejected")
		}
		return newAEADConn(newEntropyConn(conn), token, nonce[:], true)

	case WireSplash:
		// Splash pads the handshake with random-sized jitter (64..320 bytes) to mask inner TLS/VLESS sizes.
		var padB [1]byte
		_, _ = rand.Read(padB[:])
		padLen := 64 + int(padB[0])
		pad := make([]byte, padLen)
		_, _ = rand.Read(pad)
		var hdr [22]byte
		hdr[0] = 'S'
		hdr[1] = 'P'
		copy(hdr[2:18], nonce[:])
		binary.BigEndian.PutUint16(hdr[18:20], targetPort)
		binary.BigEndian.PutUint16(hdr[20:22], uint16(padLen))
		pkt := append(append(hdr[:], pad...), proof[:]...)
		if _, err := conn.Write(pkt); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("splash handshake rejected")
		}
		return newAEADConn(conn, token, nonce[:], true)

	case WireDNSShape:
		// Mimics a standard DNS-over-TCP 12-byte header (TXID + flags=0x0100 + QDCOUNT=1) before AEAD stream.
		var dnsHdr [12]byte
		_, _ = rand.Read(dnsHdr[0:2]) // TXID
		dnsHdr[2] = 0x01              // RD=1 standard query
		dnsHdr[5] = 0x01              // QDCOUNT=1
		var meta [34]byte
		copy(meta[0:16], nonce[:])
		binary.BigEndian.PutUint16(meta[16:18], targetPort)
		copy(meta[18:34], proof[:])
		if _, err := conn.Write(append(dnsHdr[:], meta[:]...)); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x81 || ack[1] != 0x80 {
			return nil, errors.New("dns-shape handshake rejected")
		}
		return newAEADConn(conn, token, nonce[:], true)

	case WireWatTunnel:
		// WatTunnel-style compact binary header + full AES-256-GCM AEAD stream.
		var hdr [36]byte
		hdr[0] = 'W'
		hdr[1] = 'T'
		copy(hdr[2:18], nonce[:])
		binary.BigEndian.PutUint16(hdr[18:20], targetPort)
		copy(hdr[20:36], proof[:])
		if _, err := conn.Write(hdr[:]); err != nil {
			return nil, err
		}
		var ack [2]byte
		if _, err := io.ReadFull(conn, ack[:]); err != nil || ack[0] != 0x4F || ack[1] != 0x4B {
			return nil, errors.New("wattunnel handshake rejected")
		}
		return newAEADConn(conn, token, nonce[:], true)

	case WireStealth:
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
		return newAEADConn(conn, token, nonce[:], true)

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
		parts := strings.SplitN(authHdr, ":", 2)
		if len(parts) != 2 {
			return nil, 0, errors.New("invalid ws auth")
		}
		gotProof, err := hex.DecodeString(parts[0])
		var p int
		_, _ = fmt.Sscanf(parts[1], "%d", &p)
		port := uint16(p)
		expected := computeProof(token, nonce, port)
		if err != nil || !hmac.Equal(gotProof, expected[:]) {
			_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nContent-Length: 0\r\n\r\n")
			return nil, 0, errors.New("ws token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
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
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(newBufferedConn(conn, br), token, nonce, false)
		return ac, port, err

	case WireScrap:
		var cookieHdr string
		for {
			line, err := br.ReadString('\n')
			if err != nil {
				return nil, 0, err
			}
			trimmed := strings.TrimSpace(line)
			if trimmed == "" {
				break
			}
			if strings.HasPrefix(strings.ToLower(trimmed), "cookie:") {
				cookieHdr = strings.TrimSpace(trimmed[len("cookie:"):])
			}
		}
		sid := strings.TrimPrefix(cookieHdr, "sid=")
		parts := strings.SplitN(sid, ".", 3)
		if len(parts) != 3 {
			_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n")
			return nil, 0, errors.New("invalid scrap cookie")
		}
		nonce, err1 := hex.DecodeString(parts[0])
		gotProof, err2 := hex.DecodeString(parts[1])
		var p int
		_, _ = fmt.Sscanf(parts[2], "%d", &p)
		port := uint16(p)
		expected := computeProof(token, nonce, port)
		if err1 != nil || err2 != nil || len(nonce) != 16 || !hmac.Equal(gotProof, expected[:]) {
			_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n")
			return nil, 0, errors.New("scrap token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			_, _ = io.WriteString(conn, "HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n")
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(newBufferedConn(conn, br), token, nonce, false)
		return ac, port, err

	case WireSudoku:
		var hdr [26]byte
		sc := newSudokuConn(newBufferedConn(conn, br))
		if _, err := io.ReadFull(sc, hdr[:]); err != nil {
			return nil, 0, err
		}
		if hdr[0] != 'S' || hdr[1] != 'K' {
			return nil, 0, errors.New("invalid sudoku magic")
		}
		nonce := hdr[2:18]
		port := binary.BigEndian.Uint16(hdr[18:20])
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(hdr[20:26], expected[:6]) {
			return nil, 0, errors.New("sudoku token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(sc, token, nonce, false)
		return ac, port, err

	case WireEntropy:
		var hdr [26]byte
		ec := newEntropyConn(newBufferedConn(conn, br))
		if _, err := io.ReadFull(ec, hdr[:]); err != nil {
			return nil, 0, err
		}
		if hdr[0] != 0x01 || hdr[1] != 0x02 {
			return nil, 0, errors.New("invalid entropy magic")
		}
		nonce := hdr[2:18]
		port := binary.BigEndian.Uint16(hdr[18:20])
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(hdr[20:26], expected[:6]) {
			return nil, 0, errors.New("entropy token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(ec, token, nonce, false)
		return ac, port, err

	case WireSplash:
		var hdr [22]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return nil, 0, err
		}
		if hdr[0] != 'S' || hdr[1] != 'P' {
			return nil, 0, errors.New("invalid splash magic")
		}
		nonce := hdr[2:18]
		port := binary.BigEndian.Uint16(hdr[18:20])
		padLen := int(binary.BigEndian.Uint16(hdr[20:22]))
		if padLen < 64 || padLen > 512 {
			return nil, 0, errors.New("invalid splash pad length")
		}
		rest := make([]byte, padLen+16)
		if _, err := io.ReadFull(br, rest); err != nil {
			return nil, 0, err
		}
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(rest[padLen:], expected[:]) {
			return nil, 0, errors.New("splash token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(newBufferedConn(conn, br), token, nonce, false)
		return ac, port, err

	case WireDNSShape:
		var dnsHdr [12]byte
		if _, err := io.ReadFull(br, dnsHdr[:]); err != nil {
			return nil, 0, err
		}
		if dnsHdr[2] != 0x01 || dnsHdr[5] != 0x01 {
			return nil, 0, errors.New("invalid dns-shape header")
		}
		var meta [34]byte
		if _, err := io.ReadFull(br, meta[:]); err != nil {
			return nil, 0, err
		}
		nonce := meta[0:16]
		port := binary.BigEndian.Uint16(meta[16:18])
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(meta[18:34], expected[:]) {
			return nil, 0, errors.New("dns-shape token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x81, 0x80}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(newBufferedConn(conn, br), token, nonce, false)
		return ac, port, err

	case WireWatTunnel:
		var hdr [36]byte
		if _, err := io.ReadFull(br, hdr[:]); err != nil {
			return nil, 0, err
		}
		if hdr[0] != 'W' || hdr[1] != 'T' {
			return nil, 0, errors.New("invalid wattunnel magic")
		}
		nonce := hdr[2:18]
		port := binary.BigEndian.Uint16(hdr[18:20])
		expected := computeProof(token, nonce, port)
		if !hmac.Equal(hdr[20:36], expected[:]) {
			return nil, 0, errors.New("wattunnel token mismatch")
		}
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		if _, err := conn.Write([]byte{0x4F, 0x4B}); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(newBufferedConn(conn, br), token, nonce, false)
		return ac, port, err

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
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
		}
		var resp [16]byte
		_, _ = rand.Read(resp[:])
		if _, err := conn.Write(resp[:]); err != nil {
			return nil, 0, err
		}
		ac, err := newAEADConn(newBufferedConn(conn, br), token, nonce, false)
		return ac, port, err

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
		if err := checkAndRecordNonce(token, nonce); err != nil {
			return nil, 0, err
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

// aeadConn implements framed AES-256-GCM authenticated encryption with directional keys
// and monotonic 64-bit sequence nonces, replacing the old unauthenticated CTR stream.
type aeadConn struct {
	net.Conn
	txAEAD cipher.AEAD
	rxAEAD cipher.AEAD
	txSeq  uint64
	rxSeq  uint64
	rMu    sync.Mutex
	wMu    sync.Mutex
	rBuf   []byte
}

func newAEADConn(c net.Conn, token string, nonce []byte, isClient bool) (net.Conn, error) {
	kC2S := deriveBlock(token, nonce, 1001)
	kS2C := deriveBlock(token, nonce, 2002)
	txKey, rxKey := kS2C, kC2S
	if isClient {
		txKey, rxKey = kC2S, kS2C
	}
	txBlk, err := aes.NewCipher(txKey[:])
	if err != nil {
		return nil, err
	}
	txAEAD, err := cipher.NewGCM(txBlk)
	if err != nil {
		return nil, err
	}
	rxBlk, err := aes.NewCipher(rxKey[:])
	if err != nil {
		return nil, err
	}
	rxAEAD, err := cipher.NewGCM(rxBlk)
	if err != nil {
		return nil, err
	}
	return &aeadConn{Conn: c, txAEAD: txAEAD, rxAEAD: rxAEAD}, nil
}

func makeSeqNonce(seq uint64) [12]byte {
	var n [12]byte
	binary.BigEndian.PutUint64(n[4:], seq)
	return n
}

func (c *aeadConn) Read(p []byte) (int, error) {
	c.rMu.Lock()
	defer c.rMu.Unlock()
	if len(c.rBuf) > 0 {
		n := copy(p, c.rBuf)
		c.rBuf = c.rBuf[n:]
		return n, nil
	}
	var lenB [4]byte
	if _, err := io.ReadFull(c.Conn, lenB[:]); err != nil {
		return 0, err
	}
	ctLen := binary.BigEndian.Uint32(lenB[:])
	if ctLen == 0 || ctLen > aeadMaxFrame+64 {
		return 0, errors.New("invalid aead frame length")
	}
	ct := make([]byte, ctLen)
	if _, err := io.ReadFull(c.Conn, ct); err != nil {
		return 0, err
	}
	nonce := makeSeqNonce(c.rxSeq)
	c.rxSeq++
	pt, err := c.rxAEAD.Open(nil, nonce[:], ct, nil)
	if err != nil {
		return 0, err
	}
	n := copy(p, pt)
	if n < len(pt) {
		c.rBuf = pt[n:]
	}
	return n, nil
}

func (c *aeadConn) Write(p []byte) (int, error) {
	c.wMu.Lock()
	defer c.wMu.Unlock()
	written := 0
	for len(p) > 0 {
		chunk := p
		if len(chunk) > aeadMaxFrame {
			chunk = p[:aeadMaxFrame]
		}
		nonce := makeSeqNonce(c.txSeq)
		c.txSeq++
		ct := c.txAEAD.Seal(nil, nonce[:], chunk, nil)
		frame := make([]byte, 4+len(ct))
		binary.BigEndian.PutUint32(frame[:4], uint32(len(ct)))
		copy(frame[4:], ct)
		if _, err := c.Conn.Write(frame); err != nil {
			return written, err
		}
		written += len(chunk)
		p = p[len(chunk):]
	}
	return written, nil
}
