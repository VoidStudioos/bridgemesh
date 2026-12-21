package bundle

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"strings"
	"time"
)

const (
	Prefix        = "bm1_"
	DefaultMaxAge = 24 * time.Hour
)

// Payload contains the connection parameters encoded into a one-line pairing bundle.
type Payload struct {
	Version      int      `json:"v"`
	HubAddr      string   `json:"hub_addr"`
	Driver       string   `json:"driver"`
	Transport    string   `json:"transport"`
	ControlPort  int      `json:"control_port"`
	ForwardPorts []string `json:"forward_ports"`
	Token        string   `json:"token"`
	Nonce        string   `json:"nonce,omitempty"`
	CreatedAt    int64    `json:"ts"`
}

// GenerateToken returns a cryptographically random hex token.
func GenerateToken(nBytes int) (string, error) {
	b := make([]byte, nBytes)
	if _, err := rand.Read(b); err != nil {
		return "", err
	}
	return hex.EncodeToString(b), nil
}

// Encode serializes and signs a pairing bundle into a `bm1_<payload>.<sig>` string.
func Encode(p Payload, secret string) (string, error) {
	if p.Version == 0 {
		p.Version = 1
	}
	if p.CreatedAt == 0 {
		p.CreatedAt = time.Now().Unix()
	}
	if p.Nonce == "" {
		if n, err := GenerateToken(8); err == nil {
			p.Nonce = n
		}
	}
	raw, err := json.Marshal(p)
	if err != nil {
		return "", err
	}
	encoded := base64.RawURLEncoding.EncodeToString(raw)
	sig := sign(encoded, secret)
	return Prefix + encoded + "." + sig, nil
}

// Decode verifies and parses a `bm1_...` pairing bundle using DefaultMaxAge.
func Decode(s string, secret string) (Payload, error) {
	return DecodeWithMaxAge(s, secret, DefaultMaxAge)
}

// DecodeWithMaxAge verifies signature, format, and optional TTL against replay attacks.
func DecodeWithMaxAge(s string, secret string, maxAge time.Duration) (Payload, error) {
	var p Payload
	s = strings.TrimSpace(s)
	if !strings.HasPrefix(s, Prefix) {
		return p, errors.New("invalid bundle prefix: expected bm1_")
	}
	body := strings.TrimPrefix(s, Prefix)
	parts := strings.SplitN(body, ".", 2)
	if len(parts) != 2 {
		return p, errors.New("invalid bundle format")
	}
	expected := sign(parts[0], secret)
	if secret != "" && !hmac.Equal([]byte(parts[1]), []byte(expected)) {
		return p, errors.New("invalid bundle signature")
	}
	raw, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return p, err
	}
	if err := json.Unmarshal(raw, &p); err != nil {
		return p, err
	}
	if maxAge > 0 && p.CreatedAt > 0 {
		age := time.Since(time.Unix(p.CreatedAt, 0))
		if age > maxAge {
			return p, errors.New("bundle expired")
		}
		if age < -5*time.Minute {
			return p, errors.New("bundle timestamp is in the future")
		}
	}
	return p, nil
}

func sign(data, secret string) string {
	mac := hmac.New(sha256.New, []byte(secret))
	mac.Write([]byte(data))
	return base64.RawURLEncoding.EncodeToString(mac.Sum(nil)[:12])
}
