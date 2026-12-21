package bundle

import (
	"testing"
	"time"
)

func TestEncodeDecodeAndTTL(t *testing.T) {
	b, err := Encode(Payload{
		HubAddr:     "213.176.79.139",
		Driver:      "backhaul",
		Transport:   "tcpmux",
		ControlPort: 3080,
		Token:       "tok",
	}, "sec")
	if err != nil {
		t.Fatalf("encode: %v", err)
	}
	p, err := Decode(b, "sec")
	if err != nil || p.Nonce == "" {
		t.Fatalf("decode failed: %v", err)
	}
	if _, err := Decode(b, "wrong"); err == nil {
		t.Fatalf("expected signature mismatch")
	}

	expired, err := Encode(Payload{
		HubAddr:   "1.2.3.4",
		CreatedAt: time.Now().Add(-48 * time.Hour).Unix(),
	}, "sec")
	if err != nil {
		t.Fatalf("encode expired: %v", err)
	}
	if _, err := DecodeWithMaxAge(expired, "sec", 24*time.Hour); err == nil {
		t.Fatalf("expected expired bundle error")
	}
}
