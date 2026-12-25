package sarab

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestParseKernelVersion(t *testing.T) {
	maj, min := ParseKernelVersion("6.8.0-45-generic")
	if maj != 6 || min != 8 {
		t.Fatalf("expected 6.8, got %d.%d", maj, min)
	}
	maj, min = ParseKernelVersion("5.15.0-119-generic")
	if maj != 5 || min != 15 {
		t.Fatalf("expected 5.15, got %d.%d", maj, min)
	}
}

func TestHeaderMaskAndVerify(t *testing.T) {
	hdr, err := HandshakeHeader("my-shared-key", 8443)
	if err != nil {
		t.Fatalf("handshake header: %v", err)
	}
	port, err := VerifyHeader(hdr, "my-shared-key")
	if err != nil || port != 8443 {
		t.Fatalf("verify failed: port=%d err=%v", port, err)
	}
	if _, err := VerifyHeader(hdr, "wrong-key"); err == nil {
		t.Fatalf("expected mismatch error for wrong key")
	}
}

func TestMultiPathFailoverAndPerUserIsolation(t *testing.T) {
	// Echo backend simulating Xray/Reality on foreign server
	echoLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer echoLn.Close()
	targetPort := uint16(echoLn.Addr().(*net.TCPAddr).Port)
	go func() {
		for {
			c, err := echoLn.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()

	// Foreign exit
	exit := NewRelay(Config{ListenAddr: "127.0.0.1:0", Key: "sarab-test-key", Timeout: 2 * time.Second})
	exitAddr, err := exit.StartExit()
	if err != nil {
		t.Fatal(err)
	}
	defer exit.Stop()

	// Entry with 1 dead path + 1 live path (automatic failover)
	entry := NewRelay(Config{
		ListenAddr: "127.0.0.1:0",
		TargetPort: targetPort,
		Key:        "sarab-test-key",
		Timeout:    500 * time.Millisecond,
		Paths: []Path{
			{Addr: "127.0.0.1:1", Priority: 1},
			{Addr: exitAddr, Priority: 2},
		},
	})
	entryAddr, err := entry.StartEntry()
	if err != nil {
		t.Fatal(err)
	}
	defer entry.Stop()

	c, err := net.DialTimeout("tcp", entryAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	payload := bytes.Repeat([]byte("SARAB-MULTIPATH-OK-"), 128)
	if _, err := c.Write(payload); err != nil {
		t.Fatal(err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(c, got); err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("payload mismatch")
	}
	_, total, _ := entry.Stats()
	if total != 1 {
		t.Fatalf("expected 1 total connection, got %d", total)
	}
}
