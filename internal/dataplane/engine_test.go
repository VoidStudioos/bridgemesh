package dataplane

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"
)

func TestDirectAndReverseAllWires(t *testing.T) {
	// Start a local echo target simulating an Xray inbound on Kharej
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

	wires := []TransportWire{WireTCP, WireTLS, WireWS, WireWSS, WireStealth, WireLedger, WireScrap, WireSudoku, WireEntropy, WireSplash, WireDNSShape, WireWatTunnel, WireChameleon}
	directions := []Direction{DirectionDirect, DirectionReverse}

	for _, dir := range directions {
		for _, wire := range wires {
			t.Run(string(dir)+"-"+string(wire), func(t *testing.T) {
				ctrlPort := freePort(t)
				entryPort := freePort(t)
				runner := NewRunner()
				defer func() {
					runner.Stop("hub")
					runner.Stop("spoke")
				}()

				token := "super-secret-test-token-2026"
				if dir == DirectionDirect {
					if err := runner.Start(TunnelSpec{
						ID: "spoke", Role: "spoke", Direction: dir, Wire: wire,
						BindAddr: "127.0.0.1", ControlPort: ctrlPort, Token: token,
					}); err != nil {
						t.Fatalf("start spoke: %v", err)
					}
					if err := runner.Start(TunnelSpec{
						ID: "hub", Role: "hub", Direction: dir, Wire: wire,
						BindAddr: "127.0.0.1", RemoteAddr: "127.0.0.1", ControlPort: ctrlPort, Token: token,
						Ports: []PortMap{{ListenPort: uint16(entryPort), TargetPort: targetPort}},
					}); err != nil {
						t.Fatalf("start hub: %v", err)
					}
				} else {
					if err := runner.Start(TunnelSpec{
						ID: "hub", Role: "hub", Direction: dir, Wire: wire,
						BindAddr: "127.0.0.1", ControlPort: ctrlPort, Token: token,
						Ports: []PortMap{{ListenPort: uint16(entryPort), TargetPort: targetPort}},
					}); err != nil {
						t.Fatalf("start reverse hub: %v", err)
					}
					if err := runner.Start(TunnelSpec{
						ID: "spoke", Role: "spoke", Direction: dir, Wire: wire,
						RemoteAddr: "127.0.0.1", ControlPort: ctrlPort, PoolSize: 2, Token: token,
					}); err != nil {
						t.Fatalf("start reverse spoke: %v", err)
					}
					time.Sleep(80 * time.Millisecond)
				}

				client, err := net.DialTimeout("tcp", net.JoinHostPort("127.0.0.1", itoa(entryPort)), 3*time.Second)
				if err != nil {
					t.Fatalf("dial entry: %v", err)
				}
				defer client.Close()
				_ = client.SetDeadline(time.Now().Add(3 * time.Second))

				payload := bytes.Repeat([]byte("BridgeMesh-Real-Tunnel-Payload!"), 512) // 16 KB > 3KB DPI threshold
				if _, err := client.Write(payload); err != nil {
					t.Fatalf("write payload: %v", err)
				}
				got := make([]byte, len(payload))
				if _, err := io.ReadFull(client, got); err != nil {
					t.Fatalf("read echoed payload: %v", err)
				}
				if !bytes.Equal(payload, got) {
					t.Fatalf("payload mismatch")
				}
			})
		}
	}
}

func freePort(t *testing.T) int {
	t.Helper()
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := l.Addr().(*net.TCPAddr).Port
	_ = l.Close()
	return p
}

func itoa(n int) string {
	var b [12]byte
	i := len(b)
	for n > 0 {
		i--
		b[i] = byte('0' + n%10)
		n /= 10
	}
	return string(b[i:])
}
