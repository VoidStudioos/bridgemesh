package mirage

import (
	"bytes"
	"io"
	"net"
	"testing"
	"time"

	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
)

func TestMirageSplitAsymmetricRoundTrip(t *testing.T) {
	token := "mirage-split-secret"
	hub := NewHub()

	// Upload listener uses Scrap (HTTP POST chunked mimic)
	upLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer upLn.Close()
	go func() {
		for {
			c, err := upLn.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				wc, _, err := dataplane.WrapAccept(raw, dataplane.WireScrap, token, 3*time.Second)
				if err != nil {
					return
				}
				_ = hub.AcceptLeg(wc)
			}(c)
		}
	}()

	// Download listener uses DNS-Shape (DNS-over-TCP mimic)
	downLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer downLn.Close()
	go func() {
		for {
			c, err := downLn.Accept()
			if err != nil {
				return
			}
			go func(raw net.Conn) {
				wc, _, err := dataplane.WrapAccept(raw, dataplane.WireDNSShape, token, 3*time.Second)
				if err != nil {
					return
				}
				_ = hub.AcceptLeg(wc)
			}(c)
		}
	}()

	// Echo paired server session
	go func() {
		sc := hub.Accept()
		defer sc.Close()
		_, _ = io.Copy(sc, sc)
	}()

	client, err := DialSplit(upLn.Addr().String(), downLn.Addr().String(), Spec{
		UpWire:   dataplane.WireScrap,
		DownWire: dataplane.WireDNSShape,
		Token:    token,
		Timeout:  3 * time.Second,
	})
	if err != nil {
		t.Fatalf("DialSplit failed: %v", err)
	}
	defer client.Close()

	payload := bytes.Repeat([]byte("MIRAGE-SPLIT-UPLOAD-SCRAP-DOWN-DNS!"), 64)
	if _, err := client.Write(payload); err != nil {
		t.Fatalf("write failed: %v", err)
	}
	got := make([]byte, len(payload))
	if _, err := io.ReadFull(client, got); err != nil {
		t.Fatalf("read failed: %v", err)
	}
	if !bytes.Equal(payload, got) {
		t.Fatalf("payload mismatch across asymmetric split legs")
	}
}
