package dataplane

import (
	"bytes"
	"io"
	"math/bits"
	"net"
	"testing"
)

func TestSudokuAndEntropyRoundTrip(t *testing.T) {
	payload := bytes.Repeat([]byte("BackPack-Inspired-Cover-0123456789!\x00\xff"), 64)

	t.Run("sudoku-printable-ascii", func(t *testing.T) {
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		w := newSudokuConn(c1)
		r := newSudokuConn(c2)

		go func() {
			_, _ = w.Write(payload)
			_ = c1.Close()
		}()
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read sudoku: %v", err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("sudoku mismatch")
		}
		enc := encodeASCII([]byte{0x00, 0x7f, 0xff})
		for _, b := range enc {
			if b < '@' || b > '_' {
				t.Fatalf("non-printable sudoku byte: %x", b)
			}
		}
	})

	t.Run("entropy-low-hamming", func(t *testing.T) {
		for _, b := range lowHammingEnc {
			if bits.OnesCount8(b) > 2 {
				t.Fatalf("expected <=2 bits set, got %08b", b)
			}
		}
		c1, c2 := net.Pipe()
		defer c1.Close()
		defer c2.Close()

		w := newEntropyConn(c1)
		r := newEntropyConn(c2)

		go func() {
			_, _ = w.Write(payload)
			_ = c1.Close()
		}()
		got, err := io.ReadAll(r)
		if err != nil {
			t.Fatalf("read entropy: %v", err)
		}
		if !bytes.Equal(payload, got) {
			t.Fatalf("entropy mismatch")
		}
	})
}
