package dataplane

import (
	"net"
)

// sudokuConn encodes encrypted bytes into printable ASCII characters ('@'..'_', 6 bits/char + padding)
// so traffic classifiers checking byte entropy / printability see plain text instead of random ciphertext.
// Ported conceptually from BackPack's Sudoku transport design.
type sudokuConn struct {
	net.Conn
	rRem byte
	rHas bool
	rBuf []byte
}

// 4-bit nibble -> printable ASCII ('A'..'P')
func encodeASCII(src []byte) []byte {
	out := make([]byte, len(src)*2)
	for i, b := range src {
		out[i*2] = '@' + (b >> 4)
		out[i*2+1] = 'P' + (b & 0x0F)
	}
	return out
}

func decodeASCII(dst, src []byte, rRem *byte, rHas *bool) (int, int) {
	n := 0
	i := 0
	for i < len(src) && n < len(dst) {
		c := src[i]
		i++
		var val byte
		switch {
		case c >= '@' && c <= 'O':
			val = c - '@'
		case c >= 'P' && c <= '_':
			val = c - 'P'
		default:
			// Ignore whitespace / separator chars
			continue
		}
		if !*rHas {
			*rRem = val << 4
			*rHas = true
		} else {
			dst[n] = *rRem | val
			*rHas = false
			n++
		}
	}
	return n, i
}

func newSudokuConn(c net.Conn) net.Conn {
	return &sudokuConn{Conn: c}
}

func (s *sudokuConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	enc := encodeASCII(p)
	if _, err := s.Conn.Write(enc); err != nil {
		return 0, err
	}
	return len(p), nil
}

func (s *sudokuConn) Read(p []byte) (int, error) {
	if len(s.rBuf) > 0 {
		n, used := decodeASCII(p, s.rBuf, &s.rRem, &s.rHas)
		s.rBuf = s.rBuf[used:]
		if n > 0 {
			return n, nil
		}
	}
	tmp := make([]byte, max(len(p)*2, 256))
	for {
		n, err := s.Conn.Read(tmp)
		if n > 0 {
			outN, used := decodeASCII(p, tmp[:n], &s.rRem, &s.rHas)
			if used < n {
				s.rBuf = append(s.rBuf[:0], tmp[used:n]...)
			}
			if outN > 0 {
				return outN, nil
			}
		}
		if err != nil {
			return 0, err
		}
	}
}

// entropyConn encodes each byte into two low-Hamming-weight bytes (<= 2 bits set per byte)
// to evade entropy/randomness DPI heuristics (inspired by BackPack's Entropy cover inside Chameleon).
// Table maps 4-bit nibble (0..15) -> unique 8-bit value with at most 2 bits set.
var lowHammingEnc = [16]byte{
	0x00, 0x01, 0x02, 0x04,
	0x08, 0x10, 0x20, 0x40,
	0x80, 0x03, 0x05, 0x06,
	0x09, 0x0A, 0x0C, 0x11,
}

var lowHammingDec = func() [256]int8 {
	var t [256]int8
	for i := range t {
		t[i] = -1
	}
	for i, v := range lowHammingEnc {
		t[v] = int8(i)
	}
	return t
}()

type entropyConn struct {
	net.Conn
	rRem byte
	rHas bool
	rBuf []byte
}

func newEntropyConn(c net.Conn) net.Conn {
	return &entropyConn{Conn: c}
}

func (e *entropyConn) Write(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	out := make([]byte, len(p)*2)
	for i, b := range p {
		out[i*2] = lowHammingEnc[b>>4]
		out[i*2+1] = lowHammingEnc[b&0x0F]
	}
	if _, err := e.Conn.Write(out); err != nil {
		return 0, err
	}
	return len(p), nil
}

func decodeEntropy(dst, src []byte, rRem *byte, rHas *bool) (int, int) {
	n := 0
	i := 0
	for i < len(src) && n < len(dst) {
		v := lowHammingDec[src[i]]
		i++
		if v < 0 {
			continue
		}
		if !*rHas {
			*rRem = byte(v) << 4
			*rHas = true
		} else {
			dst[n] = *rRem | byte(v)
			*rHas = false
			n++
		}
	}
	return n, i
}

func (e *entropyConn) Read(p []byte) (int, error) {
	if len(e.rBuf) > 0 {
		n, used := decodeEntropy(p, e.rBuf, &e.rRem, &e.rHas)
		e.rBuf = e.rBuf[used:]
		if n > 0 {
			return n, nil
		}
	}
	tmp := make([]byte, max(len(p)*2, 256))
	for {
		n, err := e.Conn.Read(tmp)
		if n > 0 {
			outN, used := decodeEntropy(p, tmp[:n], &e.rRem, &e.rHas)
			if used < n {
				e.rBuf = append(e.rBuf[:0], tmp[used:n]...)
			}
			if outN > 0 {
				return outN, nil
			}
		}
		if err != nil {
			return 0, err
		}
	}
}
