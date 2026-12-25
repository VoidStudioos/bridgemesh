/// Printable ASCII codec (Sudoku) and low-Hamming-weight codec (Entropy) in pure Rust.

pub fn encode_sudoku(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() * 2);
    for &b in src {
        out.push(b'@' + (b >> 4));
        out.push(b'P' + (b & 0x0F));
    }
    out
}

pub fn decode_sudoku(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() / 2);
    let mut rem: u8 = 0;
    let mut has = false;
    for &c in src {
        let val = match c {
            b'@'..=b'O' => c - b'@',
            b'P'..=b'_' => c - b'P',
            _ => continue,
        };
        if !has {
            rem = val << 4;
            has = true;
        } else {
            out.push(rem | val);
            has = false;
        }
    }
    out
}

pub const LOW_HAMMING_ENC: [u8; 16] = [
    0x00, 0x01, 0x02, 0x04, 0x08, 0x10, 0x20, 0x40,
    0x80, 0x03, 0x05, 0x06, 0x09, 0x0A, 0x0C, 0x11,
];

pub fn encode_entropy(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() * 2);
    for &b in src {
        out.push(LOW_HAMMING_ENC[(b >> 4) as usize]);
        out.push(LOW_HAMMING_ENC[(b & 0x0F) as usize]);
    }
    out
}

pub fn decode_entropy(src: &[u8]) -> Vec<u8> {
    let mut out = Vec::with_capacity(src.len() / 2);
    let mut rem: u8 = 0;
    let mut has = false;
    for &b in src {
        if let Some(pos) = LOW_HAMMING_ENC.iter().position(|&v| v == b) {
            if !has {
                rem = (pos as u8) << 4;
                has = true;
            } else {
                out.push(rem | (pos as u8));
                has = false;
            }
        }
    }
    out
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sudoku_roundtrip() {
        let data = b"BridgeMesh-Rust-Sudoku-\x00\x7f\xff!";
        let enc = encode_sudoku(data);
        assert!(enc.iter().all(|&b| (b'@'..=b'_').contains(&b)));
        assert_eq!(decode_sudoku(&enc), data);
    }

    #[test]
    fn test_entropy_roundtrip() {
        for &b in &LOW_HAMMING_ENC {
            assert!(b.count_ones() <= 2);
        }
        let data = b"BridgeMesh-Rust-Entropy-\x00\xaa\xff!";
        let enc = encode_entropy(data);
        assert_eq!(decode_entropy(&enc), data);
    }
}
