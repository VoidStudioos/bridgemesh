/// Pure-Rust BridgeMesh wire handshake and relay engine (zero external deps).

use crate::codecs::{decode_entropy, decode_sudoku, encode_entropy, encode_sudoku};
use crate::crypto::{ct_eq, hex_decode, hex_encode, hmac_sha256, random_bytes};
use crate::pulse::Cover;
use std::io::{Read, Write};
use std::net::TcpStream;
use std::thread;

fn compute_proof(token: &str, nonce: &[u8], target_port: u16) -> [u8; 16] {
    let mut msg = Vec::with_capacity(nonce.len() + 2);
    msg.extend_from_slice(nonce);
    msg.extend_from_slice(&target_port.to_be_bytes());
    let mac = hmac_sha256(token.as_bytes(), &msg);
    let mut out = [0u8; 16];
    out.copy_from_slice(&mac[..16]);
    out
}

/// Performs client-side cover handshake over an established TcpStream.
pub fn client_handshake(stream: &mut TcpStream, cover: Cover, token: &str, target_port: u16) -> Result<(), &'static str> {
    let nonce = random_bytes(16);
    let proof = compute_proof(token, &nonce, target_port);

    match cover {
        Cover::Scrap => {
            let req = format!(
                "POST /upload/chunk HTTP/1.1\r\nHost: static.edge-cdn.net\r\nContent-Type: application/octet-stream\r\nCookie: sid={}.{}.{}\r\n\r\n",
                hex_encode(&nonce),
                hex_encode(&proof),
                target_port
            );
            stream.write_all(req.as_bytes()).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x4F, 0x4B] {
                return Err("scrap handshake rejected");
            }
            Ok(())
        }
        Cover::DnsShape => {
            let mut pkt = Vec::with_capacity(46);
            let txid = random_bytes(2);
            pkt.extend_from_slice(&[txid[0], txid[1], 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]);
            pkt.extend_from_slice(&nonce);
            pkt.extend_from_slice(&target_port.to_be_bytes());
            pkt.extend_from_slice(&proof);
            stream.write_all(&pkt).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x81, 0x80] {
                return Err("dns-shape handshake rejected");
            }
            Ok(())
        }
        Cover::Splash => {
            let pad_len = 64 + (random_bytes(1)[0] as usize);
            let pad = random_bytes(pad_len);
            let mut pkt = Vec::with_capacity(22 + pad_len + 16);
            pkt.extend_from_slice(b"SP");
            pkt.extend_from_slice(&nonce);
            pkt.extend_from_slice(&target_port.to_be_bytes());
            pkt.extend_from_slice(&(pad_len as u16).to_be_bytes());
            pkt.extend_from_slice(&pad);
            pkt.extend_from_slice(&proof);
            stream.write_all(&pkt).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x4F, 0x4B] {
                return Err("splash handshake rejected");
            }
            Ok(())
        }
        Cover::Sudoku => {
            let mut raw = Vec::with_capacity(26);
            raw.extend_from_slice(b"SK");
            raw.extend_from_slice(&nonce);
            raw.extend_from_slice(&target_port.to_be_bytes());
            raw.extend_from_slice(&proof[..6]);
            let enc = encode_sudoku(&raw);
            stream.write_all(&enc).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x4F, 0x4B] {
                return Err("sudoku handshake rejected");
            }
            Ok(())
        }
        Cover::Entropy => {
            let mut raw = Vec::with_capacity(26);
            raw.extend_from_slice(&[0x01, 0x02]);
            raw.extend_from_slice(&nonce);
            raw.extend_from_slice(&target_port.to_be_bytes());
            raw.extend_from_slice(&proof[..6]);
            let enc = encode_entropy(&raw);
            stream.write_all(&enc).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x4F, 0x4B] {
                return Err("entropy handshake rejected");
            }
            Ok(())
        }
        Cover::WatTunnel => {
            let mut pkt = Vec::with_capacity(36);
            pkt.extend_from_slice(b"WT");
            pkt.extend_from_slice(&nonce);
            pkt.extend_from_slice(&target_port.to_be_bytes());
            pkt.extend_from_slice(&proof);
            stream.write_all(&pkt).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x4F, 0x4B] {
                return Err("wattunnel handshake rejected");
            }
            Ok(())
        }
        Cover::Ws | Cover::Tcp | Cover::Stealth => {
            let mut pkt = Vec::with_capacity(34);
            pkt.extend_from_slice(&nonce);
            pkt.extend_from_slice(&target_port.to_be_bytes());
            pkt.extend_from_slice(&proof);
            stream.write_all(&pkt).map_err(|_| "write failed")?;
            let mut ack = [0u8; 2];
            stream.read_exact(&mut ack).map_err(|_| "ack read failed")?;
            if ack != [0x4F, 0x4B] {
                return Err("handshake rejected");
            }
            Ok(())
        }
    }
}

/// Performs server-side cover handshake and returns the authenticated target port.
pub fn server_handshake(stream: &mut TcpStream, cover: Cover, token: &str) -> Result<u16, &'static str> {
    match cover {
        Cover::Scrap => {
            let mut buf = [0u8; 1024];
            let n = stream.read(&mut buf).map_err(|_| "read failed")?;
            let text = String::from_utf8_lossy(&buf[..n]);
            let cookie = text
                .lines()
                .find(|l| l.to_ascii_lowercase().starts_with("cookie:"))
                .and_then(|l| l.split_once("sid="))
                .map(|(_, v)| v.trim());
            let Some(sid) = cookie else {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n");
                return Err("missing scrap cookie");
            };
            let parts: Vec<&str> = sid.split('.').collect();
            if parts.len() != 3 {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n");
                return Err("invalid scrap cookie");
            }
            let nonce = hex_decode(parts[0]).ok_or("bad nonce")?;
            let got = hex_decode(parts[1]).ok_or("bad proof")?;
            let port: u16 = parts[2].parse().map_err(|_| "bad port")?;
            let expected = compute_proof(token, &nonce, port);
            if !ct_eq(&got, &expected) {
                let _ = stream.write_all(b"HTTP/1.1 404 Not Found\r\nServer: nginx\r\nContent-Length: 0\r\n\r\n");
                return Err("scrap token mismatch");
            }
            stream.write_all(&[0x4F, 0x4B]).map_err(|_| "write failed")?;
            Ok(port)
        }
        Cover::DnsShape => {
            let mut pkt = [0u8; 46];
            stream.read_exact(&mut pkt).map_err(|_| "read failed")?;
            if pkt[2] != 0x01 || pkt[5] != 0x01 {
                return Err("invalid dns header");
            }
            let nonce = &pkt[12..28];
            let port = u16::from_be_bytes([pkt[28], pkt[29]]);
            let expected = compute_proof(token, nonce, port);
            if !ct_eq(&pkt[30..46], &expected) {
                return Err("dns-shape token mismatch");
            }
            stream.write_all(&[0x81, 0x80]).map_err(|_| "write failed")?;
            Ok(port)
        }
        Cover::Splash => {
            let mut hdr = [0u8; 22];
            stream.read_exact(&mut hdr).map_err(|_| "read failed")?;
            if &hdr[0..2] != b"SP" {
                return Err("invalid splash magic");
            }
            let nonce = &hdr[2..18];
            let port = u16::from_be_bytes([hdr[18], hdr[19]]);
            let pad_len = u16::from_be_bytes([hdr[20], hdr[21]]) as usize;
            if !(64..=512).contains(&pad_len) {
                return Err("invalid splash pad");
            }
            let mut rest = vec![0u8; pad_len + 16];
            stream.read_exact(&mut rest).map_err(|_| "read pad failed")?;
            let expected = compute_proof(token, nonce, port);
            if !ct_eq(&rest[pad_len..], &expected) {
                return Err("splash token mismatch");
            }
            stream.write_all(&[0x4F, 0x4B]).map_err(|_| "write failed")?;
            Ok(port)
        }
        Cover::Sudoku => {
            let mut enc = [0u8; 52];
            stream.read_exact(&mut enc).map_err(|_| "read failed")?;
            let raw = decode_sudoku(&enc);
            if raw.len() != 26 || &raw[0..2] != b"SK" {
                return Err("invalid sudoku magic");
            }
            let nonce = &raw[2..18];
            let port = u16::from_be_bytes([raw[18], raw[19]]);
            let expected = compute_proof(token, nonce, port);
            if !ct_eq(&raw[20..26], &expected[..6]) {
                return Err("sudoku token mismatch");
            }
            stream.write_all(&[0x4F, 0x4B]).map_err(|_| "write failed")?;
            Ok(port)
        }
        Cover::Entropy => {
            let mut enc = [0u8; 52];
            stream.read_exact(&mut enc).map_err(|_| "read failed")?;
            let raw = decode_entropy(&enc);
            if raw.len() != 26 || raw[0] != 0x01 || raw[1] != 0x02 {
                return Err("invalid entropy magic");
            }
            let nonce = &raw[2..18];
            let port = u16::from_be_bytes([raw[18], raw[19]]);
            let expected = compute_proof(token, nonce, port);
            if !ct_eq(&raw[20..26], &expected[..6]) {
                return Err("entropy token mismatch");
            }
            stream.write_all(&[0x4F, 0x4B]).map_err(|_| "write failed")?;
            Ok(port)
        }
        Cover::WatTunnel => {
            let mut pkt = [0u8; 36];
            stream.read_exact(&mut pkt).map_err(|_| "read failed")?;
            if &pkt[0..2] != b"WT" {
                return Err("invalid wattunnel magic");
            }
            let nonce = &pkt[2..18];
            let port = u16::from_be_bytes([pkt[18], pkt[19]]);
            let expected = compute_proof(token, nonce, port);
            if !ct_eq(&pkt[20..36], &expected) {
                return Err("wattunnel token mismatch");
            }
            stream.write_all(&[0x4F, 0x4B]).map_err(|_| "write failed")?;
            Ok(port)
        }
        Cover::Ws | Cover::Tcp | Cover::Stealth => {
            let mut pkt = [0u8; 34];
            stream.read_exact(&mut pkt).map_err(|_| "read failed")?;
            let nonce = &pkt[0..16];
            let port = u16::from_be_bytes([pkt[16], pkt[17]]);
            let expected = compute_proof(token, nonce, port);
            if !ct_eq(&pkt[18..34], &expected) {
                return Err("token mismatch");
            }
            stream.write_all(&[0x4F, 0x4B]).map_err(|_| "write failed")?;
            Ok(port)
        }
    }
}

/// Bidirectional TCP pipe using two threads and 64 KB stack buffers.
pub fn relay(a: TcpStream, b: TcpStream) {
    let mut a_read = match a.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let mut b_write = match b.try_clone() {
        Ok(s) => s,
        Err(_) => return,
    };
    let h = thread::spawn(move || {
        let mut buf = [0u8; 65536];
        while let Ok(n) = a_read.read(&mut buf) {
            if n == 0 || b_write.write_all(&buf[..n]).is_err() {
                break;
            }
        }
        let _ = b_write.shutdown(std::net::Shutdown::Write);
    });
    let mut b_read = b;
    let mut a_write = a;
    let mut buf = [0u8; 65536];
    while let Ok(n) = b_read.read(&mut buf) {
        if n == 0 || a_write.write_all(&buf[..n]).is_err() {
            break;
        }
    }
    let _ = a_write.shutdown(std::net::Shutdown::Write);
    let _ = h.join();
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::net::TcpListener;

    #[test]
    fn test_all_covers_handshake_and_relay() {
        let covers = [
            Cover::Tcp,
            Cover::Ws,
            Cover::Stealth,
            Cover::Scrap,
            Cover::DnsShape,
            Cover::Splash,
            Cover::Sudoku,
            Cover::Entropy,
            Cover::WatTunnel,
        ];
        for cover in covers {
            let ln = TcpListener::bind("127.0.0.1:0").unwrap();
            let addr = ln.local_addr().unwrap();
            let handle = thread::spawn(move || {
                let (mut s, _) = ln.accept().unwrap();
                let port = server_handshake(&mut s, cover, "rust-secret").unwrap();
                assert_eq!(port, 8443);
                let mut msg = [0u8; 5];
                s.read_exact(&mut msg).unwrap();
                s.write_all(&msg).unwrap();
            });
            let mut client = TcpStream::connect(addr).unwrap();
            client_handshake(&mut client, cover, "rust-secret", 8443).unwrap();
            client.write_all(b"HELLO").unwrap();
            let mut resp = [0u8; 5];
            client.read_exact(&mut resp).unwrap();
            assert_eq!(&resp, b"HELLO", "failed cover {:?}", cover);
            handle.join().unwrap();
        }
    }
}
