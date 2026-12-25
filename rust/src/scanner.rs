/// Pure-Rust Clean IPv6/IPv4 scanner (Cloudflare official prefixes) + TLS SNI Finder.

use crate::crypto::random_bytes;
use std::io::{Read, Write};
use std::net::{Ipv4Addr, Ipv6Addr, SocketAddr, TcpStream};
use std::time::{Duration, Instant};

pub const CF_IPV6_PREFIXES: &[([u16; 2], u8)] = &[
    ([0x2400, 0xcb00], 32),
    ([0x2606, 0x4700], 32),
    ([0x2803, 0xf800], 32),
    ([0x2405, 0xb500], 32),
    ([0x2405, 0x8100], 32),
    ([0x2a06, 0x98c0], 29),
    ([0x2c0f, 0xf248], 32),
];

pub const CF_IPV4_PREFIXES: &[([u8; 4], u8)] = &[
    ([104, 16, 0, 0], 13),
    ([172, 64, 0, 0], 13),
    ([104, 24, 0, 0], 14),
    ([162, 159, 128, 0], 17),
    ([188, 114, 96, 0], 20),
];

pub const DEFAULT_SNIS: &[&str] = &[
    "www.cloudflare.com",
    "speed.cloudflare.com",
    "workers.dev",
    "www.microsoft.com",
    "www.apple.com",
    "www.amazon.com",
    "cdn.jsdelivr.net",
    "ajax.googleapis.com",
];

#[derive(Debug, Clone)]
pub struct ScanResult {
    pub target: String,
    pub ok: bool,
    pub rtt_ms: f64,
}

/// Generates a random IPv6 address inside one of Cloudflare's official prefixes.
pub fn sample_cf_ipv6(idx: usize) -> Ipv6Addr {
    let (base, bits) = CF_IPV6_PREFIXES[idx % CF_IPV6_PREFIXES.len()];
    let r = random_bytes(12);
    let mut segs = [0u16; 8];
    segs[0] = base[0];
    if bits == 29 {
        // Keep top 13 bits of second hextet fixed (29 - 16 = 13)
        segs[1] = (base[1] & 0xFFF8) | ((r[0] as u16) & 0x0007);
    } else {
        segs[1] = base[1];
    }
    for i in 0..6 {
        segs[i + 2] = u16::from_be_bytes([r[i * 2], r[i * 2 + 1]]);
    }
    Ipv6Addr::new(segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7])
}

/// Generates a random IPv4 address inside one of Cloudflare's official prefixes.
pub fn sample_cf_ipv4(idx: usize) -> Ipv4Addr {
    let (base, bits) = CF_IPV4_PREFIXES[idx % CF_IPV4_PREFIXES.len()];
    let base_u32 = u32::from_be_bytes(base);
    let host_mask = if bits >= 32 { 0 } else { (1u32 << (32 - bits)) - 1 };
    let r = random_bytes(4);
    let rand_u32 = u32::from_be_bytes([r[0], r[1], r[2], r[3]]);
    let ip_u32 = (base_u32 & !host_mask) | (rand_u32 & host_mask);
    Ipv4Addr::from(ip_u32)
}

/// Measures TCP connect RTT to a SocketAddr with timeout.
pub fn probe_tcp(addr: SocketAddr, timeout: Duration) -> ScanResult {
    let start = Instant::now();
    match TcpStream::connect_timeout(&addr, timeout) {
        Ok(s) => {
            let _ = s.shutdown(std::net::Shutdown::Both);
            let rtt = start.elapsed().as_secs_f64() * 1000.0;
            ScanResult { target: addr.to_string(), ok: true, rtt_ms: rtt }
        }
        Err(_) => ScanResult { target: addr.to_string(), ok: false, rtt_ms: 0.0 },
    }
}

/// Scans `count` random Cloudflare IPv6 addresses on `port` and returns sorted reachable results.
pub fn scan_ipv6(count: usize, port: u16, timeout_ms: u64) -> Vec<ScanResult> {
    let timeout = Duration::from_millis(timeout_ms);
    let mut results = Vec::new();
    for i in 0..count {
        let ip = sample_cf_ipv6(i);
        let addr = SocketAddr::new(ip.into(), port);
        results.push(probe_tcp(addr, timeout));
    }
    results.sort_by(|a, b| match (a.ok, b.ok) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => a.rtt_ms.partial_cmp(&b.rtt_ms).unwrap_or(std::cmp::Ordering::Equal),
        (false, false) => std::cmp::Ordering::Equal,
    });
    results
}

/// Scans `count` random Cloudflare IPv4 addresses on `port` and returns sorted reachable results.
pub fn scan_ipv4(count: usize, port: u16, timeout_ms: u64) -> Vec<ScanResult> {
    let timeout = Duration::from_millis(timeout_ms);
    let mut results = Vec::new();
    for i in 0..count {
        let ip = sample_cf_ipv4(i);
        let addr = SocketAddr::new(ip.into(), port);
        results.push(probe_tcp(addr, timeout));
    }
    results.sort_by(|a, b| match (a.ok, b.ok) {
        (true, false) => std::cmp::Ordering::Less,
        (false, true) => std::cmp::Ordering::Greater,
        (true, true) => a.rtt_ms.partial_cmp(&b.rtt_ms).unwrap_or(std::cmp::Ordering::Equal),
        (false, false) => std::cmp::Ordering::Equal,
    });
    results
}

/// Builds a minimal valid TLS 1.2/1.3 ClientHello record carrying the requested SNI hostname.
pub fn build_tls_client_hello(sni: &str) -> Vec<u8> {
    let name = sni.as_bytes();
    // SNI extension (type 0x0000)
    let mut sni_ext = Vec::with_capacity(9 + name.len());
    sni_ext.extend_from_slice(&[0x00, 0x00]); // ext type: server_name
    let ext_len = (5 + name.len()) as u16;
    sni_ext.extend_from_slice(&ext_len.to_be_bytes());
    let list_len = (3 + name.len()) as u16;
    sni_ext.extend_from_slice(&list_len.to_be_bytes());
    sni_ext.push(0x00); // host_name type
    sni_ext.extend_from_slice(&(name.len() as u16).to_be_bytes());
    sni_ext.extend_from_slice(name);

    // supported_versions (TLS 1.3 + 1.2)
    let sv_ext: [u8; 9] = [0x00, 0x2b, 0x00, 0x05, 0x04, 0x03, 0x04, 0x03, 0x03];

    let mut exts = Vec::with_capacity(sni_ext.len() + sv_ext.len());
    exts.extend_from_slice(&sni_ext);
    exts.extend_from_slice(&sv_ext);

    let mut body = Vec::with_capacity(64 + exts.len());
    body.extend_from_slice(&[0x03, 0x03]); // legacy_version TLS 1.2
    body.extend_from_slice(&random_bytes(32)); // random
    body.push(0x00); // session_id len
    // cipher_suites (TLS_AES_128_GCM_SHA256, TLS_CHACHA20_POLY1305_SHA256, ECDHE_RSA_AES_128_GCM)
    body.extend_from_slice(&[0x00, 0x06, 0x13, 0x01, 0x13, 0x03, 0xc0, 0x2f]);
    body.extend_from_slice(&[0x01, 0x00]); // compression null
    body.extend_from_slice(&(exts.len() as u16).to_be_bytes());
    body.extend_from_slice(&exts);

    // Handshake header (ClientHello = 0x01)
    let mut hs = Vec::with_capacity(4 + body.len());
    hs.push(0x01);
    let bl = body.len();
    hs.push(((bl >> 16) & 0xff) as u8);
    hs.push(((bl >> 8) & 0xff) as u8);
    hs.push((bl & 0xff) as u8);
    hs.extend_from_slice(&body);

    // TLS record header (Handshake = 0x16, version 0x0301)
    let mut rec = Vec::with_capacity(5 + hs.len());
    rec.push(0x16);
    rec.extend_from_slice(&[0x03, 0x01]);
    rec.extend_from_slice(&(hs.len() as u16).to_be_bytes());
    rec.extend_from_slice(&hs);
    rec
}

/// Probes a target IP:port using a real TLS ClientHello with `sni` and verifies a ServerHello response.
pub fn probe_sni(target_addr: &str, sni: &str, timeout_ms: u64) -> ScanResult {
    let timeout = Duration::from_millis(timeout_ms);
    let Ok(addr) = target_addr.parse::<SocketAddr>() else {
        return ScanResult { target: sni.to_string(), ok: false, rtt_ms: 0.0 };
    };
    let start = Instant::now();
    let Ok(mut stream) = TcpStream::connect_timeout(&addr, timeout) else {
        return ScanResult { target: sni.to_string(), ok: false, rtt_ms: 0.0 };
    };
    let _ = stream.set_read_timeout(Some(timeout));
    let _ = stream.set_write_timeout(Some(timeout));
    let hello = build_tls_client_hello(sni);
    if stream.write_all(&hello).is_err() {
        return ScanResult { target: sni.to_string(), ok: false, rtt_ms: 0.0 };
    }
    let mut resp = [0u8; 5];
    match stream.read_exact(&mut resp) {
        Ok(()) if resp[0] == 0x16 && resp[1] == 0x03 => ScanResult {
            target: sni.to_string(),
            ok: true,
            rtt_ms: start.elapsed().as_secs_f64() * 1000.0,
        },
        _ => ScanResult { target: sni.to_string(), ok: false, rtt_ms: 0.0 },
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_cf_ipv6_and_ipv4_sampling() {
        for i in 0..CF_IPV6_PREFIXES.len() {
            let ip = sample_cf_ipv6(i);
            assert!(!ip.is_loopback());
            assert_eq!(ip.segments()[0], CF_IPV6_PREFIXES[i].0[0]);
        }
        for i in 0..CF_IPV4_PREFIXES.len() {
            let ip = sample_cf_ipv4(i);
            assert!(!ip.is_loopback());
        }
    }

    #[test]
    fn test_tls_client_hello_contains_sni() {
        let ch = build_tls_client_hello("speed.cloudflare.com");
        assert_eq!(ch[0], 0x16); // TLS Handshake record
        assert_eq!(ch[5], 0x01); // ClientHello
        let hay = ch.windows(20).any(|w| w == b"speed.cloudflare.com");
        assert!(hay, "ClientHello missing SNI bytes");
    }
}
