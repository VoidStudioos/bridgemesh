/// Pure-Rust Mirage-Split asymmetric Upload/Download session pairing.

use crate::crypto::random_bytes;
use std::collections::HashMap;
use std::io::{Read, Write};
use std::net::TcpStream;

pub struct SplitConn {
    pub up: TcpStream,
    pub down: TcpStream,
    pub session_id: u64,
}

impl SplitConn {
    pub fn write_up(&mut self, data: &[u8]) -> std::io::Result<()> {
        self.up.write_all(data)
    }

    pub fn read_down(&mut self, buf: &mut [u8]) -> std::io::Result<usize> {
        self.down.read(buf)
    }
}

pub fn new_session_id() -> u64 {
    let b = random_bytes(8);
    let id = u64::from_be_bytes([b[0], b[1], b[2], b[3], b[4], b[5], b[6], b[7]]);
    if id == 0 { 1 } else { id }
}

pub struct MirageHub {
    pending: HashMap<u64, (Option<TcpStream>, Option<TcpStream>)>,
}

impl MirageHub {
    pub fn new() -> Self {
        Self { pending: HashMap::new() }
    }

    pub fn accept_leg(&mut self, mut stream: TcpStream) -> Option<SplitConn> {
        let mut tag = [0u8; 9];
        stream.read_exact(&mut tag).ok()?;
        let sid = u64::from_be_bytes([tag[0], tag[1], tag[2], tag[3], tag[4], tag[5], tag[6], tag[7]]);
        let dir = tag[8];
        if sid == 0 || (dir != b'U' && dir != b'D') {
            return None;
        }
        let entry = self.pending.entry(sid).or_insert((None, None));
        if dir == b'U' {
            entry.0 = Some(stream);
        } else {
            entry.1 = Some(stream);
        }
        if entry.0.is_some() && entry.1.is_some() {
            let (u, d) = self.pending.remove(&sid)?;
            // Server reads client's 'U' leg, writes to client's 'D' leg.
            return Some(SplitConn { up: d?, down: u?, session_id: sid });
        }
        None
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::dataplane::{client_handshake, server_handshake};
    use crate::pulse::Cover;
    use std::net::TcpListener;
    use std::thread;

    #[test]
    fn test_mirage_split_rust_roundtrip() {
        let up_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let down_ln = TcpListener::bind("127.0.0.1:0").unwrap();
        let up_addr = up_ln.local_addr().unwrap();
        let down_addr = down_ln.local_addr().unwrap();

        let srv = thread::spawn(move || {
            let mut hub = MirageHub::new();
            let (mut s_up, _) = up_ln.accept().unwrap();
            server_handshake(&mut s_up, Cover::Scrap, "m-tok").unwrap();
            assert!(hub.accept_leg(s_up).is_none());

            let (mut s_dn, _) = down_ln.accept().unwrap();
            server_handshake(&mut s_dn, Cover::DnsShape, "m-tok").unwrap();
            let mut sc = hub.accept_leg(s_dn).unwrap();

            let mut buf = [0u8; 12];
            sc.read_down(&mut buf).unwrap();
            sc.write_up(&buf).unwrap();
        });

        let sid = new_session_id();
        let mut c_up = TcpStream::connect(up_addr).unwrap();
        client_handshake(&mut c_up, Cover::Scrap, "m-tok", 443).unwrap();
        let mut tag = [0u8; 9];
        tag[..8].copy_from_slice(&sid.to_be_bytes());
        tag[8] = b'U';
        c_up.write_all(&tag).unwrap();

        let mut c_dn = TcpStream::connect(down_addr).unwrap();
        client_handshake(&mut c_dn, Cover::DnsShape, "m-tok", 443).unwrap();
        tag[8] = b'D';
        c_dn.write_all(&tag).unwrap();

        let mut client = SplitConn { up: c_up, down: c_dn, session_id: sid };
        client.write_up(b"MIRAGE-RUST!").unwrap();
        let mut got = [0u8; 12];
        client.read_down(&mut got).unwrap();
        assert_eq!(&got, b"MIRAGE-RUST!");
        srv.join().unwrap();
    }
}
