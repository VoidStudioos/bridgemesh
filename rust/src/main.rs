#![allow(dead_code)]

mod bundle;
mod codecs;
mod crypto;
mod dataplane;
mod ipv6;
mod mirage;
mod presets;
mod pulse;
mod sarab;
mod scanner;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

const VERSION: &str = "2.0.0 (Void Tunnel • Rust)";
const INDEX_HTML: &str = include_str!("../../internal/server/web/index.html");

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");

    match cmd {
        "version" => println!("void-tunnel v{}", VERSION),
        "sarab-check" => {
            let st = sarab::check_kernel();
            println!("{}", sarab::status_json(&st));
        }
        "modes" => println!("{}", presets::modes_json()),
        "presets" => println!("{}", presets::presets_json()),
        "scan-v6" => {
            let count: usize = args.windows(2).find(|w| w[0] == "--count" || w[0] == "-count").and_then(|w| w[1].parse().ok()).unwrap_or(14);
            let port: u16 = args.windows(2).find(|w| w[0] == "--port" || w[0] == "-port").and_then(|w| w[1].parse().ok()).unwrap_or(443);
            for r in scanner::scan_ipv6(count, port, 1500) {
                println!("{:<45} ok={:<5} rtt={:.1}ms", r.target, r.ok, r.rtt_ms);
            }
        }
        "scan-v4" => {
            let count: usize = args.windows(2).find(|w| w[0] == "--count" || w[0] == "-count").and_then(|w| w[1].parse().ok()).unwrap_or(15);
            let port: u16 = args.windows(2).find(|w| w[0] == "--port" || w[0] == "-port").and_then(|w| w[1].parse().ok()).unwrap_or(443);
            for r in scanner::scan_ipv4(count, port, 1500) {
                println!("{:<24} ok={:<5} rtt={:.1}ms", r.target, r.ok, r.rtt_ms);
            }
        }
        "find-sni" => {
            let target = args.windows(2).find(|w| w[0] == "--target" || w[0] == "-target").map(|w| w[1].as_str()).unwrap_or("1.1.1.1:443");
            for sni in scanner::DEFAULT_SNIS {
                let (r, detail) = scanner::probe_sni_detail(target, sni, 2000);
                println!("{:<24} ok={:<5} rtt={:.1}ms  [{}]", r.target, r.ok, r.rtt_ms, detail);
            }
        }
        "pair" => {
            let hub = args.windows(2).find(|w| w[0] == "--hub" || w[0] == "-hub").map(|w| w[1].as_str()).unwrap_or("127.0.0.1");
            let drv = args.windows(2).find(|w| w[0] == "--driver" || w[0] == "-driver").map(|w| w[1].as_str()).unwrap_or("bridgemesh");
            let tr = args.windows(2).find(|w| w[0] == "--transport" || w[0] == "-transport").map(|w| w[1].as_str()).unwrap_or("scrap");
            let port: u16 = args.windows(2).find(|w| w[0] == "--port" || w[0] == "-port").and_then(|w| w[1].parse().ok()).unwrap_or(3080);
            let sec = args.windows(2).find(|w| w[0] == "--secret" || w[0] == "-secret").map(|w| w[1].as_str()).unwrap_or("bridge-secret");
            let tok = crypto::hex_encode(&crypto::random_bytes(16));
            println!("{}", bundle::encode_bundle(hub, drv, tr, port, &tok, sec));
        }
        "serve" => {
            let listen = args
                .windows(2)
                .find(|w| w[0] == "-listen" || w[0] == "--listen")
                .map(|w| w[1].as_str())
                .unwrap_or("127.0.0.1:7799");
            serve(listen);
        }
        _ => {
            println!(
                "BridgeMesh Rust v{}\n\nUsage:\n  bridgemesh-rs serve [--listen 127.0.0.1:7799]\n  bridgemesh-rs pair [--hub IP] [--driver bridgemesh] [--transport scrap] [--port 3080] [--secret SEC]\n  bridgemesh-rs sarab-check\n  bridgemesh-rs version",
                VERSION
            );
        }
    }
}

fn serve(addr: &str) {
    let listener = TcpListener::bind(addr).expect("failed to bind address");
    println!("Void Tunnel v{} listening on http://{}", VERSION, addr);
    for stream in listener.incoming() {
        if let Ok(conn) = stream {
            thread::spawn(move || handle_client(conn));
        }
    }
}

fn handle_client(mut stream: TcpStream) {
    let mut buf = [0u8; 4096];
    let n = match stream.read(&mut buf) {
        Ok(n) if n > 0 => n,
        _ => return,
    };
    let req = String::from_utf8_lossy(&buf[..n]);
    let first_line = req.lines().next().unwrap_or("");
    let path = first_line.split_whitespace().nth(1).unwrap_or("/");

    let (status, content_type, body): (&str, &str, String) = match path {
        "/" | "/index.html" => ("200 OK", "text/html; charset=utf-8", INDEX_HTML.to_string()),
        "/api/status" => (
            "200 OK",
            "application/json",
            r#"{"node_name":"void-tunnel","role":"hub","tunnels":[],"outbounds":[{"id":"out-direct","name":"Direct Exit","kind":"direct","region":"NL","enabled":true}]}"#.to_string(),
        ),
        "/api/telemetry" => {
            let st = sarab::check_kernel();
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"hostname":"bridgemesh-rs","os":"{}","arch":"{}","cpus":1,"goroutines":0,"mem_used_mb":0,"mem_total_mb":0,"process_ram_mb":5.0,"net_rx_mbps":0,"net_tx_mbps":0,"total_rx_gb":0,"total_tx_gb":0,"bbr":false,"uptime_seconds":0}}"#,
                    st.os,
                    std::env::consts::ARCH
                ),
            )
        }
        "/api/modes" => ("200 OK", "application/json", presets::modes_json().to_string()),
        "/api/presets" => ("200 OK", "application/json", presets::presets_json().to_string()),
        "/api/sarab/check" => {
            let st = sarab::check_kernel();
            ("200 OK", "application/json", sarab::status_json(&st))
        }
        "/api/bundle" => {
            let tok = crypto::hex_encode(&crypto::random_bytes(16));
            let b = bundle::encode_bundle("127.0.0.1", "bridgemesh", "scrap", 3080, &tok, "bridge-secret");
            ("200 OK", "application/json", format!(r#"{{"bundle":"{}"}}"#, b))
        }
        "/api/discovery" => ("200 OK", "application/json", "[]".to_string()),
        "/api/scan/status" => (
            "200 OK",
            "application/json",
            r#"{"running":false,"total_modes":0,"results":[]}"#.to_string(),
        ),
        _ => ("404 Not Found", "application/json", r#"{"error":"not found"}"#.to_string()),
    };

    let resp = format!(
        "HTTP/1.1 {}\r\nContent-Type: {}\r\nContent-Length: {}\r\nConnection: close\r\n\r\n{}",
        status,
        content_type,
        body.len(),
        body
    );
    let _ = stream.write_all(resp.as_bytes());
}
