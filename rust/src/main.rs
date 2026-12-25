mod codecs;
mod presets;
mod sarab;

use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

const VERSION: &str = "2.0.0-alpha (Rust)";
const INDEX_HTML: &str = include_str!("../../internal/server/web/index.html");

fn main() {
    let args: Vec<String> = std::env::args().collect();
    let cmd = args.get(1).map(|s| s.as_str()).unwrap_or("serve");

    match cmd {
        "version" => println!("bridgemesh-rs v{}", VERSION),
        "sarab-check" => {
            let st = sarab::check_kernel();
            println!("{}", sarab::status_json(&st));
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
            println!("BridgeMesh Rust v{}\n\nUsage:\n  bridgemesh-rs serve [--listen 127.0.0.1:7799]\n  bridgemesh-rs sarab-check\n  bridgemesh-rs version", VERSION);
        }
    }
}

fn serve(addr: &str) {
    let listener = TcpListener::bind(addr).expect("failed to bind address");
    println!("BridgeMesh-RS v{} listening on http://{}", VERSION, addr);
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
            r#"{"node_name":"bridgemesh-rs","role":"hub","tunnels":[],"outbounds":[{"id":"out-direct","name":"Direct Exit","kind":"direct","region":"NL","enabled":true}]}"#.to_string(),
        ),
        "/api/telemetry" => {
            let st = sarab::check_kernel();
            (
                "200 OK",
                "application/json",
                format!(
                    r#"{{"hostname":"rust-node","os":"{}","arch":"{}","cpus":1,"goroutines":0,"mem_used_mb":0,"mem_total_mb":0,"process_ram_mb":1.8,"net_rx_mbps":0,"net_tx_mbps":0,"total_rx_gb":0,"total_tx_gb":0,"bbr":false,"uptime_seconds":{}}}"#,
                    st.os,
                    std::env::consts::ARCH,
                    0
                ),
            )
        }
        "/api/modes" => ("200 OK", "application/json", presets::modes_json().to_string()),
        "/api/presets" => ("200 OK", "application/json", presets::presets_json().to_string()),
        "/api/sarab/check" => {
            let st = sarab::check_kernel();
            ("200 OK", "application/json", sarab::status_json(&st))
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
