#![allow(dead_code)]

mod bundle;
mod codecs;
mod crypto;
mod dataplane;
mod ipv6;
mod mirage;
mod presets;
mod pulse;
mod reality_scorer;
mod sarab;
mod scanner;
mod spoof;

use std::fs;
use std::io::{Read, Write};
use std::net::{TcpListener, TcpStream};
use std::thread;

const VERSION: &str = "2.1.0 (Void Tunnel • Rust)";
const INDEX_HTML: &str = include_str!("../../internal/server/web/index.html");

fn arg_val<'a>(args: &'a [String], flag: &str) -> Option<&'a str> {
    let alt = format!("-{}", flag.trim_start_matches("--"));
    args.windows(2)
        .find(|w| w[0] == flag || w[0] == alt)
        .map(|w| w[1].as_str())
}

fn has_flag(args: &[String], flag: &str) -> bool {
    let alt = format!("-{}", flag.trim_start_matches("--"));
    args.iter().any(|a| a == flag || a == &alt)
}

fn parse_scan_opts(args: &[String]) -> scanner::ScanOptions {
    let port: u16 = arg_val(args, "--port").and_then(|v| v.parse().ok()).unwrap_or(443);
    let timeout_ms: u64 = arg_val(args, "--timeout").and_then(|v| v.parse().ok()).unwrap_or(2000);
    let threads: usize = arg_val(args, "--threads").and_then(|v| v.parse().ok()).unwrap_or(16);
    let sni = arg_val(args, "--sni").unwrap_or("www.cloudflare.com").to_string();
    let fragment = if has_flag(args, "--fragment") {
        scanner::FragmentConfig::antidpi_default()
    } else {
        scanner::FragmentConfig::default()
    };
    let gentle = has_flag(args, "--gentle");
    let verify_tls = !has_flag(args, "--tcp-only");
    scanner::ScanOptions {
        port,
        timeout_ms,
        threads,
        verify_tls,
        sni,
        fragment,
        gentle,
    }
}

fn print_and_save_results(results: &[scanner::ScanResult], args: &[String], col_width: usize) {
    let as_json = has_flag(args, "--json");
    let output_text = if as_json {
        scanner::results_to_json(results)
    } else {
        let mut buf = String::new();
        for r in results {
            buf.push_str(&format!(
                "{:<width$} ok={:<5} rtt={:>6.1}ms  [{}]\n",
                r.target,
                r.ok,
                r.rtt_ms,
                r.detail,
                width = col_width
            ));
        }
        buf
    };
    print!("{}", output_text);
    if let Some(path) = arg_val(args, "--out") {
        if let Err(e) = fs::write(path, &output_text) {
            eprintln!("failed to write {}: {}", path, e);
        }
    }
}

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
        "spoof-profiles" => println!("{}", spoof::all_profiles_json()),
        "spoof-test" => {
            let prof = arg_val(&args, "--profile").unwrap_or("tls-appdata");
            let text = arg_val(&args, "--text").unwrap_or("void-tunnel-ping");
            let sni = arg_val(&args, "--sni").unwrap_or("www.cloudflare.com");
            let pad: usize = arg_val(&args, "--pad").and_then(|v| v.parse().ok()).unwrap_or(24);
            println!("{}", spoof::preview_json(prof, text, sni, pad));
        }
        "score-snis" => {
            let target = arg_val(&args, "--target").unwrap_or("1.1.1.1:443");
            let probes: usize = arg_val(&args, "--probes").and_then(|v| v.parse().ok()).unwrap_or(2);
            let threads: usize = arg_val(&args, "--threads").and_then(|v| v.parse().ok()).unwrap_or(8);
            let frag = has_flag(&args, "--fragment");
            let snis = if let Some(p) = arg_val(&args, "--sni-file") {
                scanner::load_snis_file(p).unwrap_or_else(|_| reality_scorer::default_sni_list())
            } else {
                reality_scorer::default_sni_list()
            };
            let scores = reality_scorer::score_snis_parallel(target, &snis, probes, threads, 2000, frag);
            if has_flag(&args, "--json") {
                println!("{}", reality_scorer::scores_to_json(&scores));
            } else {
                for r in &scores {
                    println!(
                        "{:<26} grade={:<2} [{:<5}] score={:>5.1}  rtt={:>5.1}ms  jit={:>4.1}ms  {}",
                        r.sni, r.grade, r.bucket, r.score, r.avg_rtt_ms, r.jitter_ms, r.reason
                    );
                }
            }
        }
        "scan-v6" => {
            let count: usize = arg_val(&args, "--count").and_then(|v| v.parse().ok()).unwrap_or(14);
            let opts = parse_scan_opts(&args);
            let results = scanner::scan_ipv6_opts(count, &opts);
            print_and_save_results(&results, &args, 45);
        }
        "scan-v4" => {
            let count: usize = arg_val(&args, "--count").and_then(|v| v.parse().ok()).unwrap_or(15);
            let opts = parse_scan_opts(&args);
            let results = scanner::scan_ipv4_opts(count, &opts);
            print_and_save_results(&results, &args, 24);
        }
        "scan-file" => {
            let Some(path) = arg_val(&args, "--targets-file") else {
                eprintln!("usage: scan-file --targets-file <path> [--port 443] [--threads 16] [--fragment] [--gentle] [--sni host] [--tcp-only] [--json] [--out file]");
                std::process::exit(1);
            };
            let opts = parse_scan_opts(&args);
            let max_expand: usize = arg_val(&args, "--max").and_then(|v| v.parse().ok()).unwrap_or(1024);
            let text = match fs::read_to_string(path) {
                Ok(t) => t,
                Err(e) => {
                    eprintln!("failed to read {}: {}", path, e);
                    std::process::exit(1);
                }
            };
            let addrs = scanner::parse_targets_text(&text, opts.port, max_expand);
            let results = scanner::scan_addrs_parallel(&addrs, &opts);
            print_and_save_results(&results, &args, 45);
        }
        "find-sni" => {
            let target = arg_val(&args, "--target").unwrap_or("1.1.1.1:443");
            let opts = parse_scan_opts(&args);
            let snis: Vec<String> = if let Some(path) = arg_val(&args, "--sni-file") {
                match scanner::load_snis_file(path) {
                    Ok(v) => v,
                    Err(e) => {
                        eprintln!("failed to read {}: {}", path, e);
                        std::process::exit(1);
                    }
                }
            } else {
                scanner::DEFAULT_SNIS.iter().map(|s| s.to_string()).collect()
            };
            let results = scanner::find_snis_parallel(target, &snis, &opts);
            print_and_save_results(&results, &args, 28);
        }
        "pair" => {
            let hub = arg_val(&args, "--hub").unwrap_or("127.0.0.1");
            let drv = arg_val(&args, "--driver").unwrap_or("bridgemesh");
            let tr = arg_val(&args, "--transport").unwrap_or("scrap");
            let port: u16 = arg_val(&args, "--port").and_then(|v| v.parse().ok()).unwrap_or(3080);
            let sec = arg_val(&args, "--secret").unwrap_or("bridge-secret");
            let tok = crypto::hex_encode(&crypto::random_bytes(16));
            println!("{}", bundle::encode_bundle(hub, drv, tr, port, &tok, sec));
        }
        "serve" => {
            let listen = arg_val(&args, "--listen").unwrap_or("127.0.0.1:7799");
            serve(listen);
        }
        _ => {
            println!(
                "Void Tunnel Rust v{}\n\nUsage:\n  serve [--listen 127.0.0.1:7799]\n  scan-v4 [--count 15] [--port 443] [--threads 16] [--sni www.cloudflare.com] [--fragment] [--gentle] [--tcp-only] [--json] [--out file]\n  scan-v6 [--count 14] [--port 443] [--threads 16] [--sni www.cloudflare.com] [--fragment] [--gentle] [--tcp-only] [--json] [--out file]\n  scan-file --targets-file <path> [--port 443] [--threads 16] [--fragment] [--gentle] [--json] [--out file]\n  find-sni [--target 1.1.1.1:443] [--threads 16] [--sni-file list.txt] [--fragment] [--gentle] [--json] [--out file]\n  pair [--hub IP] [--driver bridgemesh] [--transport scrap] [--port 3080] [--secret SEC]\n  sarab-check | modes | presets | version",
                VERSION
            );
        }
    }
}

fn query_param<'a>(query: &'a str, key: &str) -> Option<&'a str> {
    query.split('&').find_map(|pair| {
        let (k, v) = pair.split_once('=')?;
        if k == key { Some(v) } else { None }
    })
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
    let raw_target = first_line.split_whitespace().nth(1).unwrap_or("/");
    let (path, query) = raw_target.split_once('?').unwrap_or((raw_target, ""));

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
                    r#"{{"hostname":"void-tunnel","os":"{}","arch":"{}","cpus":1,"goroutines":0,"mem_used_mb":0,"mem_total_mb":0,"process_ram_mb":5.0,"net_rx_mbps":0,"net_tx_mbps":0,"total_rx_gb":0,"total_tx_gb":0,"bbr":false,"uptime_seconds":0}}"#,
                    st.os,
                    std::env::consts::ARCH
                ),
            )
        }
        "/api/modes" => ("200 OK", "application/json", presets::modes_json().to_string()),
        "/api/presets" => ("200 OK", "application/json", presets::presets_json().to_string()),
        "/api/spoof/profiles" => ("200 OK", "application/json", spoof::all_profiles_json()),
        "/api/spoof/preview" => {
            let prof = query_param(query, "profile").unwrap_or("tls-appdata");
            let text = query_param(query, "text").unwrap_or("void-tunnel-ping");
            let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com");
            let pad = query_param(query, "pad").and_then(|v| v.parse::<usize>().ok()).unwrap_or(24);
            ("200 OK", "application/json", spoof::preview_json(prof, text, sni, pad))
        }
        "/api/reality/score" => {
            let target = query_param(query, "target").unwrap_or("1.1.1.1:443");
            let probes = query_param(query, "probes").and_then(|v| v.parse::<usize>().ok()).unwrap_or(2);
            let threads = query_param(query, "threads").and_then(|v| v.parse::<usize>().ok()).unwrap_or(8);
            let frag = query_param(query, "fragment") == Some("1");
            let snis = reality_scorer::default_sni_list();
            let scores = reality_scorer::score_snis_parallel(target, &snis, probes, threads, 2000, frag);
            ("200 OK", "application/json", reality_scorer::scores_to_json(&scores))
        }
        "/api/reality/snippet" => {
            let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com");
            ("200 OK", "application/json", reality_scorer::reality_settings_snippet(sni))
        }
        "/api/sarab/check" => {
            let st = sarab::check_kernel();
            ("200 OK", "application/json", sarab::status_json(&st))
        }
        "/api/bundle" => {
            let tok = crypto::hex_encode(&crypto::random_bytes(16));
            let b = bundle::encode_bundle("127.0.0.1", "bridgemesh", "scrap", 3080, &tok, "bridge-secret");
            ("200 OK", "application/json", format!(r#"{{"bundle":"{}"}}"#, b))
        }
        "/api/scan/snis" => {
            let mut j = String::from("[");
            for (i, s) in scanner::DEFAULT_SNIS.iter().enumerate() {
                if i > 0 {
                    j.push(',');
                }
                j.push('"');
                j.push_str(s);
                j.push('"');
            }
            j.push(']');
            ("200 OK", "application/json", j)
        }
        "/api/scan/v4" | "/api/scan/v6" => {
            let count = query_param(query, "count")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(10)
                .min(200);
            let port = query_param(query, "port")
                .and_then(|v| v.parse::<u16>().ok())
                .unwrap_or(443);
            let threads = query_param(query, "threads")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(16);
            let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com").to_string();
            let frag = query_param(query, "fragment") == Some("1");
            let gentle = query_param(query, "gentle") == Some("1");
            let verify_tls = query_param(query, "tcp_only") != Some("1");
            let opts = scanner::ScanOptions {
                port,
                timeout_ms: 2000,
                threads,
                verify_tls,
                sni,
                fragment: if frag {
                    scanner::FragmentConfig::antidpi_default()
                } else {
                    scanner::FragmentConfig::default()
                },
                gentle,
            };
            let results = if path == "/api/scan/v6" {
                scanner::scan_ipv6_opts(count, &opts)
            } else {
                scanner::scan_ipv4_opts(count, &opts)
            };
            ("200 OK", "application/json", scanner::results_to_json(&results))
        }
        "/api/scan/sni" => {
            let target = query_param(query, "target").unwrap_or("1.1.1.1:443");
            let threads = query_param(query, "threads")
                .and_then(|v| v.parse::<usize>().ok())
                .unwrap_or(12);
            let frag = query_param(query, "fragment") == Some("1");
            let gentle = query_param(query, "gentle") == Some("1");
            let opts = scanner::ScanOptions {
                port: 443,
                timeout_ms: 2000,
                threads,
                verify_tls: true,
                sni: "www.cloudflare.com".into(),
                fragment: if frag {
                    scanner::FragmentConfig::antidpi_default()
                } else {
                    scanner::FragmentConfig::default()
                },
                gentle,
            };
            let snis: Vec<String> = scanner::DEFAULT_SNIS.iter().map(|s| s.to_string()).collect();
            let results = scanner::find_snis_parallel(target, &snis, &opts);
            ("200 OK", "application/json", scanner::results_to_json(&results))
        }
        "/api/scan/neighbors" => {
            let ip_s = query_param(query, "ip").unwrap_or("1.1.1.1");
            if let Ok(seed) = ip_s.parse::<std::net::Ipv4Addr>() {
                let count = query_param(query, "count")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(16)
                    .min(128);
                let port = query_param(query, "port")
                    .and_then(|v| v.parse::<u16>().ok())
                    .unwrap_or(443);
                let threads = query_param(query, "threads")
                    .and_then(|v| v.parse::<usize>().ok())
                    .unwrap_or(16);
                let sni = query_param(query, "sni").unwrap_or("www.cloudflare.com").to_string();
                let frag = query_param(query, "fragment") == Some("1");
                let gentle = query_param(query, "gentle") == Some("1");
                let opts = scanner::ScanOptions {
                    port,
                    timeout_ms: 2000,
                    threads,
                    verify_tls: query_param(query, "tcp_only") != Some("1"),
                    sni,
                    fragment: if frag {
                        scanner::FragmentConfig::antidpi_default()
                    } else {
                        scanner::FragmentConfig::default()
                    },
                    gentle,
                };
                let results = scanner::scan_neighbors_opts(seed, count, &opts);
                ("200 OK", "application/json", scanner::results_to_json(&results))
            } else {
                ("400 Bad Request", "application/json", r#"{"error":"invalid ipv4"}"#.to_string())
            }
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