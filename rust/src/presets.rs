/// Built-in BackPack-style tuning presets in pure Rust.

pub fn presets_json() -> &'static str {
    r#"[
  {"id":"balance","name":"Balance","name_fa":"متعادل (Balance)","pool_size":6,"channel_size":2048,"so_rcvbuf":2097152,"so_sndbuf":2097152,"mux_con":2,"heartbeat_sec":20,"keepalive_sec":60,"nodelay":true},
  {"id":"turbo","name":"Turbo","name_fa":"توربو (Turbo)","pool_size":12,"channel_size":4096,"so_rcvbuf":8388608,"so_sndbuf":8388608,"mux_con":2,"heartbeat_sec":25,"keepalive_sec":60,"nodelay":true},
  {"id":"aggressive","name":"Aggressive","name_fa":"تهاجمی (Aggressive)","pool_size":24,"channel_size":8192,"so_rcvbuf":16777216,"so_sndbuf":16777216,"mux_con":4,"heartbeat_sec":10,"keepalive_sec":30,"nodelay":true},
  {"id":"gaming","name":"Gaming / Low-Latency","name_fa":"گیمینگ / پینگ پایین","pool_size":4,"channel_size":1024,"so_rcvbuf":1048576,"so_sndbuf":1048576,"mux_con":1,"heartbeat_sec":5,"keepalive_sec":20,"nodelay":true},
  {"id":"low-ram","name":"Low-RAM (512MB VPS)","name_fa":"کم‌مصرف (VPS ۵۱۲ مگ)","pool_size":2,"channel_size":512,"so_rcvbuf":524288,"so_sndbuf":524288,"mux_con":1,"heartbeat_sec":30,"keepalive_sec":60,"nodelay":true}
]"#
}

pub fn modes_json() -> &'static str {
    r#"[
  {"id":"bm-rev-stealth","priority":1,"engine":"bridgemesh","name":"Reverse TCP + Stealth","direction":"reverse","cover":"stealth","native_runnable":true},
  {"id":"bm-rev-chameleon","priority":2,"engine":"bridgemesh","name":"Reverse Chameleon","direction":"reverse","cover":"chameleon","native_runnable":true},
  {"id":"bm-rev-wss","priority":3,"engine":"bridgemesh","name":"Reverse WSS (TLS 1.3)","direction":"reverse","cover":"tls13-ws","native_runnable":true},
  {"id":"bm-rev-tls","priority":4,"engine":"bridgemesh","name":"Reverse TLS 1.3","direction":"reverse","cover":"tls13-alpn","native_runnable":true},
  {"id":"bm-rev-ledger","priority":5,"engine":"bridgemesh","name":"Reverse Ledger","direction":"reverse","cover":"ledger","native_runnable":true},
  {"id":"bm-rev-scrap","priority":6,"engine":"bridgemesh","name":"Reverse Scrap (HTTP+nginx 404)","direction":"reverse","cover":"scrap","native_runnable":true},
  {"id":"bm-rev-sudoku","priority":7,"engine":"bridgemesh","name":"Reverse Sudoku (ASCII)","direction":"reverse","cover":"sudoku","native_runnable":true},
  {"id":"bm-rev-entropy","priority":8,"engine":"bridgemesh","name":"Reverse Entropy (Low-Hamming)","direction":"reverse","cover":"entropy","native_runnable":true},
  {"id":"bm-rev-splash","priority":9,"engine":"bridgemesh","name":"Reverse Splash (Padded)","direction":"reverse","cover":"splash","native_runnable":true},
  {"id":"bm-rev-dns-shape","priority":10,"engine":"bridgemesh","name":"Reverse DNS-Shape","direction":"reverse","cover":"dns-tcp","native_runnable":true},
  {"id":"wt-rev-tcp","priority":11,"engine":"wattun","name":"WatTunnel Reverse TCP","direction":"reverse","cover":"aes-gcm-compact","native_runnable":true},
  {"id":"bm-dir-wattunnel","priority":12,"engine":"wattun","name":"WatTunnel Direct TCP","direction":"direct","cover":"aes-gcm-compact","native_runnable":true},
  {"id":"bm-sarab-multipath","priority":13,"engine":"bridgemesh","name":"Sarab Multi-Path (4 Paths)","direction":"direct","cover":"key-masked-start","native_runnable":true},
  {"id":"bm-mirage-split","priority":14,"engine":"bridgemesh","name":"Mirage-Split (Asymmetric Up/Down)","direction":"bonded","cover":"scrap+dns-shape","native_runnable":false},
  {"id":"bm-pulse-rotate","priority":15,"engine":"bridgemesh","name":"Pulse-Rotate (Zero-Drop Rotating)","direction":"reverse","cover":"multi-cover","native_runnable":true}
]"#
}
