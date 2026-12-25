package modes

import (
	"fmt"
	"strings"

	"github.com/VoidStudioos/bridgemesh/internal/dataplane"
)

// ModeSpec describes one distinct tunnel architecture (Engine × Direction × Transport × Cover).
type ModeSpec struct {
	ID              string                  `json:"id"`
	Priority        int                     `json:"priority"`
	Engine          string                  `json:"engine"`    // bridgemesh, backpack, wattun, backhaul, waterwall, nodepass, rathole, paqet, gost, kernel
	Name            string                  `json:"name"`
	Direction       string                  `json:"direction"` // reverse, direct, l3-direct, bonded, kernel
	Transport       string                  `json:"transport"`
	Cover           string                  `json:"cover"`
	DPILevel        string                  `json:"dpi_level"` // extreme, high, medium, low
	NativeRunnable  bool                    `json:"native_runnable"`
	NativeDirection dataplane.Direction     `json:"native_direction,omitempty"`
	NativeWire      dataplane.TransportWire `json:"native_wire,omitempty"`
	SummaryFA       string                  `json:"summary_fa"`
}

// All returns the complete priority-ordered catalog of 48 Reverse, Direct, L3, Bonded, and Kernel tunnel modes.
func All() []ModeSpec {
	return []ModeSpec{
		// --- Priority 1..14: Directly runnable & live-benchmarkable wire modes (Iran ⇄ Kharej) ---
		{
			ID: "bm-rev-stealth", Priority: 1, Engine: "bridgemesh",
			Name: "Reverse TCP + Stealth (Zero-Fingerprint)", Direction: "reverse",
			Transport: "tcp", Cover: "stealth", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireStealth,
			SummaryFA: "معکوس (خارج←ایران) با رمزنگاری بدون امضا و پدینگ تصادفی؛ مقاوم‌ترین حالت در برابر فیلترینگ سنگین.",
		},
		{
			ID: "bm-rev-chameleon", Priority: 2, Engine: "bridgemesh",
			Name: "Reverse Chameleon (Rotating Multi-Cover)", Direction: "reverse",
			Transport: "tcpmux", Cover: "chameleon", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireChameleon,
			SummaryFA: "معکوس چندپوششی (الگوبرداری از BackPack Chameleon): چرخش خودکار بین Stealth، WebSocket و Ledger روی هر اتصال.",
		},
		{
			ID: "bm-rev-wss", Priority: 3, Engine: "bridgemesh",
			Name: "Reverse WSS (TLS 1.3 + WebSocket)", Direction: "reverse",
			Transport: "wss", Cover: "tls13-ws", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireWSS,
			SummaryFA: "معکوس روی TLS 1.3 با ALPN مرورگر و فریم WebSocket؛ شبیه ترافیک HTTPS معمولی.",
		},
		{
			ID: "bm-rev-tls", Priority: 4, Engine: "bridgemesh",
			Name: "Reverse TLS 1.3 Pool", Direction: "reverse",
			Transport: "tls", Cover: "tls13-alpn", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireTLS,
			SummaryFA: "استخر اتصال معکوس روی TLS 1.3 خالص با تأخیر بسیار پایین.",
		},
		{
			ID: "bm-rev-ledger", Priority: 5, Engine: "bridgemesh",
			Name: "Reverse Ledger (HTTP Log-Ingest Mimic)", Direction: "reverse",
			Transport: "tcp", Cover: "ledger", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireLedger,
			SummaryFA: "معکوس با پوشش ارسال لاگ ابری (Vector NDJSON) و جریان رمزنگاری‌شده.",
		},
		{
			ID: "bm-dir-stealth", Priority: 6, Engine: "bridgemesh",
			Name: "Direct TCP + Stealth (Iran → Kharej)", Direction: "direct",
			Transport: "tcp", Cover: "stealth", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireStealth,
			SummaryFA: "مستقیم (ایران←خارج) بدون هیچ بایت ثابت در هدر؛ مناسب وقتی اتصال ورودی به ایران محدود است.",
		},
		{
			ID: "bm-dir-chameleon", Priority: 7, Engine: "bridgemesh",
			Name: "Direct Chameleon (Multi-Cover Direct)", Direction: "direct",
			Transport: "tcp", Cover: "chameleon", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireChameleon,
			SummaryFA: "مستقیم چندپوششی با تغییر تصادفی امضای هر نشست.",
		},
		{
			ID: "bm-dir-wss", Priority: 8, Engine: "bridgemesh",
			Name: "Direct WSS (TLS 1.3 + WebSocket)", Direction: "direct",
			Transport: "wss", Cover: "tls13-ws", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireWSS,
			SummaryFA: "مستقیم (ایران←خارج) در پوشش کامل HTTPS/WSS.",
		},
		{
			ID: "bm-dir-tls", Priority: 9, Engine: "bridgemesh",
			Name: "Direct TLS 1.3", Direction: "direct",
			Transport: "tls", Cover: "tls13-alpn", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireTLS,
			SummaryFA: "مستقیم روی TLS 1.3 با هندشیک سریع و بدون سربار WebSocket.",
		},
		{
			ID: "bm-dir-ledger", Priority: 10, Engine: "bridgemesh",
			Name: "Direct Ledger (Log Shipper Mimic)", Direction: "direct",
			Transport: "tcp", Cover: "ledger", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireLedger,
			SummaryFA: "مستقیم با شبیه‌سازی ترافیک ارسال لاگ سرور.",
		},
		{
			ID: "bm-rev-ws", Priority: 11, Engine: "bridgemesh",
			Name: "Reverse WebSocket", Direction: "reverse",
			Transport: "ws", Cover: "http-ws", DPILevel: "medium",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireWS,
			SummaryFA: "معکوس با Upgrade استاندارد WebSocket و سرعت بالا.",
		},
		{
			ID: "bm-dir-ws", Priority: 12, Engine: "bridgemesh",
			Name: "Direct WebSocket", Direction: "direct",
			Transport: "ws", Cover: "http-ws", DPILevel: "medium",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireWS,
			SummaryFA: "مستقیم با فریم HTTP WebSocket.",
		},
		{
			ID: "bm-rev-tcp", Priority: 13, Engine: "bridgemesh",
			Name: "Reverse Raw TCP Pool", Direction: "reverse",
			Transport: "tcp", Cover: "none", DPILevel: "low",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireTCP,
			SummaryFA: "بیشترین سرعت خام روی مسیرهایی که TCP بین دو دیتاسنتر فیلتر نیست.",
		},
		{
			ID: "bm-dir-tcp", Priority: 14, Engine: "bridgemesh",
			Name: "Direct Raw TCP", Direction: "direct",
			Transport: "tcp", Cover: "none", DPILevel: "low",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireTCP,
			SummaryFA: "اتصال مستقیم TCP خام با کمترین مصرف CPU.",
		},

		// --- Complete BackPack v2.1.0 Catalog (Reverse, HTTPS Wrappers, Direct PCK, L3 GRE+Noise, AWG, Kernel) ---
		{
			ID: "bp-rev-stealth", Priority: 15, Engine: "backpack",
			Name: "BackPack Reverse TCP + Stealth (Noise)", Direction: "reverse",
			Transport: "stealth", Cover: "noise-nnpsk0", DPILevel: "extreme",
			SummaryFA: "موتور BackPack معکوس با رمزنگاری Noise بدون هیچ fingerprint.",
		},
		{
			ID: "bp-rev-chameleon", Priority: 16, Engine: "backpack",
			Name: "BackPack Reverse TCPMux + Chameleon", Direction: "reverse",
			Transport: "tcpmux", Cover: "chameleon (ledger/sudoku/entropy/stealth+)", DPILevel: "extreme",
			SummaryFA: "مالتی‌پلکس BackPack با تعویض تصادفی ۴ پوشش مختلف در طول زمان بدون قطع استریم‌ها.",
		},
		{
			ID: "bp-rev-tide", Priority: 17, Engine: "backpack",
			Name: "BackPack Reverse TCPMux + Tide (Asymmetric 4-Socket)", Direction: "reverse",
			Transport: "tcpmux", Cover: "tide", DPILevel: "extreme",
			SummaryFA: "تقسیم آپلود و دانلود روی ۴ سوکت نامتقارن شبیه log-shipper و watcher.",
		},
		{
			ID: "bp-rev-pck", Priority: 18, Engine: "backpack",
			Name: "BackPack Reverse TCP + PCK (Raw Packet KCP)", Direction: "reverse",
			Transport: "pck", Cover: "raw-tcp-kcp", DPILevel: "extreme",
			SummaryFA: "عبور از استک TCP کرنل با پکت خام؛ مخصوص مسیرهایی که TCP بعد از چند ثانیه فریز می‌شود.",
		},
		{
			ID: "bp-rev-tcpmux", Priority: 19, Engine: "backpack",
			Name: "BackPack Reverse TCP Mux (Turbo)", Direction: "reverse",
			Transport: "tcpmux", Cover: "stealth+", DPILevel: "high",
			SummaryFA: "مناسب سرویس‌هایی با تعداد زیادی اتصال کوتاه و موازی.",
		},
		{
			ID: "bp-rev-tcp", Priority: 20, Engine: "backpack",
			Name: "BackPack Reverse TCP (Turbo)", Direction: "reverse",
			Transport: "tcp", Cover: "none", DPILevel: "low",
			SummaryFA: "حالت استاندارد و پرسرعت BackPack (مشابه server-9000 فعلی شما).",
		},
		{
			ID: "bp-rev-wssmux", Priority: 21, Engine: "backpack",
			Name: "BackPack Reverse WSS Mux + Camouflage", Direction: "reverse",
			Transport: "wssmux", Cover: "tls-ws-camouflage", DPILevel: "high",
			SummaryFA: "WebSocket مالتی‌پلکس داخل TLS با صفحه پوشش وب و سازگار با CDN.",
		},
		{
			ID: "bp-rev-wss", Priority: 22, Engine: "backpack",
			Name: "BackPack Reverse WSS", Direction: "reverse",
			Transport: "wss", Cover: "tls-ws", DPILevel: "high",
			SummaryFA: "هر کاربر روی یک اتصال WSS اختصاصی بدون Head-of-Line blocking.",
		},
		{
			ID: "bp-rev-wsmux", Priority: 23, Engine: "backpack",
			Name: "BackPack Reverse WS Mux", Direction: "reverse",
			Transport: "wsmux", Cover: "http-ws", DPILevel: "medium",
			SummaryFA: "WebSocket مالتی‌پلکس بدون سربار رمزنگاری TLS.",
		},
		{
			ID: "bp-rev-kcp", Priority: 24, Engine: "backpack",
			Name: "BackPack Reverse UDP + KCP + FEC", Direction: "reverse",
			Transport: "kcp", Cover: "kcp-fec", DPILevel: "medium",
			SummaryFA: "تصحیح خطای پیش‌رو (FEC) همیشه‌روشن برای مسیرهای دارای پکت‌لاس بالا.",
		},
		{
			ID: "bp-rev-xdi", Priority: 25, Engine: "backpack",
			Name: "BackPack Reverse xDi (ICMP Echo Tunnel)", Direction: "reverse",
			Transport: "xdi", Cover: "icmp-echo", DPILevel: "extreme",
			SummaryFA: "تانل معکوس داخل پکت‌های Ping (ICMPv4/v6) وقتی همه‌ی پورت‌های TCP/UDP بسته باشند.",
		},
		{
			ID: "bp-rev-vision", Priority: 26, Engine: "backpack",
			Name: "BackPack Reverse HTTPS Vision (VLESS REALITY)", Direction: "reverse",
			Transport: "tcp+xray-vision", Cover: "reality-vision", DPILevel: "extreme",
			SummaryFA: "پوشش کامل TLS 1.3 REALITY با SNI واقعی سایت‌های سفید.",
		},
		{
			ID: "bp-rev-xhttp", Priority: 27, Engine: "backpack",
			Name: "BackPack Reverse HTTPS XHTTP", Direction: "reverse",
			Transport: "tcp+xray-xhttp", Cover: "xhttp-tls", DPILevel: "extreme",
			SummaryFA: "حمل تانل معکوس BackPack روی Xray XHTTP.",
		},
		{
			ID: "bp-rev-naive", Priority: 28, Engine: "backpack",
			Name: "BackPack Reverse HTTPS Native (NaiveProxy H2)", Direction: "reverse",
			Transport: "tcp+naive", Cover: "chromium-h2", DPILevel: "extreme",
			SummaryFA: "استک واقعی مرورگر Chromium HTTP/2 با sing-box و NaiveProxy.",
		},
		{
			ID: "bp-dir-pck", Priority: 29, Engine: "backpack",
			Name: "BackPack Direct PCK (Paqet Raw TCP)", Direction: "direct",
			Transport: "pck", Cover: "crafted-tcp-kcp", DPILevel: "extreme",
			SummaryFA: "تانل مستقیم پورت‌فوروارد با KCP روی سگمنت‌های خام TCP بدون TUN.",
		},
		{
			ID: "bp-l3-xdi", Priority: 30, Engine: "backpack",
			Name: "BackPack Direct L3 GRE+Noise over ICMP (xDi)", Direction: "l3-direct",
			Transport: "xdi", Cover: "gre-noise-icmp", DPILevel: "extreme",
			SummaryFA: "لینک لایه ۳ خصوصی (10.10.0.1/30) با GRE+Noise رمزنگاری‌شده روی ICMP و Auto-MTU.",
		},
		{
			ID: "bp-l3-sni", Priority: 31, Engine: "backpack",
			Name: "BackPack Direct L3 GRE+Noise over SNI Spoof", Direction: "l3-direct",
			Transport: "sni", Cover: "gre-noise-sni", DPILevel: "extreme",
			SummaryFA: "لینک لایه ۳ رمزنگاری‌شده با پوشش SNI Spoofing.",
		},
		{
			ID: "bp-l3-spoof", Priority: 32, Engine: "backpack",
			Name: "BackPack Direct L3 GRE+Noise over IP Spoof", Direction: "l3-direct",
			Transport: "spoof", Cover: "gre-noise-ipspoof", DPILevel: "extreme",
			SummaryFA: "لینک لایه ۳ با جعل آدرس مبدأ برای عبور از فایروال‌های لیست سفید.",
		},
		{
			ID: "bp-dir-awg", Priority: 33, Engine: "backpack",
			Name: "BackPack Direct AmneziaWG", Direction: "direct",
			Transport: "awg", Cover: "amneziawg-junk-padding", DPILevel: "extreme",
			SummaryFA: "WireGuard مبهم‌سازی‌شده با Junk Packets و هدرهای تصادفی ضد-DPI.",
		},
		{
			ID: "bp-kern-gre", Priority: 34, Engine: "backpack",
			Name: "BackPack Direct Kernel GRE / ip6gre", Direction: "kernel",
			Transport: "gre", Cover: "ip-proto-47", DPILevel: "low",
			SummaryFA: "GRE مستقیم داخل کرنل لینوکس با کلید یکتا و کشف خودکار MTU (کمترین مصرف CPU).",
		},
		{
			ID: "bp-kern-fou", Priority: 35, Engine: "backpack",
			Name: "BackPack Direct Kernel FOU-GRE / GUE-IPIP", Direction: "kernel",
			Transport: "fou-gre", Cover: "udp-encap-gre", DPILevel: "medium",
			SummaryFA: "کپسوله‌سازی GRE کرنل داخل UDP برای عبور از مسیرهایی که پروتکل ۴۷ را می‌بندند.",
		},
		{
			ID: "bp-kern-xgre", Priority: 36, Engine: "backpack",
			Name: "BackPack Direct Kernel xGRE (XOR GRE)", Direction: "kernel",
			Transport: "xgre", Cover: "xor-gre", DPILevel: "medium",
			SummaryFA: "GRE کرنل با مبهم‌سازی XOR در برابر بازرسی ساده بسته.",
		},

		// --- Complete WatTunnel v4.6.4 Catalog (Direct, Reverse, Bonded, DNS-53, ICMP) ---
		{
			ID: "wt-bonded-adaptive", Priority: 37, Engine: "wattun",
			Name: "WatTunnel Bonded Direct + Reverse (Zero-Drop)", Direction: "bonded",
			Transport: "tcp+reverse", Cover: "aes-gcm-x25519", DPILevel: "extreme",
			SummaryFA: "ترکیب هم‌زمان مسیر مستقیم و معکوس در یک نشست بدون حتی یک پکت قطعی هنگام سوییچ.",
		},
		{
			ID: "wt-dir-tcp-mimic", Priority: 38, Engine: "wattun",
			Name: "WatTunnel Direct TCP + Fake-SNI Desync", Direction: "direct",
			Transport: "tcp", Cover: "fake-sni-rst-pool", DPILevel: "extreme",
			SummaryFA: "مستقیم با Fake-SNI و چرخش استخر اتصال؛ مخصوص مسیرهایی که بعد از ۳ کیلوبایت قطع می‌شوند.",
		},
		{
			ID: "wt-dir-udp-dns", Priority: 39, Engine: "wattun",
			Name: "WatTunnel Direct UDP-DNS (Port 53 Shaped)", Direction: "direct",
			Transport: "udp-dns", Cover: "dns-query-shape", DPILevel: "extreme",
			SummaryFA: "حمل ترافیک پرسرعت در قالب پکت‌های DNS روی پورت ۵۳.",
		},
		{
			ID: "wt-dir-icmp", Priority: 40, Engine: "wattun",
			Name: "WatTunnel Direct ICMP (33 MB/s Zero-Copy)", Direction: "direct",
			Transport: "icmp", Cover: "icmp-aes-gcm", DPILevel: "extreme",
			SummaryFA: "سریع‌ترین تانل ICMP با شتاب‌دهنده سخت‌افزاری AES-128-GCM وقتی فقط پینگ باز است.",
		},
		{
			ID: "wt-rev-wss", Priority: 41, Engine: "wattun",
			Name: "WatTunnel Reverse WSS + Cloudflare ECH", Direction: "reverse",
			Transport: "wss", Cover: "utls-ech", DPILevel: "extreme",
			SummaryFA: "معکوس از طریق CDN کلودفلر با Encrypted Client Hello.",
		},
		{
			ID: "wt-rev-tcp", Priority: 42, Engine: "wattun",
			Name: "WatTunnel Reverse TCP (AES-256-GCM)", Direction: "reverse",
			Transport: "tcp-reverse", Cover: "aes-gcm-compact", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireWatTunnel,
			SummaryFA: "تانل معکوس فوق‌سبک با هدر فشرده‌ی WatTunnel و رمزنگاری استاندارد AES-256-GCM AEAD.",
		},

		// --- Hashem / Backhaul / WaterWall / NodePass / Rathole / Paqet / GOST ---
		{
			ID: "bh-rev-tcpmux", Priority: 43, Engine: "backhaul",
			Name: "Backhaul Reverse TCPMux (mux_con=2)", Direction: "reverse",
			Transport: "tcpmux", Cover: "none", DPILevel: "medium",
			SummaryFA: "موتور Backhaul با تنظیم بهینه mux_con=2 برای جلوگیری از قفل شدن استریم‌ها در پکت‌لاس.",
		},
		{
			ID: "ww-dir-reality", Priority: 44, Engine: "waterwall",
			Name: "WaterWall Direct / Reverse Chain", Direction: "direct",
			Transport: "tcp/reality", Cover: "waterwall-chain", DPILevel: "extreme",
			SummaryFA: "زنجیره‌ی ماژولار WaterWall (مشابه سرویس فعال پورت 28500 شما).",
		},
		{
			ID: "np-rev-quic", Priority: 45, Engine: "nodepass",
			Name: "NodePass Reverse TLS / QUIC Pool", Direction: "reverse",
			Transport: "quic", Cover: "tls-self", DPILevel: "high",
			SummaryFA: "جداسازی کامل کانال کنترل و دیتا با استخر اتصال خودکار NodePass.",
		},
		{
			ID: "rh-rev-noise", Priority: 46, Engine: "rathole",
			Name: "Rathole Reverse Noise Protocol", Direction: "reverse",
			Transport: "noise", Cover: "noise-nk", DPILevel: "high",
			SummaryFA: "پروکسی معکوس Rust بسیار کم‌مصرف با پروتکل رمزنگاری Noise.",
		},
		{
			ID: "pq-dir-kcpraw", Priority: 47, Engine: "paqet",
			Name: "Paqet / Raket Direct Raw-Socket KCP", Direction: "direct",
			Transport: "kcp-raw", Cover: "raw-tcp- craft", DPILevel: "extreme",
			SummaryFA: "معادل موتور Raket در پنل هاشم: ارسال TCP و UDP روی پکت خام رمزنگاری‌شده.",
		},
		{
			ID: "gre-l2tp-pass", Priority: 48, Engine: "kernel",
			Name: "GRE (Direct / 6to4 / 4in6) + L2TP/IPsec Pass-Through", Direction: "kernel",
			Transport: "gre+l2tp", Cover: "proto-47-41", DPILevel: "medium",
			SummaryFA: "معادل کامل حامل‌های GRE و عبور L2TP/IPsec کرنل در پنل هاشم v3.5.0.",
		},
		{
			ID: "bm-sarab-multipath", Priority: 49, Engine: "bridgemesh",
			Name: "Sarab Multi-Path (4 Paths / Per-User / Key-Masked)", Direction: "direct",
			Transport: "tcp-multipath", Cover: "key-masked-start", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireTCP,
			SummaryFA: "الهام‌گرفته از سراب: اتصال جداگانه‌ی هر کاربر (بدون HOL blocking)، ۴ مسیر روی هر پورت (IPv4 + ذخیره IPv6)، پوشاندن شروع اتصال با کلید مشترک، و بررسی آمادگی eBPF/Linux 6.6+.",
		},
		{
			ID: "bm-rev-scrap", Priority: 50, Engine: "bridgemesh",
			Name: "Reverse Scrap (HTTP Upload + nginx 404 Decoy)", Direction: "reverse",
			Transport: "tcp", Cover: "scrap", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireScrap,
			SummaryFA: "الگوبرداری از BackPack Scrap: پوشش آپلود HTTP/1.1 با کوکی یک‌بارمصرف، AES-256-GCM AEAD، و پاسخ 404 شبیه nginx به اسکنرها.",
		},
		{
			ID: "bm-rev-sudoku", Priority: 51, Engine: "bridgemesh",
			Name: "Reverse Sudoku (Printable ASCII AEAD)", Direction: "reverse",
			Transport: "tcp", Cover: "sudoku", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireSudoku,
			SummaryFA: "الگوبرداری از BackPack Sudoku: تبدیل استریم AES-256-GCM به کاراکترهای قابل‌چاپ ASCII برای عبور از فیلترهای تشخیص ترافیک رمزنگاری‌شده.",
		},
		{
			ID: "bm-rev-entropy", Priority: 52, Engine: "bridgemesh",
			Name: "Reverse Entropy (Low-Hamming AEAD)", Direction: "reverse",
			Transport: "tcp", Cover: "entropy", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireEntropy,
			SummaryFA: "الگوبرداری از پوشش Entropy در BackPack Chameleon: کدگذاری کم‌چگالی (حداکثر ۲ بیت 1 در هر بایت) ضد تشخیص آنتروپی DPI.",
		},
		{
			ID: "bm-rev-splash", Priority: 53, Engine: "bridgemesh",
			Name: "Reverse Splash (Handshake-Size Padding AEAD)", Direction: "reverse",
			Transport: "tcp", Cover: "splash", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireSplash,
			SummaryFA: "الگوبرداری از BackPack Splash: پدینگ تصادفی ۶۴ تا ۳۲۰ بایتی روی شروع اتصال برای مخفی کردن سایز هندشیک داخلی TLS/VLESS.",
		},
		{
			ID: "bm-rev-dns-shape", Priority: 54, Engine: "bridgemesh",
			Name: "Reverse DNS-Shape (DNS-over-TCP Mimic AEAD)", Direction: "reverse",
			Transport: "dns-shape", Cover: "dns-tcp-aead", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireDNSShape,
			SummaryFA: "الگوبرداری از WatTunnel DNS-Shaped: هدر ۱۲ بایتی شبیه پرس‌وجوی استاندارد DNS-over-TCP روی استریم رمزنگاری‌شده.",
		},
		{
			ID: "bm-dir-wattunnel", Priority: 55, Engine: "wattun",
			Name: "WatTunnel Direct TCP (AES-256-GCM)", Direction: "direct",
			Transport: "wattunnel", Cover: "aes-gcm-compact", DPILevel: "high",
			NativeRunnable: true, NativeDirection: dataplane.DirectionDirect, NativeWire: dataplane.WireWatTunnel,
			SummaryFA: "حالت مستقیم WatTunnel با هدر فشرده و رمزنگاری AES-256-GCM AEAD — قابل بنچمارک و اجرای زنده.",
		},
		{
			ID: "bm-mirage-split", Priority: 56, Engine: "bridgemesh",
			Name: "Mirage-Split (Asymmetric Up/Down Covers)", Direction: "bonded",
			Transport: "split-dual", Cover: "scrap↑ + dns-shape↓", DPILevel: "extreme",
			SummaryFA: "ایده‌ی اختصاصی Bridge: ارسال آپلود روی یک پوشش (مثلاً Scrap) و دریافت دانلود روی پوشش کاملاً متفاوت (مثلاً DNS-Shape یا Stealth) با SessionID مشترک.",
		},
		{
			ID: "bm-pulse-rotate", Priority: 57, Engine: "bridgemesh",
			Name: "Pulse-Rotate (Zero-Drop Rotating Covers)", Direction: "reverse",
			Transport: "pulse-rotate", Cover: "stealth/scrap/splash/dns/ledger/wt", DPILevel: "extreme",
			NativeRunnable: true, NativeDirection: dataplane.DirectionReverse, NativeWire: dataplane.WireChameleon,
			SummaryFA: "ایده‌ی اختصاصی Bridge: چرخش بدون قطع و غیرتکراری بین ۶ پوشش AES-256-GCM برای جلوگیری از شناسایی جریان‌های طولانی.",
		},
	}
}

// Find looks up a ModeSpec by ID.
func Find(id string) (ModeSpec, bool) {
	for _, m := range All() {
		if m.ID == id {
			return m, true
		}
	}
	return ModeSpec{}, false
}

// RenderExternalConfig generates exact, production-valid config files for external engines (BackPack v2.1, WatTunnel v4.6, Backhaul, etc.).
func RenderExternalConfig(m ModeSpec, role string, hubIP string, controlPort int, token string, ports []string) string {
	isHub := role == "hub"
	if len(ports) == 0 {
		ports = []string{"443", "8443"}
	}
	quotedPorts := make([]string, 0, len(ports))
	for _, p := range ports {
		quotedPorts = append(quotedPorts, fmt.Sprintf("%q", p))
	}

	switch m.Engine {
	case "backpack":
		if m.Direction == "l3-direct" {
			localTun, peerTun := "10.10.0.1/30", "10.10.0.2"
			if !isHub {
				localTun, peerTun = "10.10.0.2/30", "10.10.0.1"
			}
			return fmt.Sprintf(`# BackPack v2.1.0 — Direct Layer-3 GRE + Noise (%s)
[l3]
encap = "gre"
carrier = %q
listen_addr = "0.0.0.0:%d"
remote_addr = "%s:%d"
address = %q
peer_address = %q
token = %q
auto_mtu = true
ports = [%s]
`, m.Transport, m.Transport, controlPort, hubIP, controlPort, localTun, peerTun, token, strings.Join(quotedPorts, ", "))
		}
		if m.Direction == "kernel" {
			return fmt.Sprintf(`# BackPack v2.1.0 — Kernel Tunnel (%s)
[kernel]
method = %q
remote_ip = %q
address = %q
ports = [%s]
accept_udp = true
`, m.Transport, m.Transport, hubIP, map[bool]string{true: "10.20.0.1/30", false: "10.20.0.2/30"}[isHub], strings.Join(quotedPorts, ", "))
		}
		if m.Transport == "awg" {
			return fmt.Sprintf(`# BackPack v2.1.0 — Direct AmneziaWG
[awg]
interface = "bpawg0"
listen_port = %d
address = %q
peer_address = %q
mtu = 1380
keepalive = 25
ports = [%s]
`, controlPort, map[bool]string{true: "10.30.0.1/32", false: "10.30.0.2/32"}[isHub], map[bool]string{true: "10.30.0.2/32", false: "10.30.0.1/32"}[isHub], strings.Join(quotedPorts, ", "))
		}
		// Reverse BackPack [server] (Iran) / [client] (Kharej)
		enc := ""
		tr := m.Transport
		switch m.ID {
		case "bp-rev-chameleon":
			tr = "tcpmux"
			enc = "encryption = \"chameleon\"\nchameleon = [\"ledger\", \"sudoku:2083\", \"entropy:2087\", \"stealth+:8443\"]\n"
		case "bp-rev-tide":
			tr = "tcpmux"
			enc = "encryption = \"tide\"\n"
		case "bp-rev-tcpmux":
			enc = "encryption = \"stealth+\"\n"
		}
		if isHub {
			return fmt.Sprintf(`# BackPack v2.1.0 — Iran Entry [server] (%s)
[server]
bind_addr = "0.0.0.0:%d"
transport = %q
preset = "turbo"
token = %q
%saccept_udp = true
nodelay = true
keepalive_period = 60
heartbeat = 25
channel_size = 4096
ports = [%s]
`, m.Name, controlPort, tr, token, enc, strings.Join(quotedPorts, ", "))
		}
		return fmt.Sprintf(`# BackPack v2.1.0 — Kharej Exit [client] (%s)
[client]
remote_addr = "%s:%d"
transport = %q
preset = "turbo"
token = %q
%sconnection_pool = 8
nodelay = true
keepalive_period = 60
`, m.Name, hubIP, controlPort, tr, token, enc)

	case "wattun":
		yamlPorts := strings.Join(ports, "\n  - ")
		rev := m.Direction == "reverse"
		mode := map[bool]string{true: "client", false: "server"}[isHub]
		return fmt.Sprintf(`# WatTunnel v4.6.4 — %s (%s)
mode: %s
carrier: %s
reverse: %v
peer: %s:%d
sessions: 4
ports:
  - %s
`, m.Name, role, mode, m.Transport, rev, hubIP, controlPort, yamlPorts)

	case "backhaul":
		if isHub {
			return fmt.Sprintf(`[server]
bind_addr = "0.0.0.0:%d"
transport = %q
token = %q
mux_con = 2
skip_optz = true
accept_udp = true
ports = [%s]
`, controlPort, m.Transport, token, strings.Join(quotedPorts, ", "))
		}
		return fmt.Sprintf(`[client]
remote_addr = "%s:%d"
transport = %q
token = %q
mux_con = 2
skip_optz = true
connection_pool = 8
`, hubIP, controlPort, m.Transport, token)

	default:
		return fmt.Sprintf("# Mode: %s (%s / %s)\n# Role: %s | Peer: %s:%d | Ports: %v\n",
			m.Name, m.Engine, m.Direction, role, hubIP, controlPort, ports)
	}
}
