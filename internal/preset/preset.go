package preset

import "strings"

// Profile defines a reusable tunnel tuning preset inspired by BackPack's performance presets.
type Profile struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	NameFA          string `json:"name_fa"`
	PoolSize        int    `json:"pool_size"`
	ChannelSize     int    `json:"channel_size"`
	SORcvBuf        int    `json:"so_rcvbuf"`
	SOSndBuf        int    `json:"so_sndbuf"`
	MuxCon          int    `json:"mux_con"`
	HeartbeatSec    int    `json:"heartbeat_sec"`
	KeepaliveSec    int    `json:"keepalive_sec"`
	NoDelay         bool   `json:"nodelay"`
	DescriptionFA   string `json:"description_fa"`
}

// All returns the built-in tuning presets for BridgeMesh tunnels.
func All() []Profile {
	return []Profile{
		{
			ID:            "balance",
			Name:          "Balance",
			NameFA:        "متعادل (Balance)",
			PoolSize:      6,
			ChannelSize:   2048,
			SORcvBuf:      2 * 1024 * 1024,
			SOSndBuf:      2 * 1024 * 1024,
			MuxCon:        2,
			HeartbeatSec:  20,
			KeepaliveSec:  60,
			NoDelay:       true,
			DescriptionFA: "تعادل بین سرعت، پینگ و مصرف منابع؛ مناسب استفاده‌ی روزمره.",
		},
		{
			ID:            "turbo",
			Name:          "Turbo",
			NameFA:        "توربو (Turbo)",
			PoolSize:      12,
			ChannelSize:   4096,
			SORcvBuf:      8 * 1024 * 1024,
			SOSndBuf:      8 * 1024 * 1024,
			MuxCon:        2,
			HeartbeatSec:  25,
			KeepaliveSec:  60,
			NoDelay:       true,
			DescriptionFA: "مشابه پروفایل Turbo در BackPack: بافر ۸ مگابایتی و استخر بزرگ برای بیشترین سرعت دانلود/آپلود.",
		},
		{
			ID:            "aggressive",
			Name:          "Aggressive",
			NameFA:        "تهاجمی (Aggressive)",
			PoolSize:      24,
			ChannelSize:   8192,
			SORcvBuf:      16 * 1024 * 1024,
			SOSndBuf:      16 * 1024 * 1024,
			MuxCon:        4,
			HeartbeatSec:  10,
			KeepaliveSec:  30,
			NoDelay:       true,
			DescriptionFA: "حداکثر اتصال موازی و بازیابی سریع برای مسیرهای پرترافیک و محدودشده (مصرف RAM/CPU بیشتر).",
		},
		{
			ID:            "gaming",
			Name:          "Gaming / Low-Latency",
			NameFA:        "گیمینگ / پینگ پایین",
			PoolSize:      4,
			ChannelSize:   1024,
			SORcvBuf:      1024 * 1024,
			SOSndBuf:      1024 * 1024,
			MuxCon:        1,
			HeartbeatSec:  5,
			KeepaliveSec:  20,
			NoDelay:       true,
			DescriptionFA: "کمترین جیتر و تأخیر با قطع Head-of-Line blocking (mux_con=1) و heartbeat سریع.",
		},
		{
			ID:            "low-ram",
			Name:          "Low-RAM (512MB VPS)",
			NameFA:        "کم‌مصرف (VPS ۵۱۲ مگ)",
			PoolSize:      2,
			ChannelSize:   512,
			SORcvBuf:      512 * 1024,
			SOSndBuf:      512 * 1024,
			MuxCon:        1,
			HeartbeatSec:  30,
			KeepaliveSec:  60,
			NoDelay:       true,
			DescriptionFA: "حداقل مصرف رم و CPU برای سرورهای کوچک یا ارزان.",
		},
	}
}

// Find looks up a preset profile by ID (case-insensitive).
func Find(id string) (Profile, bool) {
	want := strings.ToLower(strings.TrimSpace(id))
	for _, p := range All() {
		if p.ID == want {
			return p, true
		}
	}
	return Profile{}, false
}
