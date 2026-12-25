package ipv6

import (
	"strings"
	"testing"
)

func TestIPv6Helpers(t *testing.T) {
	if !IsIPv6("2a14:7c0:1742:d722::1") {
		t.Fatalf("expected raw IPv6 to return true")
	}
	if !IsIPv6("[2a14:7c0:1742:d722::1]:7788") {
		t.Fatalf("expected bracketed IPv6:port to return true")
	}
	if IsIPv6("176.117.107.180:7788") {
		t.Fatalf("expected IPv4:port to return false")
	}
	got := FormatEndpoint("2a14:7c0:1742:d722::1", 7788)
	if got != "[2a14:7c0:1742:d722::1]:7788" {
		t.Fatalf("unexpected formatted IPv6 endpoint: %s", got)
	}
	if FormatEndpoint("176.117.107.180", 7788) != "176.117.107.180:7788" {
		t.Fatalf("unexpected formatted IPv4 endpoint")
	}
	gre := RenderIP6GRE("vt6", "2a0c::1", "2a14::1", "10.10.20.1/30", 1380)
	if !strings.Contains(gre, "ip6gre") || !strings.Contains(gre, "mtu 1380") {
		t.Fatalf("unexpected ip6gre output: %s", gre)
	}
}
