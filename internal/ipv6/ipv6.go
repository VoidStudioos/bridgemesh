package ipv6

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// IsIPv6 reports whether host or host:port refers to an IPv6 address.
func IsIPv6(addr string) bool {
	s := strings.TrimSpace(addr)
	if h, _, err := net.SplitHostPort(s); err == nil {
		s = h
	}
	s = strings.Trim(s, "[]")
	ip := net.ParseIP(s)
	return ip != nil && ip.To4() == nil
}

// FormatEndpoint returns a valid host:port string, automatically bracketing IPv6 literals.
func FormatEndpoint(host string, port int) string {
	h := strings.Trim(strings.TrimSpace(host), "[]")
	return net.JoinHostPort(h, strconv.Itoa(port))
}

// DualStackBind returns the standard Go dual-stack listen address for a TCP/UDP port.
func DualStackBind(port int) string {
	return fmt.Sprintf(":%d", port)
}

// LocalGlobalIPv6 enumerates all global unicast IPv6 addresses assigned to local interfaces.
func LocalGlobalIPv6() []string {
	var out []string
	ifaces, err := net.Interfaces()
	if err != nil {
		return out
	}
	for _, iface := range ifaces {
		if iface.Flags&net.FlagUp == 0 || iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		addrs, err := iface.Addrs()
		if err != nil {
			continue
		}
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			ip := ipNet.IP
			if ip.To4() == nil && ip.IsGlobalUnicast() && !ip.IsPrivate() {
				out = append(out, ip.String())
			}
		}
	}
	return out
}

// RenderIP6GRE produces Linux commands for a 4in6 / ip6gre tunnel between two public IPv6 addresses.
func RenderIP6GRE(iface, localV6, remoteV6, innerCIDR string, mtu int) string {
	if iface == "" {
		iface = "vt-ip6gre"
	}
	if mtu <= 0 {
		mtu = 1380
	}
	if innerCIDR == "" {
		innerCIDR = "10.10.20.1/30"
	}
	return fmt.Sprintf(`ip -6 tunnel add %s mode ip6gre remote %s local %s
ip link set %s mtu %d up
ip addr add %s dev %s
`, iface, strings.Trim(remoteV6, "[]"), strings.Trim(localV6, "[]"), iface, mtu, innerCIDR, iface)
}

// Render6to4 produces Linux commands for a 6to4 (IP proto 41) + ip6gre tunnel when IPv4 proto 47 is filtered.
func Render6to4(iface, localV4, remoteV4, localInnerV6, remoteInnerV6, innerCIDR string) string {
	if iface == "" {
		iface = "vt-6to4"
	}
	if localInnerV6 == "" {
		localInnerV6 = "fd00:7::1"
	}
	if remoteInnerV6 == "" {
		remoteInnerV6 = "fd00:7::2"
	}
	if innerCIDR == "" {
		innerCIDR = "10.10.21.1/30"
	}
	return fmt.Sprintf(`ip tunnel add %s-sit mode sit remote %s local %s ttl 255
ip link set %s-sit up
ip -6 addr add %s/64 dev %s-sit
ip -6 tunnel add %s mode ip6gre remote %s local %s
ip link set %s mtu 1380 up
ip addr add %s dev %s
`, iface, remoteV4, localV4, iface, localInnerV6, iface, iface, remoteInnerV6, localInnerV6, iface, innerCIDR, iface)
}
