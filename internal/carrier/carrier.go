package carrier

import (
	"fmt"
	"strings"
)

// Kind identifies a GRE encapsulation carrier.
type Kind string

const (
	Direct Kind = "direct" // IP protocol 47
	WSS    Kind = "wss"    // GRE over TLS WebSocket
	SixTo4 Kind = "6to4"   // IP protocol 41
	FourIn6 Kind = "4in6"  // ip6gre over IPv6
)

// Spec describes the parameters for a GRE carrier link.
type Spec struct {
	Name      string `json:"name"`
	Kind      Kind   `json:"kind"`
	LocalIP   string `json:"local_ip"`
	RemoteIP  string `json:"remote_ip"`
	InnerIP   string `json:"inner_ip"` // e.g. 10.10.10.1/30
	MTU       int    `json:"mtu"`
	WSSPort   int    `json:"wss_port,omitempty"`
}

// DefaultMTU returns the recommended MTU for a carrier kind.
func DefaultMTU(k Kind) int {
	if k == WSS {
		return 1360
	}
	return 1380
}

// RenderCommands generates Linux `ip tunnel` commands for the given carrier.
func RenderCommands(s Spec) (string, error) {
	if s.Name == "" {
		s.Name = "bm-gre"
	}
	if s.MTU <= 0 {
		s.MTU = DefaultMTU(s.Kind)
	}
	var b strings.Builder
	switch s.Kind {
	case Direct:
		fmt.Fprintf(&b, "ip tunnel add %s mode gre remote %s local %s ttl 255\n", s.Name, s.RemoteIP, s.LocalIP)
	case FourIn6:
		fmt.Fprintf(&b, "ip -6 tunnel add %s mode ip6gre remote %s local %s\n", s.Name, s.RemoteIP, s.LocalIP)
	case SixTo4:
		fmt.Fprintf(&b, "ip tunnel add %s-6to4 mode sit remote %s local %s ttl 255\n", s.Name, s.RemoteIP, s.LocalIP)
		fmt.Fprintf(&b, "ip link set %s-6to4 up\n", s.Name)
		fmt.Fprintf(&b, "ip -6 tunnel add %s mode ip6gre remote fd00::2 local fd00::1\n", s.Name)
	case WSS:
		port := s.WSSPort
		if port <= 0 {
			port = 8443
		}
		fmt.Fprintf(&b, "# WSS carrier listens on TCP/%d and wraps GRE frames inside TLS WebSocket.\n", port)
		fmt.Fprintf(&b, "ip link set %s mtu %d up\n", s.Name, s.MTU)
		return b.String(), nil
	default:
		return "", fmt.Errorf("unsupported carrier kind: %s", s.Kind)
	}
	fmt.Fprintf(&b, "ip link set %s mtu %d up\n", s.Name, s.MTU)
	if s.InnerIP != "" {
		fmt.Fprintf(&b, "ip addr add %s dev %s\n", s.InnerIP, s.Name)
	}
	return b.String(), nil
}

// RenderL2TPPassThrough returns iptables rules to forward L2TP/IPsec (UDP 500, 4500, 1701) over a GRE interface.
func RenderL2TPPassThrough(iface, peerInnerIP string) string {
	return fmt.Sprintf(`# L2TP/IPsec kernel pass-through over %s
iptables -t nat -A PREROUTING -p udp -m multiport --dports 500,4500,1701 -j DNAT --to-destination %s
iptables -A FORWARD -i %s -p udp -m multiport --dports 500,4500,1701 -j ACCEPT
iptables -A FORWARD -o %s -p udp -m multiport --sports 500,4500,1701 -j ACCEPT
`, iface, peerInnerIP, iface, iface)
}
