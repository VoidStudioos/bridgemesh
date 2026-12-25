/// Pure-Rust IPv6 Dual-Stack, ip6gre, and 6to4 helpers.

use std::net::IpAddr;

pub fn is_ipv6(addr: &str) -> bool {
    let mut s = addr.trim();
    if let Some(stripped) = s.strip_prefix('[') {
        if let Some((host, _)) = stripped.split_once(']') {
            s = host;
        }
    }
    s.parse::<IpAddr>().map(|ip| ip.is_ipv6()).unwrap_or(false)
}

pub fn format_endpoint(host: &str, port: u16) -> String {
    let h = host.trim().trim_matches(|c| c == '[' || c == ']');
    if is_ipv6(h) {
        format!("[{}]:{}", h, port)
    } else {
        format!("{}:{}", h, port)
    }
}

pub fn dual_stack_bind(port: u16) -> String {
    format!("[::]:{}", port)
}

pub fn render_ip6gre(iface: &str, local_v6: &str, remote_v6: &str, inner_cidr: &str, mtu: u16) -> String {
    let l = local_v6.trim().trim_matches(|c| c == '[' || c == ']');
    let r = remote_v6.trim().trim_matches(|c| c == '[' || c == ']');
    format!(
        "ip -6 tunnel add {0} mode ip6gre remote {1} local {2}\nip link set {0} mtu {3} up\nip addr add {4} dev {0}\n",
        iface, r, l, mtu, inner_cidr
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_ipv6_formatting() {
        assert!(is_ipv6("2a14:7c0:1742:d722::1"));
        assert!(is_ipv6("[2a14:7c0:1742:d722::1]:7788"));
        assert!(!is_ipv6("176.117.107.180"));
        assert_eq!(format_endpoint("2a14:7c0:1742:d722::1", 7788), "[2a14:7c0:1742:d722::1]:7788");
        assert_eq!(format_endpoint("176.117.107.180", 7788), "176.117.107.180:7788");
        assert!(render_ip6gre("vt6", "2a0c::1", "2a14::1", "10.10.20.1/30", 1380).contains("ip6gre"));
    }
}
