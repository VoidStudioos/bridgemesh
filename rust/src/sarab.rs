/// Sarab Linux 6.6+ / eBPF readiness check in pure Rust.

#[derive(Debug, Clone)]
pub struct KernelStatus {
    pub os: &'static str,
    pub kernel_release: String,
    pub major: u32,
    pub minor: u32,
    pub ebpf_ready: bool,
    pub fast_path_mode: &'static str,
}

pub fn parse_kernel_version(rel: &str) -> (u32, u32) {
    let mut parts = rel.trim().split('.');
    let major = parts.next().and_then(|s| s.parse::<u32>().ok()).unwrap_or(0);
    let minor_raw = parts.next().unwrap_or("0");
    let minor_digits: String = minor_raw.chars().take_while(|c| c.is_ascii_digit()).collect();
    let minor = minor_digits.parse::<u32>().unwrap_or(0);
    (major, minor)
}

pub fn check_kernel() -> KernelStatus {
    let os = std::env::consts::OS;
    let mut st = KernelStatus {
        os,
        kernel_release: String::new(),
        major: 0,
        minor: 0,
        ebpf_ready: false,
        fast_path_mode: "per-user-fast-relay",
    };
    if os == "linux" {
        if let Ok(rel) = std::fs::read_to_string("/proc/sys/kernel/osrelease") {
            st.kernel_release = rel.trim().to_string();
            let (maj, min) = parse_kernel_version(&st.kernel_release);
            st.major = maj;
            st.minor = min;
        }
        let bpf_ok = std::path::Path::new("/sys/fs/bpf").exists();
        if (st.major > 6 || (st.major == 6 && st.minor >= 6)) && bpf_ok {
            st.ebpf_ready = true;
            st.fast_path_mode = "ebpf-ready";
        }
    }
    st
}

pub fn status_json(st: &KernelStatus) -> String {
    format!(
        r#"{{"os":"{}","kernel_release":"{}","major":{},"minor":{},"ebpf_ready":{},"fast_path_mode":"{}"}}"#,
        st.os, st.kernel_release, st.major, st.minor, st.ebpf_ready, st.fast_path_mode
    )
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_parse_kernel_version() {
        assert_eq!(parse_kernel_version("6.8.0-117-generic"), (6, 8));
        assert_eq!(parse_kernel_version("5.15.0-119-generic"), (5, 15));
    }
}
