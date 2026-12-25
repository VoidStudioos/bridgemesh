/// Pure-Rust `bm1_` signed pairing bundle encoder/verifier with TTL check.

use crate::crypto::{ct_eq, hex_decode, hex_encode, hmac_sha256, random_bytes};
use std::time::{SystemTime, UNIX_EPOCH};

pub const PREFIX: &str = "bm1_";
pub const DEFAULT_MAX_AGE_SECS: u64 = 24 * 3600;

pub fn encode_bundle(hub_addr: &str, driver: &str, transport: &str, port: u16, token: &str, secret: &str) -> String {
    let ts = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    let nonce = hex_encode(&random_bytes(8));
    let payload = format!("{}|{}|{}|{}|{}|{}|{}", hub_addr, driver, transport, port, token, nonce, ts);
    let encoded = hex_encode(payload.as_bytes());
    let sig = hex_encode(&hmac_sha256(secret.as_bytes(), encoded.as_bytes())[..12]);
    format!("{}{}.{}", PREFIX, encoded, sig)
}

pub fn verify_bundle(bundle: &str, secret: &str, max_age_secs: u64) -> Result<(String, String, String, u16, String), &'static str> {
    let trimmed = bundle.trim();
    let body = trimmed.strip_prefix(PREFIX).ok_or("invalid prefix")?;
    let (encoded, sig_hex) = body.split_once('.').ok_or("invalid format")?;
    if !secret.is_empty() {
        let expected = hex_encode(&hmac_sha256(secret.as_bytes(), encoded.as_bytes())[..12]);
        if !ct_eq(sig_hex.as_bytes(), expected.as_bytes()) {
            return Err("invalid signature");
        }
    }
    let raw = hex_decode(encoded).ok_or("invalid payload hex")?;
    let s = String::from_utf8(raw).map_err(|_| "invalid utf8")?;
    let parts: Vec<&str> = s.split('|').collect();
    if parts.len() != 7 {
        return Err("invalid payload fields");
    }
    let ts: u64 = parts[6].parse().map_err(|_| "invalid timestamp")?;
    let now = SystemTime::now().duration_since(UNIX_EPOCH).map(|d| d.as_secs()).unwrap_or(0);
    if max_age_secs > 0 && now.saturating_sub(ts) > max_age_secs {
        return Err("bundle expired");
    }
    let port: u16 = parts[3].parse().map_err(|_| "invalid port")?;
    Ok((
        parts[0].to_string(),
        parts[1].to_string(),
        parts[2].to_string(),
        port,
        parts[4].to_string(),
    ))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bundle_roundtrip_and_tamper() {
        let b = encode_bundle("213.176.79.139", "backhaul", "tcpmux", 3080, "tok123", "mysecret");
        assert!(b.starts_with(PREFIX));
        let (hub, drv, tr, port, tok) = verify_bundle(&b, "mysecret", DEFAULT_MAX_AGE_SECS).unwrap();
        assert_eq!(hub, "213.176.79.139");
        assert_eq!(drv, "backhaul");
        assert_eq!(tr, "tcpmux");
        assert_eq!(port, 3080);
        assert_eq!(tok, "tok123");
        assert!(verify_bundle(&b, "wrong", DEFAULT_MAX_AGE_SECS).is_err());
    }
}
