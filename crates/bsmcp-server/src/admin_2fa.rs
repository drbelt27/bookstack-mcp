//! TOTP primitives (RFC 4226 / 6238), recovery-code generation and the QR for
//! the local admin account (`local_admin.rs`). The legacy BookStack-token 2FA
//! flow (issue #45) is gone: its rows stay in the database for rollback only
//! and never authorise an admin. `run_cli` still clears those legacy rows.

use std::sync::Arc;
use std::time::{SystemTime, UNIX_EPOCH};

use hmac::{Hmac, Mac};
use sha1::Sha1;
use sha2::{Digest, Sha256};
use subtle::ConstantTimeEq;

pub const STEP_SECS: u64 = 30;
const DIGITS: u32 = 6;
const RECOVERY_CODES: usize = 10;
const ISSUER: &str = "BookStack MCP";

// --- RFC 6238 / 4226 primitives ---

/// HOTP (RFC 4226) with HMAC-SHA1.
pub fn hotp(secret: &[u8], counter: u64, digits: u32) -> u32 {
    let mut mac = <Hmac<Sha1> as Mac>::new_from_slice(secret).expect("HMAC accepts any key length");
    mac.update(&counter.to_be_bytes());
    let h = mac.finalize().into_bytes();
    let o = (h[19] & 0x0f) as usize;
    let bin = u32::from_be_bytes([h[o] & 0x7f, h[o + 1], h[o + 2], h[o + 3]]);
    bin % 10u32.pow(digits)
}

const B32: &[u8; 32] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";

pub fn base32_encode(data: &[u8]) -> String {
    let (mut out, mut buf, mut bits) = (String::new(), 0u32, 0u32);
    for &b in data {
        buf = (buf << 8) | u32::from(b);
        bits += 8;
        while bits >= 5 {
            bits -= 5;
            out.push(B32[((buf >> bits) & 31) as usize] as char);
        }
    }
    if bits > 0 {
        out.push(B32[((buf << (5 - bits)) & 31) as usize] as char);
    }
    out
}

pub fn base32_decode(s: &str) -> Option<Vec<u8>> {
    let (mut out, mut buf, mut bits) = (Vec::new(), 0u32, 0u32);
    for c in s.bytes().filter(|c| !matches!(c, b'=' | b' ' | b'-')) {
        let v = B32.iter().position(|&x| x == c.to_ascii_uppercase())? as u32;
        buf = (buf << 5) | v;
        bits += 5;
        if bits >= 8 {
            bits -= 8;
            out.push((buf >> bits) as u8);
        }
    }
    Some(out)
}

/// Strip spaces/dashes and fold case so `123 456` and `abcd-efgh-...` match.
pub(crate) fn normalize_code(s: &str) -> String {
    s.chars()
        .filter(|c| !c.is_whitespace() && *c != '-')
        .collect::<String>()
        .to_ascii_uppercase()
}

pub(crate) fn is_totp_shape(norm: &str) -> bool {
    norm.len() == DIGITS as usize && norm.bytes().all(|b| b.is_ascii_digit())
}

/// The 30 s step whose code equals `code` within +-1 step of `now_unix`.
/// Every candidate is compared in constant time and none short-circuits.
pub fn match_step(secret_b32: &str, now_unix: u64, code: &str) -> Option<u64> {
    let key = base32_decode(secret_b32)?;
    let code = normalize_code(code);
    if !is_totp_shape(&code) {
        return None;
    }
    let cur = now_unix / STEP_SECS;
    let mut hit = None;
    for step in [cur.saturating_sub(1), cur, cur + 1] {
        let expected = format!(
            "{:0width$}",
            hotp(&key, step, DIGITS),
            width = DIGITS as usize
        );
        if bool::from(expected.as_bytes().ct_eq(code.as_bytes())) {
            hit = Some(step);
        }
    }
    hit
}

pub(crate) fn now_unix() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
}

pub(crate) fn random<const N: usize>() -> [u8; N] {
    let mut b = [0u8; N];
    // Fail closed: no OS entropy, no secret.
    getrandom::getrandom(&mut b).expect("OS random source unavailable");
    b
}

pub fn new_secret_b32() -> String {
    base32_encode(&random::<20>())
}

/// 80-bit codes (16 base32 chars) shown as `XXXX-XXXX-XXXX-XXXX`.
pub(crate) fn new_recovery_codes() -> Vec<String> {
    (0..RECOVERY_CODES)
        .map(|_| {
            let c = base32_encode(&random::<10>());
            format!("{}-{}-{}-{}", &c[0..4], &c[4..8], &c[8..12], &c[12..16])
        })
        .collect()
}

/// Salted SHA-256. The salt is per admin per enrolment (stored beside the
/// hashes) so the lookup stays a plain atomic DELETE; the codes carry 80 bits,
/// which makes a slow KDF unnecessary against offline guessing.
pub(crate) fn recovery_hash(domain: &str, code: &str) -> String {
    let d = Sha256::digest(format!("{domain}:{}", normalize_code(code)).as_bytes());
    format!("{d:x}")
}

/// The account label carries only a short hash prefix, never the token id.
pub fn otpauth_uri(secret_b32: &str, token_hash: &str) -> String {
    let issuer = urlencoding::encode(ISSUER);
    format!(
        "otpauth://totp/{issuer}:admin-{}?secret={secret_b32}&issuer={issuer}&algorithm=SHA1&digits={DIGITS}&period={STEP_SECS}",
        &token_hash[..8.min(token_hash.len())]
    )
}

pub(crate) fn qr_svg(data: &str) -> Option<String> {
    let code = qrcode::QrCode::new(data.as_bytes()).ok()?;
    Some(
        code.render::<qrcode::render::svg::Color>()
            .min_dimensions(200, 200)
            .quiet_zone(true)
            .build(),
    )
}

// --- offline reset CLI ---

/// `bsmcp-server admin-2fa reset <token-id-hash-prefix>`: clears 2FA state
/// directly in the database. Never reachable over HTTP. Returns the exit code.
pub async fn run_cli(args: &[String], db: Arc<dyn bsmcp_common::db::DbBackend>) -> i32 {
    let (Some("reset"), Some(prefix)) = (args.first().map(String::as_str), args.get(1)) else {
        eprintln!("usage: bsmcp-server admin-2fa reset <token-id-hash-prefix (8+ hex chars)>");
        return 2;
    };
    match db.reset_admin_totp(prefix).await {
        Ok(n) => {
            tracing::warn!(target: "bsmcp_audit", flow = "admin-2fa", outcome = "reset", reason = "cli", removed = n, "login_audit");
            eprintln!("2FA state removed for {n} admin(s).");
            0
        }
        Err(e) => {
            eprintln!("reset failed: {e}");
            1
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    // RFC 4226 / 6238 test secret, ASCII "12345678901234567890".
    const RFC_KEY: &[u8] = b"12345678901234567890";

    #[test]
    fn rfc6238_sha1_vectors() {
        for (t, want) in [
            (59u64, 94287082u32),
            (1111111109, 7081804),
            (1111111111, 14050471),
            (1234567890, 89005924),
            (2000000000, 69279037),
            (20000000000, 65353130),
        ] {
            assert_eq!(hotp(RFC_KEY, t / 30, 8), want, "T={t}");
        }
    }

    #[test]
    fn base32_roundtrip_and_known_value() {
        assert_eq!(base32_encode(RFC_KEY), "GEZDGNBVGY3TQOJQGEZDGNBVGY3TQOJQ");
        assert_eq!(
            base32_decode("gezd gnbv-GY3TQOJQGEZDGNBVGY3TQOJQ").unwrap(),
            RFC_KEY
        );
        assert!(base32_decode("not*base32").is_none());
        let s = new_secret_b32();
        assert_eq!(s.len(), 32);
        assert_eq!(base32_decode(&s).unwrap().len(), 20);
    }

    #[test]
    fn skew_window_edges() {
        let secret = base32_encode(RFC_KEY);
        let now = 1_000_000_020u64; // inside step 33333334
        let step = now / 30;
        let code = |s: u64| format!("{:06}", hotp(RFC_KEY, s, 6));
        assert_eq!(match_step(&secret, now, &code(step)), Some(step));
        assert_eq!(match_step(&secret, now, &code(step - 1)), Some(step - 1));
        assert_eq!(match_step(&secret, now, &code(step + 1)), Some(step + 1));
        assert_eq!(match_step(&secret, now, &code(step - 2)), None);
        assert_eq!(match_step(&secret, now, &code(step + 2)), None);
        // Formatting noise is tolerated, wrong shape is not.
        let c = code(step);
        assert_eq!(
            match_step(&secret, now, &format!("{} {}", &c[..3], &c[3..])),
            Some(step)
        );
        assert_eq!(match_step(&secret, now, "12345"), None);
        assert_eq!(match_step(&secret, now, "abcdef"), None);
    }

    #[test]
    fn recovery_codes_are_distinct_salted_and_normalised() {
        let codes = new_recovery_codes();
        assert_eq!(codes.len(), RECOVERY_CODES);
        let set: std::collections::HashSet<_> = codes.iter().collect();
        assert_eq!(set.len(), RECOVERY_CODES);
        let c = &codes[0];
        assert_eq!(c.len(), 19);
        let (s1, s2) = (base32_encode(&random::<8>()), base32_encode(&random::<8>()));
        assert_eq!(
            recovery_hash(&s1, c),
            recovery_hash(&s1, &c.to_lowercase().replace('-', " "))
        );
        assert_ne!(recovery_hash(&s1, c), recovery_hash(&s2, c));
    }

    #[test]
    fn otpauth_uri_has_no_token_id_and_qr_renders() {
        let u = otpauth_uri("ABCDEF", "0123456789abcdef");
        assert!(u.starts_with("otpauth://totp/BookStack%20MCP:admin-01234567?secret=ABCDEF"));
        assert!(qr_svg(&u).unwrap().starts_with("<?xml"));
    }
}
