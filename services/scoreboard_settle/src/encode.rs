//! Strict encodings. Anything with padding, whitespace or non-canonical trailing bits is refused, so one byte
//! string has exactly one text form and a signature cannot be re-encoded into a second valid token.

pub fn hex(bytes: &[u8]) -> String {
    bytes.iter().map(|b| format!("{b:02x}")).collect()
}

pub fn unhex(text: &str) -> Option<Vec<u8>> {
    let raw = text.as_bytes();
    if !raw.len().is_multiple_of(2) || !raw.iter().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f')) {
        return None;
    }
    let nibble = |c: u8| if c <= b'9' { c - b'0' } else { c - b'a' + 10 };
    Some(raw.chunks(2).map(|p| nibble(p[0]) << 4 | nibble(p[1])).collect())
}

pub fn is_lower_hex(text: &str, lengths: &[usize]) -> bool {
    lengths.contains(&text.len()) && text.bytes().all(|c| matches!(c, b'0'..=b'9' | b'a'..=b'f'))
}

fn sextet(c: u8) -> Option<u32> {
    match c {
        b'A'..=b'Z' => Some(u32::from(c - b'A')),
        b'a'..=b'z' => Some(u32::from(c - b'a') + 26),
        b'0'..=b'9' => Some(u32::from(c - b'0') + 52),
        b'-' => Some(62),
        b'_' => Some(63),
        _ => None,
    }
}

/// Unpadded base64url. The unused low bits of the last character must be zero.
pub fn b64url_decode(text: &str) -> Option<Vec<u8>> {
    if text.len() % 4 == 1 {
        return None;
    }
    let (mut out, mut acc, mut bits) = (Vec::with_capacity(text.len() * 3 / 4), 0u32, 0u32);
    for c in text.bytes() {
        acc = acc << 6 | sextet(c)?;
        bits += 6;
        if bits >= 8 {
            bits -= 8;
            out.push((acc >> bits) as u8);
            acc &= (1 << bits) - 1;
        }
    }
    (acc == 0).then_some(out)
}

pub fn b64url_encode(bytes: &[u8]) -> String {
    const ABC: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_";
    let mut out = String::new();
    for chunk in bytes.chunks(3) {
        let n = chunk.iter().fold(0u32, |a, b| a << 8 | u32::from(*b)) << (8 * (3 - chunk.len()));
        for i in 0..=chunk.len() {
            out.push(char::from(ABC[(n >> (18 - 6 * i) & 63) as usize]));
        }
    }
    out
}

/// A positive decimal id with no sign, no leading zero and ASCII digits only (so `"0123"` cannot alias `"123"`).
pub fn is_id(text: &str) -> bool {
    matches!(text.as_bytes().first(), Some(b'1'..=b'9')) && text.len() <= 20 && text.bytes().all(|c| c.is_ascii_digit())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn base64url_round_trips_and_rejects_every_malleable_form() {
        for len in 0..40usize {
            let data: Vec<u8> = (0..len).map(|i| (i * 37 + 11) as u8).collect();
            assert_eq!(b64url_decode(&b64url_encode(&data)).as_deref(), Some(&data[..]));
        }
        assert_eq!(b64url_decode("QQ"), Some(vec![b'A']));
        for bad in ["QQ==", "QR", "Q", "QQ ", "QQ\n", "Q+Q", "Q/Q", "ＱＱ"] {
            assert_eq!(b64url_decode(bad), None, "{bad:?}");
        }
    }

    #[test]
    fn ids_are_ascii_positive_and_canonical() {
        for good in ["1", "123", "18446744073709551615"] {
            assert!(is_id(good));
        }
        for bad in ["", "0", "0123", "-1", "+1", "1 ", "１２３", "١٢٣", "1.0", "123456789012345678901"] {
            assert!(!is_id(bad), "{bad:?}");
        }
    }

    #[test]
    fn hex_is_lowercase_only() {
        assert_eq!(unhex("00ff"), Some(vec![0, 255]));
        assert_eq!((unhex("00FF"), unhex("0"), unhex("zz")), (None, None, None));
        assert!(is_lower_hex(&"a".repeat(64), &[64]) && !is_lower_hex(&"A".repeat(64), &[64]));
    }
}
