#![forbid(unsafe_code)]

/// Render untrusted single-line strings with visible control, format, and bidi escapes (`terminal.py:17`).
pub fn safe_display_text(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for ch in text.chars() {
        let code = ch as u32;
        match ch {
            '\r' => out.push_str("\\r"),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            _ if code < 0x20 || (0x7F..=0x9F).contains(&code) => { use std::fmt::Write; let _ = write!(&mut out, "\\x{code:02x}"); }
            _ if matches!(code, 0x00AD | 0x0600..=0x0605 | 0x061C | 0x06DD | 0x070F | 0x0890..=0x0891
                | 0x08E2 | 0x180E | 0x200B..=0x200F | 0x2028..=0x202E | 0x2060..=0x206F | 0xFEFF
                | 0xFFF9..=0xFFFB | 0x110BD | 0x110CD | 0x13430..=0x1343F | 0x1BCA0..=0x1BCA3
                | 0x1D173..=0x1D17A | 0xE0000..=0xE007F) => {
                use std::fmt::Write;
                if code <= 0xFFFF { let _ = write!(&mut out, "\\u{code:04x}"); } else { let _ = write!(&mut out, "\\U{code:08x}"); }
            }
            _ => out.push(ch),
        }
    }
    out
}

/// Bound each label before JSON encoding, without splitting a visible escape.
pub(super) fn display_name(name: &str) -> String {
    let mut out = String::new();
    let mut remaining = 93;
    for ch in name.chars() {
        let piece = safe_display_text(ch.encode_utf8(&mut [0; 4]));
        let n = piece.chars().count();
        if n > remaining {
            out.push_str("...");
            break;
        }
        remaining -= n;
        out.push_str(&piece);
    }
    out
}

/// Size of every host record, newline included.
pub(super) const MAX_HALT_BYTES: usize = 4096;

/// Encode `s` as a strictly-ASCII JSON string literal truncated cleanly at a valid character/surrogate boundary
/// so the returned literal (including surrounding quotes) never exceeds `max_bytes`.
pub(super) fn encode_ascii_json_string_bounded(s: &str, max_bytes: usize) -> String {
    let mut out = String::with_capacity(s.len().min(max_bytes) + 2);
    out.push('"');
    let mut unit_buf = String::with_capacity(12);
    for ch in s.chars() {
        unit_buf.clear();
        match ch {
            '"' => unit_buf.push_str("\\\""),
            '\\' => unit_buf.push_str("\\\\"),
            '\u{08}' => unit_buf.push_str("\\b"),
            '\u{0C}' => unit_buf.push_str("\\f"),
            '\n' => unit_buf.push_str("\\n"),
            '\r' => unit_buf.push_str("\\r"),
            '\t' => unit_buf.push_str("\\t"),
            c if (c as u32) < 0x20 || c == '\u{7F}' => {
                use std::fmt::Write;
                let _ = write!(&mut unit_buf, "\\u{:04x}", c as u32);
            }
            c if c.is_ascii() => unit_buf.push(c),
            c => {
                let mut units = [0u16; 2];
                for u in c.encode_utf16(&mut units) {
                    use std::fmt::Write;
                    let _ = write!(&mut unit_buf, "\\u{u:04x}");
                }
            }
        }
        if out.len() + unit_buf.len() + 1 > max_bytes {
            break;
        }
        out.push_str(&unit_buf);
    }
    out.push('"');
    out
}

/// Whether `text` leaves room in every host's record for the envelope and the line that counts the other findings.
pub(super) fn fits_a_record(text: &str) -> bool {
    encode_ascii_json_string_bounded(text, usize::MAX).len() < MAX_HALT_BYTES - 100
}
