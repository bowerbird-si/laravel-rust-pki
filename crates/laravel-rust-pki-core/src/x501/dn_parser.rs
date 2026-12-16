//! RFC 2253 / RFC 4514 Distinguished Name string parser and escaper (`X501\DN\DNParser` in PHP).

use crate::asn1::Element;
use crate::error::{PkiError, Result};

/// Parsed attribute value from a DN string: either plain UTF-8 text or a hex-decoded ASN.1 element.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum ParsedDnValue {
    /// Plain (unescaped) string value.
    Text(String),
    /// Hex-encoded DER element (`#...`).
    HexElement(Element),
}

/// Parses an RFC 2253 Distinguished Name string into ASN.1 `RDNSequence` order (root-first,
/// reversed relative to RFC 2253 string order; `DNParser::parseString` in PHP).
///
/// # Errors
///
/// Returns [`PkiError::X501`] or [`PkiError::Asn1Decode`] on malformed DN syntax or invalid hex DER.
pub fn parse_dn(dn: &str) -> Result<Vec<Vec<(String, ParsedDnValue)>>> {
    let bytes = dn.as_bytes();
    let mut pos = 0usize;
    let mut rdns = Vec::new();

    skip_spaces(bytes, &mut pos);
    if pos == bytes.len() {
        return Ok(rdns);
    }

    loop {
        let mut rdn = Vec::new();
        loop {
            skip_spaces(bytes, &mut pos);
            let attr_type = parse_attr_type(dn, &mut pos)?;
            skip_spaces(bytes, &mut pos);
            if bytes.get(pos) != Some(&b'=') {
                return Err(PkiError::X501(format!(
                    "expected '=' after attribute type {attr_type:?} at offset {pos}"
                )));
            }
            pos += 1;
            skip_spaces(bytes, &mut pos);
            let value = parse_attr_value(dn, &mut pos)?;
            rdn.push((attr_type, value));

            skip_spaces(bytes, &mut pos);
            if bytes.get(pos) == Some(&b'+') {
                pos += 1;
                continue;
            }
            break;
        }
        rdns.push(rdn);

        skip_spaces(bytes, &mut pos);
        if pos >= bytes.len() {
            break;
        }
        if matches!(bytes.get(pos), Some(b',' | b';')) {
            pos += 1;
            skip_spaces(bytes, &mut pos);
            if pos >= bytes.len() {
                return Err(PkiError::X501("trailing DN separator".into()));
            }
            continue;
        }
        return Err(PkiError::X501(format!(
            "unexpected trailing characters in DN at offset {pos}: {:?}",
            &dn[pos..]
        )));
    }

    rdns.reverse();
    Ok(rdns)
}

/// Escapes an attribute value string according to RFC 2253 §2.4 (`DNParser::escapeString` in PHP).
#[must_use]
pub fn escape_dn_string(raw: &str) -> String {
    let mut out = String::with_capacity(raw.len() + 8);
    let chars: Vec<char> = raw.chars().collect();
    for (idx, &ch) in chars.iter().enumerate() {
        let is_first = idx == 0;
        let is_last = idx + 1 == chars.len();
        if matches!(ch, ',' | '+' | '"' | '\\' | '<' | '>' | ';')
            || (is_first && (ch == ' ' || ch == '#'))
            || (is_last && ch == ' ')
        {
            out.push('\\');
            out.push(ch);
        } else if is_unicode_control(ch) {
            let mut buf = [0u8; 4];
            let encoded = ch.encode_utf8(&mut buf);
            for b in encoded.as_bytes() {
                out.push_str(&format!("\\{b:02X}"));
            }
        } else {
            out.push(ch);
        }
    }
    out
}

fn is_unicode_control(ch: char) -> bool {
    let u = ch as u32;
    u <= 0x1F
        || (0x7F..=0x9F).contains(&u)
        || matches!(
            u,
            0x00AD
                | 0x061C
                | 0x200B..=0x200F
                | 0x202A..=0x202E
                | 0x2060..=0x206F
                | 0xFEFF
                | 0xFFF9..=0xFFFB
        )
}

fn skip_spaces(bytes: &[u8], pos: &mut usize) {
    while matches!(bytes.get(*pos), Some(b' ')) {
        *pos += 1;
    }
}

fn parse_attr_type(dn: &str, pos: &mut usize) -> Result<String> {
    let rest = &dn[*pos..];
    // Optional case-insensitive "oid." prefix followed by dotted digits
    let lower_prefix = rest.get(..4).map(str::to_ascii_lowercase);
    if lower_prefix.as_deref() == Some("oid.") {
        *pos += 4;
        return parse_dotted_oid(dn, pos);
    }
    if matches!(dn.as_bytes().get(*pos), Some(b'0'..=b'9')) {
        return parse_dotted_oid(dn, pos);
    }
    let start = *pos;
    let bytes = dn.as_bytes();
    if !matches!(bytes.get(*pos), Some(b'a'..=b'z' | b'A'..=b'Z')) {
        return Err(PkiError::X501(format!(
            "invalid attribute type at offset {start}"
        )));
    }
    *pos += 1;
    while matches!(
        bytes.get(*pos),
        Some(b'a'..=b'z' | b'A'..=b'Z' | b'0'..=b'9' | b'-')
    ) {
        *pos += 1;
    }
    Ok(dn[start..*pos].to_owned())
}

fn parse_dotted_oid(dn: &str, pos: &mut usize) -> Result<String> {
    let start = *pos;
    let bytes = dn.as_bytes();
    let mut expect_digit = true;
    while let Some(&b) = bytes.get(*pos) {
        if b.is_ascii_digit() {
            expect_digit = false;
            *pos += 1;
        } else if b == b'.' && !expect_digit {
            expect_digit = true;
            *pos += 1;
        } else {
            break;
        }
    }
    if expect_digit || *pos == start {
        return Err(PkiError::X501(format!("invalid OID at offset {start}")));
    }
    Ok(dn[start..*pos].to_owned())
}

fn parse_attr_value(dn: &str, pos: &mut usize) -> Result<ParsedDnValue> {
    let bytes = dn.as_bytes();
    match bytes.get(*pos) {
        None => Ok(ParsedDnValue::Text(String::new())),
        Some(&b'#') => {
            *pos += 1;
            let start = *pos;
            while matches!(bytes.get(*pos), Some(b'0'..=b'9' | b'a'..=b'f' | b'A'..=b'F')) {
                *pos += 1;
            }
            let hex_str = &dn[start..*pos];
            if hex_str.is_empty() || !hex_str.len().is_multiple_of(2) {
                return Err(PkiError::X501(format!(
                    "invalid hex DN attribute value at offset {start}"
                )));
            }
            let der = hex::decode(hex_str).map_err(|e| PkiError::X501(format!("hex decode failed: {e}")))?;
            let el = Element::from_der(&der)?;
            Ok(ParsedDnValue::HexElement(el))
        }
        Some(&b'"') => {
            *pos += 1;
            let mut out = Vec::new();
            while *pos < bytes.len() {
                let b = bytes[*pos];
                if b == b'"' {
                    *pos += 1;
                    break;
                }
                if b == b'\\' {
                    parse_escape(dn, pos, &mut out)?;
                } else {
                    out.push(b);
                    *pos += 1;
                }
            }
            let s = String::from_utf8(out)
                .map_err(|_| PkiError::X501("quoted DN value is not valid UTF-8".into()))?;
            Ok(ParsedDnValue::Text(s))
        }
        Some(_) => {
            let mut out = Vec::new();
            let mut unescaped_trailing_spaces = 0usize;
            while *pos < bytes.len() {
                let b = bytes[*pos];
                if matches!(b, b',' | b'=' | b'+' | b'<' | b'>' | b'#' | b';') {
                    break;
                }
                if b == b'"' {
                    return Err(PkiError::X501(format!(
                        "unescaped quote in DN value at offset {}",
                        *pos
                    )));
                }
                if b == b'\\' {
                    parse_escape(dn, pos, &mut out)?;
                    unescaped_trailing_spaces = 0;
                } else {
                    out.push(b);
                    if b == b' ' {
                        unescaped_trailing_spaces += 1;
                    } else {
                        unescaped_trailing_spaces = 0;
                    }
                    *pos += 1;
                }
            }
            let trimmed_len = out.len() - unescaped_trailing_spaces;
            out.truncate(trimmed_len);
            let s =
                String::from_utf8(out).map_err(|_| PkiError::X501("DN value is not valid UTF-8".into()))?;
            Ok(ParsedDnValue::Text(s))
        }
    }
}

fn parse_escape(dn: &str, pos: &mut usize, out: &mut Vec<u8>) -> Result<()> {
    let bytes = dn.as_bytes();
    *pos += 1; // skip '\'
    let b = *bytes
        .get(*pos)
        .ok_or_else(|| PkiError::X501("dangling backslash in DN value".into()))?;
    if matches!(
        b,
        b',' | b'=' | b'+' | b'<' | b'>' | b'#' | b';' | b'\\' | b'"' | b' '
    ) {
        out.push(b);
        *pos += 1;
        return Ok(());
    }
    if let (Some(&h1), Some(&h2)) = (bytes.get(*pos), bytes.get(*pos + 1))
        && h1.is_ascii_hexdigit()
        && h2.is_ascii_hexdigit()
    {
        let pair = &dn[*pos..*pos + 2];
        let val = u8::from_str_radix(pair, 16)
            .map_err(|_| PkiError::X501(format!("invalid hex escape \\{pair}")))?;
        out.push(val);
        *pos += 2;
        return Ok(());
    }
    Err(PkiError::X501(format!(
        "invalid escape sequence '\\{}' at offset {}",
        b as char, *pos
    )))
}
