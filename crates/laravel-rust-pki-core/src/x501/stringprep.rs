//! RFC 4518 LDAP StringPrep and X.501 matching rules (`X501\StringPrep\*` & `X501\MatchingRule\*`).

use unicode_normalization::UnicodeNormalization;

use crate::asn1::tag;
use crate::error::{PkiError, Result};

/// Maximum consecutive combining marks allowed before NFKC normalization (UAX #15 stream-safe
/// limit, `StringPreparer::MAX_COMBINING_MARKS = 30` in PHP).
pub const MAX_COMBINING_MARKS: usize = 30;

/// RFC 4518 string preparer (`X501\StringPrep\StringPreparer` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct StringPreparer {
    string_type: u64,
    case_fold: bool,
}

impl StringPreparer {
    /// Creates a `StringPreparer` for the given universal ASN.1 string tag.
    #[must_use]
    pub const fn for_string_type(string_type: u64) -> Self {
        Self {
            string_type,
            case_fold: false,
        }
    }

    /// Enables or disables case folding (`withCaseFolding` in PHP).
    #[must_use]
    pub const fn with_case_folding(mut self, case_fold: bool) -> Self {
        self.case_fold = case_fold;
        self
    }

    /// Returns `true` if `string_type` is supported by RFC 4518 transcoding
    /// (`TranscodeStep::isTypeSupported` in PHP).
    #[must_use]
    pub const fn is_type_supported(string_type: u64) -> bool {
        matches!(
            string_type,
            tag::UTF8_STRING
                | tag::PRINTABLE_STRING
                | tag::IA5_STRING
                | tag::VISIBLE_STRING
                | tag::BMP_STRING
                | tag::UNIVERSAL_STRING
                | tag::T61_STRING
        )
    }

    /// Runs the 6-step RFC 4518 preparation pipeline on raw ASN.1 string bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if transcoding fails, combining marks exceed
    /// [`MAX_COMBINING_MARKS`], or prohibited Unicode code points are encountered.
    pub fn prepare(&self, input: &[u8]) -> Result<String> {
        // Step 1: Transcode
        let mut s = transcode(self.string_type, input)?;

        // Printable ASCII is already normalized and needs no Unicode mapping.
        if s.bytes().all(|b| (0x20..=0x7e).contains(&b)) {
            if self.case_fold {
                s.make_ascii_lowercase();
            }
            return Ok(insignificant_space_step(&s));
        }

        // Step 2: Map
        s = map_step(&s, self.case_fold);

        // Stream-safe combining mark DoS guard before NFKC
        check_stream_safe(&s)?;

        // Step 3: Normalize (NFKC, plus second case-fold + NFKC when case folding)
        s = s.nfkc().collect();
        if self.case_fold {
            s = case_fold_str(&s).nfkc().collect();
        }

        // Step 4: Prohibit
        prohibit_step(&s)?;

        // Step 5: Check Bidi (no-op matching upstream PHP 1.7.0)

        // Step 6: Insignificant non-substring space handling
        Ok(insignificant_space_step(&s))
    }
}

/// Transcodes raw bytes of an ASN.1 string into UTF-8 (`TranscodeStep` in PHP).
///
/// # Errors
///
/// Returns [`PkiError::X501`] on unsupported string type or invalid encoding.
pub fn transcode(string_type: u64, input: &[u8]) -> Result<String> {
    match string_type {
        tag::UTF8_STRING | tag::PRINTABLE_STRING => std::str::from_utf8(input)
            .map(str::to_owned)
            .map_err(|_| PkiError::X501("invalid UTF-8 in X.501 string".into())),
        tag::IA5_STRING | tag::VISIBLE_STRING => {
            if !input.iter().all(|&b| b <= 0x7F) {
                return Err(PkiError::X501("non-ASCII byte in IA5/VisibleString".into()));
            }
            std::str::from_utf8(input)
                .map(str::to_owned)
                .map_err(|_| PkiError::X501("invalid ASCII".into()))
        }
        tag::BMP_STRING => {
            if !input.len().is_multiple_of(2) {
                return Err(PkiError::X501("BMPString byte length must be even".into()));
            }
            let mut out = String::with_capacity(input.len());
            for &chunk in input.as_chunks::<2>().0 {
                let code = u16::from_be_bytes(chunk);
                let ch = char::from_u32(u32::from(code))
                    .ok_or_else(|| PkiError::X501("surrogate code unit in BMPString".into()))?;
                out.push(ch);
            }
            Ok(out)
        }
        tag::UNIVERSAL_STRING => {
            if !input.len().is_multiple_of(4) {
                return Err(PkiError::X501(
                    "UniversalString byte length must be multiple of 4".into(),
                ));
            }
            let mut out = String::with_capacity(input.len() / 2);
            for &chunk in input.as_chunks::<4>().0 {
                let code = u32::from_be_bytes(chunk);
                let ch = char::from_u32(code)
                    .ok_or_else(|| PkiError::X501("invalid Unicode scalar in UniversalString".into()))?;
                out.push(ch);
            }
            Ok(out)
        }
        tag::T61_STRING => {
            // Upstream PHP decodes T61String as ISO-8859-1 -> UTF-8
            Ok(input.iter().map(|&b| char::from(b)).collect())
        }
        other => Err(PkiError::X501(format!(
            "unsupported ASN.1 string type for transcode: 0x{other:02x}"
        ))),
    }
}

fn is_space_separator(c: char) -> bool {
    matches!(
        c,
        '\u{0020}' | '\u{00A0}' | '\u{1680}' | '\u{2000}'..='\u{200A}' | '\u{202F}' | '\u{205F}' | '\u{3000}'
    )
}

fn is_mapped_to_space(c: char) -> bool {
    matches!(
        c,
        '\u{0009}' | '\u{000A}' | '\u{000B}' | '\u{000C}' | '\u{000D}' | '\u{0085}' | '\u{2028}' | '\u{2029}'
    ) || is_space_separator(c)
}

fn is_mapped_to_nothing(c: char) -> bool {
    let u = c as u32;
    // Control chars Cc (0x00..=0x1F, 0x7F..=0x9F) — note whitespace controls were already mapped to ' '
    if u <= 0x1F || (0x7F..=0x9F).contains(&u) {
        return true;
    }
    // RFC 4518 / upstream MapStep default-ignorables & Format (Cf)
    matches!(
        u,
        0x00AD
            | 0x034F
            | 0x0600..=0x0605
            | 0x061C
            | 0x06DD
            | 0x070F
            | 0x0890..=0x0891
            | 0x08E2
            | 0x115F..=0x1160
            | 0x17B4..=0x17B5
            | 0x1806
            | 0x180B..=0x180F
            | 0x200B..=0x200F
            | 0x202A..=0x202E
            | 0x2060..=0x2064
            | 0x2066..=0x206F
            | 0x3164
            | 0xFE00..=0xFE0F
            | 0xFEFF
            | 0xFFA0
            | 0xFFF9..=0xFFFC
            | 0x110BD
            | 0x110CD
            | 0x13430..=0x1343F
            | 0x1BCA0..=0x1BCA3
            | 0x1D173..=0x1D17A
            | 0xE0001
            | 0xE0020..=0xE007F
            | 0xE0100..=0xE01EF
    )
}

fn map_step(input: &str, case_fold: bool) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        if is_mapped_to_space(c) {
            out.push(' ');
        } else if !is_mapped_to_nothing(c) {
            out.push(c);
        }
    }
    if case_fold { case_fold_str(&out) } else { out }
}

fn case_fold_str(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    for c in input.chars() {
        match c {
            'ß' | 'ẞ' => out.push_str("ss"),
            'İ' => out.push_str("i\u{0307}"),
            'ς' => out.push('σ'),
            other => {
                for lc in other.to_lowercase() {
                    out.push(lc);
                }
            }
        }
    }
    out
}

fn is_combining_or_mark(c: char) -> bool {
    let u = c as u32;
    matches!(
        u,
        0x0300..=0x036F
            | 0x0483..=0x0489
            | 0x0591..=0x05BD
            | 0x05BF
            | 0x05C1..=0x05C2
            | 0x05C4..=0x05C5
            | 0x05C7
            | 0x0610..=0x061A
            | 0x064B..=0x065F
            | 0x0670
            | 0x06D6..=0x06DC
            | 0x06DF..=0x06E4
            | 0x06E7..=0x06E8
            | 0x06EA..=0x06ED
            | 0x1AB0..=0x1AFF
            | 0x1DC0..=0x1DFF
            | 0x20D0..=0x20FF
            | 0xFE20..=0xFE2F
            | 0xFF9E..=0xFF9F
    )
}

fn check_stream_safe(input: &str) -> Result<()> {
    let mut run = 0usize;
    for c in input.chars() {
        if is_combining_or_mark(c) {
            run += 1;
            if run > MAX_COMBINING_MARKS {
                return Err(PkiError::X501(format!(
                    "combining mark run exceeds stream-safe limit {MAX_COMBINING_MARKS}"
                )));
            }
        } else {
            run = 0;
        }
    }
    Ok(())
}

fn prohibit_step(input: &str) -> Result<()> {
    for c in input.chars() {
        let u = c as u32;
        let prohibited = u == 0xFFFD
            || (0xE000..=0xF8FF).contains(&u)
            || (0xF0000..=0xFFFFD).contains(&u)
            || (0x10_0000..=0x10_FFFD).contains(&u)
            || (0xFDD0..=0xFDEF).contains(&u)
            || (u & 0xFFFF) == 0xFFFE
            || (u & 0xFFFF) == 0xFFFF;
        if prohibited {
            return Err(PkiError::X501(format!(
                "prohibited Unicode character U+{u:04X} in StringPrep"
            )));
        }
    }
    Ok(())
}

fn insignificant_space_step(input: &str) -> String {
    let trimmed = input.trim_matches(is_space_separator);
    if trimmed.is_empty() {
        return "  ".to_owned();
    }
    let mut out = String::with_capacity(trimmed.len() + 4);
    out.push(' ');
    let mut in_space = false;
    for c in trimmed.chars() {
        if is_space_separator(c) {
            if !in_space {
                out.push_str("  ");
                in_space = true;
            }
        } else {
            out.push(c);
            in_space = false;
        }
    }
    out.push(' ');
    out
}

/// X.501 equality matching rule (`X501\MatchingRule\*` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum MatchingRule {
    /// Exact byte/DER equality (`BinaryMatch`).
    Binary,
    /// RFC 4518 case-exact string preparation (`CaseExactMatch`).
    CaseExact {
        /// ASN.1 universal string tag.
        string_type: u64,
    },
    /// RFC 4518 case-ignore string preparation (`CaseIgnoreMatch`).
    CaseIgnore {
        /// ASN.1 universal string tag.
        string_type: u64,
    },
}

impl MatchingRule {
    /// Returns a kind discriminator (two attributes must share the same matching-rule kind to be
    /// equal, preventing binary-vs-string confusion).
    #[must_use]
    pub const fn rule_kind(self) -> u8 {
        match self {
            Self::Binary => 0,
            Self::CaseExact { .. } => 1,
            Self::CaseIgnore { .. } => 2,
        }
    }

    /// Prepares a byte value under this matching rule for canonical equality comparison.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn prepare(self, value: &[u8]) -> Result<Vec<u8>> {
        match self {
            Self::Binary => Ok(value.to_vec()),
            Self::CaseExact { string_type } => Ok(StringPreparer::for_string_type(string_type)
                .with_case_folding(false)
                .prepare(value)?
                .into_bytes()),
            Self::CaseIgnore { string_type } => Ok(StringPreparer::for_string_type(string_type)
                .with_case_folding(true)
                .prepare(value)?
                .into_bytes()),
        }
    }
}
