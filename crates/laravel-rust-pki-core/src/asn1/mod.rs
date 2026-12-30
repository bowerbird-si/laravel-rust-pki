//! X.690 ASN.1 Distinguished Encoding Rules (DER) encoding and decoding.
//!
//! PHP equivalent: `SpomkyLabs\Pki\ASN1\*`.
//!
//! # Security hardening
//!
//! All decoders enforce strict DER rules and resource limits ([`DecodeLimits`]):
//! - Indefinite-length encodings (`0x80`) are always rejected.
//! - Input byte length, nesting depth (default 64), total element count (default 65,536),
//!   and base-128 tag/OID sub-identifier length (max 9 octets) are strictly bounded.
//! - Non-minimal lengths, non-minimal tags, non-minimal two's-complement integers,
//!   non-canonical booleans (`0x01..=0xFE`), non-zero trailing unused bits in `BIT STRING`,
//!   and `EOC` elements inside definite-length structures are rejected.

use std::collections::HashSet;
use std::fmt;

use num_bigint::{BigInt, BigUint, Sign};

use crate::error::{PkiError, Result};
use crate::time::UtcDateTime;

/// Default maximum ASN.1 nesting depth (`Element::DEFAULT_MAX_NESTING_DEPTH` in PHP).
pub const DEFAULT_MAX_NESTING_DEPTH: usize = 64;

/// Default maximum total ASN.1 elements decoded in a single parse call.
pub const DEFAULT_MAX_ELEMENTS: usize = 65_536;

/// Default maximum input byte length accepted by DER decoders (16 MiB).
pub const DEFAULT_MAX_DER_LEN: usize = 16 * 1024 * 1024;

/// Maximum octets allowed in a base-128 tag or OID sub-identifier (`MAX_BASE128_OCTETS` in PHP).
pub const MAX_BASE128_OCTETS: usize = 9;

/// Universal ASN.1 tag numbers (`Element::TYPE_*` in PHP).
pub mod tag {
    /// End-of-contents (`0x00`).
    pub const EOC: u64 = 0x00;
    /// Boolean (`0x01`).
    pub const BOOLEAN: u64 = 0x01;
    /// Integer (`0x02`).
    pub const INTEGER: u64 = 0x02;
    /// Bit string (`0x03`).
    pub const BIT_STRING: u64 = 0x03;
    /// Octet string (`0x04`).
    pub const OCTET_STRING: u64 = 0x04;
    /// Null (`0x05`).
    pub const NULL: u64 = 0x05;
    /// Object identifier (`0x06`).
    pub const OBJECT_IDENTIFIER: u64 = 0x06;
    /// Object descriptor (`0x07`).
    pub const OBJECT_DESCRIPTOR: u64 = 0x07;
    /// Real (`0x09`).
    pub const REAL: u64 = 0x09;
    /// Enumerated (`0x0A`).
    pub const ENUMERATED: u64 = 0x0A;
    /// UTF8String (`0x0C`).
    pub const UTF8_STRING: u64 = 0x0C;
    /// Relative OID (`0x0D`).
    pub const RELATIVE_OID: u64 = 0x0D;
    /// Sequence (`0x10`).
    pub const SEQUENCE: u64 = 0x10;
    /// Set (`0x11`).
    pub const SET: u64 = 0x11;
    /// NumericString (`0x12`).
    pub const NUMERIC_STRING: u64 = 0x12;
    /// PrintableString (`0x13`).
    pub const PRINTABLE_STRING: u64 = 0x13;
    /// T61String / TeletexString (`0x14`).
    pub const T61_STRING: u64 = 0x14;
    /// VideotexString (`0x15`).
    pub const VIDEOTEX_STRING: u64 = 0x15;
    /// IA5String (`0x16`).
    pub const IA5_STRING: u64 = 0x16;
    /// UTCTime (`0x17`).
    pub const UTC_TIME: u64 = 0x17;
    /// GeneralizedTime (`0x18`).
    pub const GENERALIZED_TIME: u64 = 0x18;
    /// GraphicString (`0x19`).
    pub const GRAPHIC_STRING: u64 = 0x19;
    /// VisibleString (`0x1A`).
    pub const VISIBLE_STRING: u64 = 0x1A;
    /// GeneralString (`0x1B`).
    pub const GENERAL_STRING: u64 = 0x1B;
    /// UniversalString (`0x1C`).
    pub const UNIVERSAL_STRING: u64 = 0x1C;
    /// CharacterString (`0x1D`).
    pub const CHARACTER_STRING: u64 = 0x1D;
    /// BMPString (`0x1E`).
    pub const BMP_STRING: u64 = 0x1E;
}

/// Resource limits enforced during ASN.1 DER decoding.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[non_exhaustive]
pub struct DecodeLimits {
    /// Maximum nesting depth of ASN.1 elements (must be `>= 1`).
    pub max_nesting_depth: usize,
    /// Maximum total ASN.1 elements decoded in one parse call.
    pub max_elements: usize,
    /// Maximum input DER buffer length in bytes.
    pub max_der_len: usize,
}

impl Default for DecodeLimits {
    fn default() -> Self {
        Self {
            max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
            max_elements: DEFAULT_MAX_ELEMENTS,
            max_der_len: DEFAULT_MAX_DER_LEN,
        }
    }
}

impl DecodeLimits {
    /// Creates default decode limits.
    #[must_use]
    pub const fn new() -> Self {
        Self {
            max_nesting_depth: DEFAULT_MAX_NESTING_DEPTH,
            max_elements: DEFAULT_MAX_ELEMENTS,
            max_der_len: DEFAULT_MAX_DER_LEN,
        }
    }

    /// Sets the maximum nesting depth (clamped to at least 1).
    #[must_use]
    pub const fn with_max_nesting_depth(mut self, depth: usize) -> Self {
        self.max_nesting_depth = if depth == 0 { 1 } else { depth };
        self
    }

    /// Sets the maximum element count.
    #[must_use]
    pub const fn with_max_elements(mut self, count: usize) -> Self {
        self.max_elements = count;
        self
    }

    /// Sets the maximum input DER byte length.
    #[must_use]
    pub const fn with_max_der_len(mut self, len: usize) -> Self {
        self.max_der_len = len;
        self
    }
}

/// ASN.1 identifier tag class (`Identifier::CLASS_*` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
#[repr(u8)]
pub enum TagClass {
    /// Universal (`0b00`).
    Universal = 0,
    /// Application (`0b01`).
    Application = 1,
    /// Context-specific (`0b10`).
    ContextSpecific = 2,
    /// Private (`0b11`).
    Private = 3,
}

impl TagClass {
    /// Converts a 2-bit class value (`0..=3`) to [`TagClass`].
    #[must_use]
    pub const fn from_bits(bits: u8) -> Self {
        match bits & 0b11 {
            0 => Self::Universal,
            1 => Self::Application,
            2 => Self::ContextSpecific,
            _ => Self::Private,
        }
    }

    /// Returns the numeric class value (`0..=3`).
    #[must_use]
    pub const fn as_u8(self) -> u8 {
        self as u8
    }
}

/// ASN.1 identifier octets (`ASN1\Component\Identifier` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub struct Identifier {
    /// Tag class.
    pub class: TagClass,
    /// `true` if constructed (P/C = 1), `false` if primitive (P/C = 0).
    pub constructed: bool,
    /// Tag number.
    pub tag: u64,
}

impl Identifier {
    /// Creates an identifier.
    #[must_use]
    pub const fn new(class: TagClass, constructed: bool, tag: u64) -> Self {
        Self {
            class,
            constructed,
            tag,
        }
    }

    /// Decodes an identifier from `data` starting at `*offset`, advancing `*offset`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on truncated input, non-minimal
    /// long-form tags, leading `0x80` octets, or tags exceeding [`MAX_BASE128_OCTETS`].
    pub fn from_der(data: &[u8], offset: &mut usize) -> Result<Self> {
        let first = *data
            .get(*offset)
            .ok_or_else(|| PkiError::Asn1Decode("unexpected end of data reading identifier".into()))?;
        *offset += 1;
        let class = TagClass::from_bits(first >> 6);
        let constructed = (first & 0x20) != 0;
        let low = first & 0x1F;
        let tag = if low < 0x1F {
            u64::from(low)
        } else {
            let val = decode_base128(data, offset, "tag")?;
            if val < 31 {
                return Err(PkiError::Asn1Decode(
                    "non-minimal long-form identifier tag (< 31)".into(),
                ));
            }
            val
        };
        Ok(Self {
            class,
            constructed,
            tag,
        })
    }

    /// Encodes this identifier to DER octets.
    #[must_use]
    pub fn to_der(self) -> Vec<u8> {
        let prefix = (self.class.as_u8() << 6) | if self.constructed { 0x20 } else { 0 };
        if self.tag < 31 {
            vec![prefix | (self.tag as u8)]
        } else {
            let mut out = vec![prefix | 0x1F];
            encode_base128(self.tag, &mut out);
            out
        }
    }
}

/// Decodes a strict DER definite length (`ASN1\Component\Length` in PHP).
///
/// Indefinite lengths (`0x80`), reserved `0xFF`, leading `0x00` octets, and long-form encodings
/// for lengths `< 128` are rejected.
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] on invalid or truncated length encodings.
pub fn decode_length(data: &[u8], offset: &mut usize) -> Result<usize> {
    let first = *data
        .get(*offset)
        .ok_or_else(|| PkiError::Asn1Decode("unexpected end of data reading length".into()))?;
    *offset += 1;
    if first < 0x80 {
        return Ok(usize::from(first));
    }
    if first == 0x80 {
        return Err(PkiError::Asn1Decode(
            "indefinite length (0x80) is forbidden in strict DER".into(),
        ));
    }
    if first == 0xFF {
        return Err(PkiError::Asn1Decode(
            "reserved length octet 0xFF is invalid".into(),
        ));
    }
    let count = usize::from(first & 0x7F);
    if count > std::mem::size_of::<usize>() {
        return Err(PkiError::Asn1Limit(format!(
            "length requires {count} octets, exceeding platform limit"
        )));
    }
    let end = offset
        .checked_add(count)
        .ok_or_else(|| PkiError::Asn1Decode("length offset overflow".into()))?;
    let octets = data
        .get(*offset..end)
        .ok_or_else(|| PkiError::Asn1Decode("unexpected end of data reading long length".into()))?;
    if octets[0] == 0x00 {
        return Err(PkiError::Asn1Decode(
            "non-minimal long-form length with leading 0x00".into(),
        ));
    }
    let mut len: usize = 0;
    for &b in octets {
        len = (len << 8) | usize::from(b);
    }
    if len < 128 {
        return Err(PkiError::Asn1Decode(
            "non-minimal long-form length (< 128)".into(),
        ));
    }
    *offset = end;
    Ok(len)
}

/// Encodes a definite DER length into `out`.
pub fn encode_length(len: usize, out: &mut Vec<u8>) {
    if len < 128 {
        out.push(len as u8);
    } else {
        let bytes = len.to_be_bytes();
        let first_nz = bytes.iter().position(|&b| b != 0).unwrap_or(bytes.len() - 1);
        let slice = &bytes[first_nz..];
        out.push(0x80 | (slice.len() as u8));
        out.extend_from_slice(slice);
    }
}

/// Encodes a complete DER TLV given an [`Identifier`] and content bytes.
#[must_use]
pub fn encode_tlv(id: Identifier, content: &[u8]) -> Vec<u8> {
    let mut out = id.to_der();
    encode_length(content.len(), &mut out);
    out.extend_from_slice(content);
    out
}

fn decode_base128(data: &[u8], offset: &mut usize, what: &str) -> Result<u64> {
    let mut value: u64 = 0;
    let mut octets = 0usize;
    loop {
        let byte = *data
            .get(*offset)
            .ok_or_else(|| PkiError::Asn1Decode(format!("unexpected end of data reading {what} base-128")))?;
        *offset += 1;
        if octets == 0 && byte == 0x80 {
            return Err(PkiError::Asn1Decode(format!(
                "non-minimal leading 0x80 octet in {what}"
            )));
        }
        octets += 1;
        if octets > MAX_BASE128_OCTETS {
            return Err(PkiError::Asn1Limit(format!(
                "{what} base-128 exceeds maximum {MAX_BASE128_OCTETS} octets"
            )));
        }
        value = value
            .checked_shl(7)
            .and_then(|v| v.checked_add(u64::from(byte & 0x7F)))
            .ok_or_else(|| PkiError::Asn1Limit(format!("{what} base-128 integer overflow")))?;
        if (byte & 0x80) == 0 {
            return Ok(value);
        }
    }
}

fn encode_base128(mut value: u64, out: &mut Vec<u8>) {
    if value == 0 {
        out.push(0);
        return;
    }
    let mut buf = [0u8; 10];
    let mut n = 0usize;
    while value > 0 {
        buf[n] = (value & 0x7F) as u8;
        value >>= 7;
        n += 1;
    }
    for i in (0..n).rev() {
        let byte = if i == 0 { buf[i] } else { buf[i] | 0x80 };
        out.push(byte);
    }
}

/// ASN.1 `BIT STRING` (`ASN1\Type\Primitive\BitString` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct BitString {
    bytes: Vec<u8>,
    unused_bits: u8,
}

impl BitString {
    /// Creates a `BIT STRING`, validating `unused_bits <= 7` and masking trailing unused bits.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if `unused_bits > 7` or if `bytes` is empty with non-zero
    /// `unused_bits`.
    pub fn new(mut bytes: Vec<u8>, unused_bits: u8) -> Result<Self> {
        if unused_bits > 7 {
            return Err(PkiError::Asn1Encode(format!(
                "invalid BitString unused_bits: {unused_bits}"
            )));
        }
        if bytes.is_empty() && unused_bits != 0 {
            return Err(PkiError::Asn1Encode(
                "empty BitString cannot have non-zero unused_bits".into(),
            ));
        }
        if let Some(last) = bytes.last_mut()
            && unused_bits > 0
        {
            *last &= !((1u8 << unused_bits) - 1);
        }
        Ok(Self { bytes, unused_bits })
    }

    /// Creates a byte-aligned `BIT STRING` with `0` unused bits.
    #[must_use]
    pub const fn from_bytes(bytes: Vec<u8>) -> Self {
        Self {
            bytes,
            unused_bits: 0,
        }
    }

    /// Returns the raw bit string octets.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }

    /// Returns the number of unused trailing bits (`0..=7`).
    #[must_use]
    pub const fn unused_bits(&self) -> u8 {
        self.unused_bits
    }

    /// Returns the total number of significant bits.
    #[must_use]
    pub fn num_bits(&self) -> usize {
        self.bytes
            .len()
            .saturating_mul(8)
            .saturating_sub(usize::from(self.unused_bits))
    }

    /// Tests bit `idx` (0 = MSB of the first octet).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if `idx >= self.num_bits()`.
    pub fn test_bit(&self, idx: usize) -> Result<bool> {
        if idx >= self.num_bits() {
            return Err(PkiError::Asn1Decode(format!(
                "bit index {idx} out of bounds (num_bits={})",
                self.num_bits()
            )));
        }
        let byte_idx = idx / 8;
        let bit_offset = 7 - (idx % 8);
        Ok(((self.bytes[byte_idx] >> bit_offset) & 1) != 0)
    }

    /// Strips trailing zero bits per DER named-bit-list rules (X.690 §11.2.2).
    #[must_use]
    pub fn without_trailing_zeroes(&self) -> Self {
        let mut bytes = self.bytes.clone();
        while matches!(bytes.last(), Some(&0)) {
            bytes.pop();
        }
        if let Some(&last) = bytes.last() {
            let unused = last.trailing_zeros() as u8;
            Self {
                bytes,
                unused_bits: unused,
            }
        } else {
            Self {
                bytes: Vec::new(),
                unused_bits: 0,
            }
        }
    }

    /// Encodes the content octets (`unused_bits || bytes`).
    #[must_use]
    pub fn content_der(&self) -> Vec<u8> {
        let mut content = Vec::with_capacity(1 + self.bytes.len());
        content.push(self.unused_bits);
        content.extend_from_slice(&self.bytes);
        content
    }

    /// Encodes as a complete DER `BIT STRING` TLV.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode_tlv(
            Identifier::new(TagClass::Universal, false, tag::BIT_STRING),
            &self.content_der(),
        )
    }

    /// Decodes content octets of a `BIT STRING` enforcing strict DER unused-bit rules.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if content is empty, `unused_bits > 7`, or any unused
    /// trailing bit is non-zero.
    pub fn from_content_der(content: &[u8]) -> Result<Self> {
        let (&unused, rest) = content
            .split_first()
            .ok_or_else(|| PkiError::Asn1Decode("BitString content must be at least 1 byte".into()))?;
        if unused > 7 {
            return Err(PkiError::Asn1Decode(format!(
                "invalid BitString unused bits: {unused}"
            )));
        }
        if rest.is_empty() && unused != 0 {
            return Err(PkiError::Asn1Decode(
                "empty BitString must have 0 unused bits".into(),
            ));
        }
        if let Some(&last) = rest.last()
            && unused > 0
            && (last & ((1u8 << unused) - 1)) != 0
        {
            return Err(PkiError::Asn1Decode(
                "BitString has non-zero unused trailing bits".into(),
            ));
        }
        Ok(Self {
            bytes: rest.to_vec(),
            unused_bits: unused,
        })
    }
}

/// Fixed-width bit flags backed by an ASN.1 `BIT STRING` (`ASN1\Util\Flags` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Flags {
    value: BigUint,
    width: usize,
}

impl Flags {
    /// Creates `Flags` from an unsigned integer value and bit width.
    #[must_use]
    pub fn new(value: BigUint, width: usize) -> Self {
        let mask = if width == 0 {
            BigUint::from(0u8)
        } else {
            (BigUint::from(1u8) << width) - BigUint::from(1u8)
        };
        Self {
            value: value & mask,
            width,
        }
    }

    /// Creates `Flags` from a [`BitString`], keeping at most the leading `width` bits
    /// (preventing quadratic conversion on oversized bit strings, per RFC 5280 §4.2.1.3).
    #[must_use]
    pub fn from_bit_string(bs: &BitString, width: usize) -> Self {
        if width == 0 {
            return Self {
                value: BigUint::from(0u8),
                width: 0,
            };
        }
        let max_bytes = width.div_ceil(8);
        let take = bs.bytes().len().min(max_bytes);
        let mut val = BigUint::from(0u8);
        for bit_idx in 0..width {
            let byte_idx = bit_idx / 8;
            let bit = if byte_idx < take && bit_idx < bs.num_bits() {
                ((bs.bytes()[byte_idx] >> (7 - (bit_idx % 8))) & 1) != 0
            } else {
                false
            };
            val <<= 1usize;
            if bit {
                val |= BigUint::from(1u8);
            }
        }
        Self { value: val, width }
    }

    /// Tests bit `idx` (0 = MSB / leftmost flag bit).
    #[must_use]
    pub fn test(&self, idx: usize) -> bool {
        if idx >= self.width {
            return false;
        }
        let shift = self.width - 1 - idx;
        self.value.bit(shift as u64)
    }

    /// Returns the base-10 string representation of the flags integer.
    #[must_use]
    pub fn number(&self) -> String {
        self.value.to_str_radix(10)
    }

    /// Returns the `u64` representation if it fits.
    #[must_use]
    pub fn as_u64(&self) -> Option<u64> {
        let digits = self.value.to_u64_digits();
        match digits.as_slice() {
            [] => Some(0),
            [v] => Some(*v),
            _ => None,
        }
    }

    /// Converts back to a [`BitString`] of `width` bits (preserving trailing zero bits).
    #[must_use]
    pub fn to_bit_string(&self) -> BitString {
        if self.width == 0 {
            return BitString::from_bytes(Vec::new());
        }
        let num_bytes = self.width.div_ceil(8);
        let unused = ((num_bytes * 8) - self.width) as u8;
        let mut bytes = vec![0u8; num_bytes];
        for idx in 0..self.width {
            if self.test(idx) {
                bytes[idx / 8] |= 1u8 << (7 - (idx % 8));
            }
        }
        BitString {
            bytes,
            unused_bits: unused,
        }
    }
}

/// ASN.1 `INTEGER` / `ENUMERATED` arbitrary-precision signed integer (`ASN1\Type\Primitive\Integer`).
#[derive(Debug, Clone, PartialEq, Eq, Hash)]
pub struct Asn1Integer {
    /// Minimal big-endian two's-complement content octets.
    octets: Vec<u8>,
}

impl Asn1Integer {
    /// Creates an integer from minimal big-endian two's-complement DER content octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if empty or non-minimal (X.690 §8.3.2).
    pub fn from_content_der(octets: &[u8]) -> Result<Self> {
        if octets.is_empty() {
            return Err(PkiError::Asn1Decode(
                "INTEGER cannot have 0 content octets".into(),
            ));
        }
        if octets.len() > 1 {
            if octets[0] == 0x00 && (octets[1] & 0x80) == 0 {
                return Err(PkiError::Asn1Decode(
                    "non-minimal positive INTEGER (redundant leading 0x00)".into(),
                ));
            }
            if octets[0] == 0xFF && (octets[1] & 0x80) != 0 {
                return Err(PkiError::Asn1Decode(
                    "non-minimal negative INTEGER (redundant leading 0xFF)".into(),
                ));
            }
        }
        Ok(Self {
            octets: octets.to_vec(),
        })
    }

    /// Creates an integer from a signed [`BigInt`].
    #[must_use]
    pub fn from_bigint(value: &BigInt) -> Self {
        let octets = value.to_signed_bytes_be();
        Self { octets }
    }

    /// Creates an integer from an `i64`.
    #[must_use]
    pub fn from_i64(value: i64) -> Self {
        Self::from_bigint(&BigInt::from(value))
    }

    /// Parses a base-10 signed integer string (`-?[0-9]+`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if `s` is not a valid base-10 integer.
    pub fn from_decimal_str(s: &str) -> Result<Self> {
        let valid = if let Some(rest) = s.strip_prefix('-') {
            !rest.is_empty() && rest.bytes().all(|b| b.is_ascii_digit())
        } else {
            !s.is_empty() && s.bytes().all(|b| b.is_ascii_digit())
        };
        if !valid {
            return Err(PkiError::Asn1Encode(format!(
                "invalid integer decimal string: {s:?}"
            )));
        }
        let bi = BigInt::parse_bytes(s.as_bytes(), 10)
            .ok_or_else(|| PkiError::Asn1Encode(format!("invalid integer: {s:?}")))?;
        Ok(Self::from_bigint(&bi))
    }

    /// Creates a non-negative integer from unsigned big-endian bytes.
    #[must_use]
    pub fn from_unsigned_bytes_be(bytes: &[u8]) -> Self {
        let bi = BigInt::from_bytes_be(Sign::Plus, bytes);
        Self::from_bigint(&bi)
    }

    /// Returns the minimal two's-complement DER content octets.
    #[must_use]
    pub fn content_der(&self) -> &[u8] {
        &self.octets
    }

    /// Converts to a signed [`BigInt`].
    #[must_use]
    pub fn to_bigint(&self) -> BigInt {
        BigInt::from_signed_bytes_be(&self.octets)
    }

    /// Returns the unsigned big-endian bytes if non-negative.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if the integer is negative.
    pub fn to_unsigned_bytes_be(&self) -> Result<Vec<u8>> {
        if (self.octets[0] & 0x80) != 0 {
            return Err(PkiError::Asn1Decode("expected non-negative INTEGER".into()));
        }
        if self.octets.len() > 1 && self.octets[0] == 0x00 {
            Ok(self.octets[1..].to_vec())
        } else {
            Ok(self.octets.clone())
        }
    }

    /// Returns the base-10 string representation.
    #[must_use]
    pub fn to_decimal_string(&self) -> String {
        self.to_bigint().to_str_radix(10)
    }

    /// Converts to `i64` if in range.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] on overflow.
    pub fn to_i64(&self) -> Result<i64> {
        self.to_bigint()
            .try_into()
            .map_err(|_| PkiError::Asn1Decode("INTEGER exceeds i64 range".into()))
    }

    /// Converts to `u64` if non-negative and in range.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if negative or overflowing `u64`.
    pub fn to_u64(&self) -> Result<u64> {
        self.to_bigint()
            .try_into()
            .map_err(|_| PkiError::Asn1Decode("INTEGER exceeds u64 range".into()))
    }

    /// Encodes as a complete DER `INTEGER` TLV.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode_tlv(
            Identifier::new(TagClass::Universal, false, tag::INTEGER),
            &self.octets,
        )
    }
}

/// ASN.1 `OBJECT IDENTIFIER` (`ASN1\Type\Primitive\ObjectIdentifier` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct ObjectIdentifier {
    oid: String,
    arcs: Vec<u64>,
}

fn dotted_arcs(arcs: &[u64]) -> String {
    use std::fmt::Write as _;
    let mut text = String::with_capacity(arcs.len() * 2);
    for arc in arcs {
        if !text.is_empty() {
            text.push('.');
        }
        let _ = write!(text, "{arc}");
    }
    text
}

impl ObjectIdentifier {
    /// Parses a dotted OID string (e.g. `"1.2.840.113549.1.1.11"`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if the OID has fewer than 2 arcs, invalid root arc
    /// (`> 2`), or arc 2 `> 39` for roots 0 and 1.
    pub fn new(oid: &str) -> Result<Self> {
        let mut arcs = Vec::new();
        for part in oid.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PkiError::Asn1Encode(format!("invalid OID: {oid:?}")));
            }
            if part.len() > 1 && part.starts_with('0') {
                return Err(PkiError::Asn1Encode(format!("leading zero in OID arc: {oid:?}")));
            }
            let n = part
                .parse::<u64>()
                .map_err(|_| PkiError::Asn1Encode(format!("OID arc overflow: {oid:?}")))?;
            arcs.push(n);
        }
        if arcs.len() < 2 {
            return Err(PkiError::Asn1Encode(format!(
                "OID must have at least 2 arcs: {oid:?}"
            )));
        }
        if arcs[0] > 2 {
            return Err(PkiError::Asn1Encode(format!(
                "OID root arc must be 0, 1, or 2: {oid:?}"
            )));
        }
        if arcs[0] < 2 && arcs[1] > 39 {
            return Err(PkiError::Asn1Encode(format!(
                "OID second arc must be <= 39 for root {}: {oid:?}",
                arcs[0]
            )));
        }
        Ok(Self {
            oid: oid.to_owned(),
            arcs,
        })
    }

    /// Decodes OID content octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on empty input, leading `0x80`
    /// octets, truncated base-128 sequences, or sub-identifiers over [`MAX_BASE128_OCTETS`].
    pub fn from_content_der(content: &[u8]) -> Result<Self> {
        if content.len() > 1024 {
            return Err(PkiError::Asn1Limit("OID exceeds 1024 bytes".into()));
        }
        if content.is_empty() {
            return Err(PkiError::Asn1Decode("OID content cannot be empty".into()));
        }
        let mut offset = 0usize;
        let first = decode_base128(content, &mut offset, "OID")?;
        let (a0, a1) = if first < 40 {
            (0, first)
        } else if first < 80 {
            (1, first - 40)
        } else {
            (2, first - 80)
        };
        let mut arcs = vec![a0, a1];
        while offset < content.len() {
            arcs.push(decode_base128(content, &mut offset, "OID")?);
        }
        let oid = dotted_arcs(&arcs);
        Ok(Self { oid, arcs })
    }

    /// Returns the dotted string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.oid
    }

    /// Returns the parsed numeric arcs.
    #[must_use]
    pub fn arcs(&self) -> &[u64] {
        &self.arcs
    }

    /// Encodes the DER content octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if `arcs[0] * 40 + arcs[1]` overflows `u64`.
    pub fn content_der(&self) -> Result<Vec<u8>> {
        let first = self.arcs[0]
            .checked_mul(40)
            .and_then(|v| v.checked_add(self.arcs[1]))
            .ok_or_else(|| PkiError::Asn1Encode("OID initial sub-identifier overflow".into()))?;
        let mut out = Vec::new();
        encode_base128(first, &mut out);
        for &arc in &self.arcs[2..] {
            encode_base128(arc, &mut out);
        }
        Ok(out)
    }

    /// Encodes as a complete DER `OBJECT IDENTIFIER` TLV.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on sub-identifier overflow.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(encode_tlv(
            Identifier::new(TagClass::Universal, false, tag::OBJECT_IDENTIFIER),
            &self.content_der()?,
        ))
    }
}

impl fmt::Display for ObjectIdentifier {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.oid)
    }
}

/// ASN.1 `RELATIVE-OID` (`ASN1\Type\Primitive\RelativeOID` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct RelativeOid {
    oid: String,
    arcs: Vec<u64>,
}

impl RelativeOid {
    /// Parses a dotted relative OID string (e.g. `"8571.3.2"`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if malformed.
    pub fn new(oid: &str) -> Result<Self> {
        let mut arcs = Vec::new();
        for part in oid.split('.') {
            if part.is_empty() || !part.bytes().all(|b| b.is_ascii_digit()) {
                return Err(PkiError::Asn1Encode(format!("invalid RelativeOID: {oid:?}")));
            }
            let n = part
                .parse::<u64>()
                .map_err(|_| PkiError::Asn1Encode(format!("RelativeOID arc overflow: {oid:?}")))?;
            arcs.push(n);
        }
        if arcs.is_empty() {
            return Err(PkiError::Asn1Encode("RelativeOID cannot be empty".into()));
        }
        Ok(Self {
            oid: oid.to_owned(),
            arcs,
        })
    }

    /// Decodes `RELATIVE-OID` content octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid base-128 encoding.
    pub fn from_content_der(content: &[u8]) -> Result<Self> {
        if content.len() > 1024 {
            return Err(PkiError::Asn1Limit("OID exceeds 1024 bytes".into()));
        }
        if content.is_empty() {
            return Err(PkiError::Asn1Decode("RelativeOID content cannot be empty".into()));
        }
        let mut offset = 0usize;
        let mut arcs = Vec::new();
        while offset < content.len() {
            arcs.push(decode_base128(content, &mut offset, "RelativeOID")?);
        }
        let oid = dotted_arcs(&arcs);
        Ok(Self { oid, arcs })
    }

    /// Returns the dotted string representation.
    #[must_use]
    pub fn as_str(&self) -> &str {
        &self.oid
    }

    /// Encodes the DER content octets.
    #[must_use]
    pub fn content_der(&self) -> Vec<u8> {
        let mut out = Vec::new();
        for &arc in &self.arcs {
            encode_base128(arc, &mut out);
        }
        out
    }

    /// Encodes as a complete DER `RELATIVE-OID` TLV.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode_tlv(
            Identifier::new(TagClass::Universal, false, tag::RELATIVE_OID),
            &self.content_der(),
        )
    }
}

/// ASN.1 `REAL` (`ASN1\Type\Primitive\Real` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Asn1Real {
    mantissa: BigInt,
    exponent: BigInt,
    base: u8,
    special: Option<RealSpecial>,
}

/// Special ASN.1 `REAL` values (`+INF` / `-INF`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum RealSpecial {
    /// Positive infinity (`0x40`).
    PlusInfinity,
    /// Negative infinity (`0x41`).
    MinusInfinity,
}

impl Asn1Real {
    /// Exponent sentinel used by PHP for `±INF` (`Real::INF_EXPONENT = 2047`).
    pub const INF_EXPONENT: i64 = 2047;

    /// Creates a finite `REAL` with base 2 or base 10.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if `base` is not 2 or 10.
    pub fn new(mantissa: BigInt, exponent: BigInt, base: u8) -> Result<Self> {
        if base != 2 && base != 10 {
            return Err(PkiError::Asn1Encode(format!("invalid REAL base: {base}")));
        }
        Ok(Self {
            mantissa,
            exponent,
            base,
            special: None,
        })
    }

    /// Creates positive infinity (`+INF`, matching PHP's mantissa `1`, exponent `2047`, base `2`).
    #[must_use]
    pub fn plus_infinity() -> Self {
        Self {
            mantissa: BigInt::from(1),
            exponent: BigInt::from(Self::INF_EXPONENT),
            base: 2,
            special: Some(RealSpecial::PlusInfinity),
        }
    }

    /// Creates negative infinity (`-INF`, matching PHP's mantissa `-1`, exponent `2047`, base `2`).
    #[must_use]
    pub fn minus_infinity() -> Self {
        Self {
            mantissa: BigInt::from(-1),
            exponent: BigInt::from(Self::INF_EXPONENT),
            base: 2,
            special: Some(RealSpecial::MinusInfinity),
        }
    }

    /// Parses a decimal NR1/NR2/NR3 string into a base-10 [`Asn1Real`] (`Real::fromString` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if the string is not a valid decimal number.
    pub fn from_decimal_str(input: &str) -> Result<Self> {
        if input.len() > 256 {
            return Err(PkiError::Asn1Limit("decimal REAL exceeds 256 bytes".into()));
        }
        let s = input.trim();
        if s.is_empty() {
            return Err(PkiError::Asn1Encode("empty REAL string".into()));
        }
        let (neg, rest) = if let Some(r) = s.strip_prefix('-') {
            (true, r)
        } else if let Some(r) = s.strip_prefix('+') {
            (false, r)
        } else {
            (false, s)
        };
        let (mantissa_part, exp_part) = match rest.find(['e', 'E']) {
            Some(idx) => (&rest[..idx], Some(&rest[idx + 1..])),
            None => (rest, None),
        };
        let mut exp: i64 = match exp_part {
            Some(e) => e
                .parse::<i64>()
                .map_err(|_| PkiError::Asn1Encode(format!("invalid REAL exponent: {input:?}")))?,
            None => 0,
        };
        let (int_part, frac_part) = match mantissa_part.split_once(['.', ',']) {
            Some((i, f)) => (i, f),
            None => (mantissa_part, ""),
        };
        if (int_part.is_empty() && frac_part.is_empty())
            || !int_part.bytes().all(|b| b.is_ascii_digit())
            || !frac_part.bytes().all(|b| b.is_ascii_digit())
        {
            return Err(PkiError::Asn1Encode(format!("invalid REAL mantissa: {input:?}")));
        }
        let frac_trimmed = frac_part.trim_end_matches('0');
        exp = exp
            .checked_sub(frac_trimmed.len() as i64)
            .ok_or_else(|| PkiError::Asn1Encode("REAL exponent underflow".into()))?;
        let combined = format!("{int_part}{frac_trimmed}");
        let digits = combined.trim_end_matches('0');
        let mut mantissa = if digits.is_empty() {
            exp = 0;
            BigInt::from(0)
        } else {
            exp = exp
                .checked_add((combined.len() - digits.len()) as i64)
                .ok_or_else(|| PkiError::Asn1Encode("REAL exponent overflow".into()))?;
            BigInt::parse_bytes(digits.as_bytes(), 10)
                .ok_or_else(|| PkiError::Asn1Encode("invalid REAL".into()))?
        };
        if neg {
            mantissa = -mantissa;
        }
        Ok(Self {
            mantissa,
            exponent: BigInt::from(exp),
            base: 10,
            special: None,
        })
    }

    /// Creates a base-2 [`Asn1Real`] from an IEEE 754 `f64` (`Real::fromFloat` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] for `NaN` or `±INF` (matching PHP's `Real::fromFloat`).
    pub fn from_f64(value: f64) -> Result<Self> {
        if value.is_nan() || value.is_infinite() {
            return Err(PkiError::Asn1Encode(format!(
                "{value} could not be parsed to REAL"
            )));
        }
        if value == 0.0 {
            return Ok(Self {
                mantissa: BigInt::from(0),
                exponent: BigInt::from(0),
                base: 2,
                special: None,
            });
        }
        let bits = value.to_bits();
        let neg = (bits >> 63) != 0;
        let raw_exp = ((bits >> 52) & 0x7FF) as i64;
        let frac = bits & ((1u64 << 52) - 1);
        let (mut m, mut e) = if raw_exp == 0 {
            (frac, -1022 - 52)
        } else {
            (frac | (1u64 << 52), raw_exp - 1023 - 52)
        };
        while m != 0 && (m & 1) == 0 {
            m >>= 1;
            e += 1;
        }
        let mantissa = if neg { -BigInt::from(m) } else { BigInt::from(m) };
        Ok(Self {
            mantissa,
            exponent: BigInt::from(e),
            base: 2,
            special: None,
        })
    }

    /// Decodes DER `REAL` content octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] on malformed binary, decimal, or special `REAL` octets.
    pub fn from_content_der(content: &[u8]) -> Result<Self> {
        if content.is_empty() {
            return Ok(Self {
                mantissa: BigInt::from(0),
                exponent: BigInt::from(0),
                base: 10,
                special: None,
            });
        }
        let first = content[0];
        if (first & 0x80) != 0 {
            // Binary encoding (X.690 §8.5.6)
            let neg = (first & 0x40) != 0;
            let base: u8 = match (first >> 4) & 0x03 {
                0 => 2,
                1 => 8,
                2 => 16,
                _ => return Err(PkiError::Asn1Decode("reserved REAL binary base 0b11".into())),
            };
            let scale = u32::from((first >> 2) & 0x03);
            let mut idx = 1usize;
            let exp_len = match first & 0x03 {
                0 => 1usize,
                1 => 2usize,
                2 => 3usize,
                _ => {
                    let l = *content
                        .get(idx)
                        .ok_or_else(|| PkiError::Asn1Decode("truncated REAL exponent length".into()))?;
                    idx += 1;
                    if l == 0 {
                        return Err(PkiError::Asn1Decode("REAL exponent length cannot be 0".into()));
                    }
                    usize::from(l)
                }
            };
            let exp_end = idx
                .checked_add(exp_len)
                .ok_or_else(|| PkiError::Asn1Decode("REAL exponent offset overflow".into()))?;
            let exp_bytes = content
                .get(idx..exp_end)
                .ok_or_else(|| PkiError::Asn1Decode("truncated REAL exponent".into()))?;
            let mant_bytes = &content[exp_end..];
            if mant_bytes.is_empty() {
                return Err(PkiError::Asn1Decode(
                    "REAL binary encoding missing mantissa".into(),
                ));
            }
            let exp = BigInt::from_signed_bytes_be(exp_bytes);
            let mut mant = BigInt::from_bytes_be(Sign::Plus, mant_bytes) << scale;
            if neg {
                mant = -mant;
            }
            Ok(Self {
                mantissa: mant,
                exponent: exp,
                base,
                special: None,
            })
        } else if (first & 0x40) != 0 {
            // Special real value
            if content.len() != 1 {
                return Err(PkiError::Asn1Decode(
                    "special REAL value must be exactly 1 byte".into(),
                ));
            }
            match first {
                0x40 => Ok(Self::plus_infinity()),
                0x41 => Ok(Self::minus_infinity()),
                _ => Err(PkiError::Asn1Decode(format!(
                    "unsupported special REAL value: 0x{first:02x}"
                ))),
            }
        } else {
            // Decimal encoding (NR1/NR2/NR3)
            if first != 0x01 && first != 0x02 && first != 0x03 {
                return Err(PkiError::Asn1Decode(format!(
                    "unsupported decimal REAL NR format: 0x{first:02x}"
                )));
            }
            let text = std::str::from_utf8(&content[1..])
                .map_err(|_| PkiError::Asn1Decode("non-UTF-8 decimal REAL".into()))?;
            Self::from_decimal_str(text)
        }
    }

    /// Returns the mantissa.
    #[must_use]
    pub const fn mantissa(&self) -> &BigInt {
        &self.mantissa
    }

    /// Returns the exponent.
    #[must_use]
    pub const fn exponent(&self) -> &BigInt {
        &self.exponent
    }

    /// Returns the base (`2`, `8`, `10`, or `16`).
    #[must_use]
    pub const fn base(&self) -> u8 {
        self.base
    }

    /// Returns the special infinity flag if present.
    #[must_use]
    pub const fn special(&self) -> Option<RealSpecial> {
        self.special
    }

    /// Returns the DER NR3 representation (`Real::nr3Val` in PHP), or `None` for infinities.
    #[must_use]
    pub fn nr3_val(&self) -> Option<String> {
        if self.special.is_some() {
            return None;
        }
        let (m, mut e) = if self.base == 10 {
            (self.mantissa.clone(), self.exponent.clone())
        } else {
            let f = self.to_f64()?;
            let s = format!("{f:E}");
            let parsed = Self::from_decimal_str(&s).ok()?;
            (parsed.mantissa, parsed.exponent)
        };
        let zero = BigInt::from(0);
        let text = m.to_str_radix(10);
        let digits = if m == zero {
            text.as_str()
        } else {
            text.trim_end_matches('0')
        };
        e += BigInt::from(text.len() - digits.len());
        let es = if e == zero {
            "+"
        } else if e < zero {
            "-"
        } else {
            ""
        };
        let e_abs = if e < zero { -e } else { e };
        Some(format!("{}.E{}{}", digits, es, e_abs.to_str_radix(10)))
    }

    /// Converts finite `REAL` to `f64`.
    #[must_use]
    pub fn to_f64(&self) -> Option<f64> {
        match self.special {
            Some(RealSpecial::PlusInfinity) => return Some(f64::INFINITY),
            Some(RealSpecial::MinusInfinity) => return Some(f64::NEG_INFINITY),
            None => {}
        }
        let m: i64 = (&self.mantissa).try_into().ok()?;
        let e: i32 = (&self.exponent).try_into().ok()?;
        Some((m as f64) * (f64::from(self.base)).powi(e))
    }

    /// Encodes DER content octets for this `REAL`.
    #[must_use]
    pub fn content_der(&self) -> Vec<u8> {
        match self.special {
            Some(RealSpecial::PlusInfinity) => return vec![0x40],
            Some(RealSpecial::MinusInfinity) => return vec![0x41],
            None => {}
        }
        if self.mantissa == BigInt::from(0) {
            return Vec::new();
        }
        if self.base == 10 {
            let nr3 = self.nr3_val().unwrap_or_else(|| "0.E+0".to_owned());
            let mut out = Vec::with_capacity(1 + nr3.len());
            out.push(0x03);
            out.extend_from_slice(nr3.as_bytes());
            out
        } else {
            // Strict DER binary real: base 2, scale 0, odd mantissa
            let neg = self.mantissa.sign() == Sign::Minus;
            let mut m = if neg {
                -self.mantissa.clone()
            } else {
                self.mantissa.clone()
            };
            let mut e = match self.base {
                8 => &self.exponent * 3,
                16 => &self.exponent * 4,
                _ => self.exponent.clone(),
            };
            while !m.bit(0) && m != BigInt::from(0) {
                m >>= 1usize;
                e += 1;
            }
            let exp_bytes = e.to_signed_bytes_be();
            let (_, mant_bytes) = m.to_bytes_be();
            let mut header = 0x80u8;
            if neg {
                header |= 0x40;
            }
            let mut out = Vec::new();
            match exp_bytes.len() {
                1 => out.push(header),
                2 => out.push(header | 0x01),
                3 => out.push(header | 0x02),
                n => {
                    out.push(header | 0x03);
                    out.push(n as u8);
                }
            }
            out.extend_from_slice(&exp_bytes);
            out.extend_from_slice(&mant_bytes);
            out
        }
    }

    /// Encodes as a complete DER `REAL` TLV.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode_tlv(
            Identifier::new(TagClass::Universal, false, tag::REAL),
            &self.content_der(),
        )
    }
}

/// Validates string content bytes for a given universal character string tag (`PrimitiveString`).
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] if the bytes violate the ASN.1 character set rules for `tag`.
pub fn validate_string_bytes(tag_num: u64, bytes: &[u8]) -> Result<()> {
    match tag_num {
        tag::UTF8_STRING => {
            std::str::from_utf8(bytes)
                .map_err(|_| PkiError::Asn1Decode("invalid UTF-8 in UTF8String".into()))?;
        }
        tag::NUMERIC_STRING => {
            if !bytes.iter().all(|&b| b.is_ascii_digit() || b == b' ') {
                return Err(PkiError::Asn1Decode("invalid character in NumericString".into()));
            }
        }
        tag::PRINTABLE_STRING => {
            let ok = bytes.iter().all(|&b| {
                b.is_ascii_alphanumeric()
                    || matches!(
                        b,
                        b' ' | b'\'' | b'(' | b')' | b'+' | b',' | b'-' | b'.' | b'/' | b':' | b'=' | b'?'
                    )
            });
            if !ok {
                return Err(PkiError::Asn1Decode(
                    "invalid character in PrintableString".into(),
                ));
            }
        }
        tag::IA5_STRING => {
            if !bytes.iter().all(|&b| b <= 0x7F) {
                return Err(PkiError::Asn1Decode("non-ASCII byte in IA5String".into()));
            }
        }
        tag::VISIBLE_STRING => {
            if !bytes.iter().all(|&b| (0x20..=0x7E).contains(&b)) {
                return Err(PkiError::Asn1Decode("invalid character in VisibleString".into()));
            }
        }
        tag::BMP_STRING => {
            if !bytes.len().is_multiple_of(2) {
                return Err(PkiError::Asn1Decode("BMPString byte length must be even".into()));
            }
            for &chunk in bytes.as_chunks::<2>().0 {
                let code = u16::from_be_bytes(chunk);
                if (0xD800..=0xDFFF).contains(&code) {
                    return Err(PkiError::Asn1Decode(
                        "BMPString must not contain UTF-16 surrogates".into(),
                    ));
                }
            }
        }
        tag::UNIVERSAL_STRING => {
            if !bytes.len().is_multiple_of(4) {
                return Err(PkiError::Asn1Decode(
                    "UniversalString byte length must be a multiple of 4".into(),
                ));
            }
            for &chunk in bytes.as_chunks::<4>().0 {
                let code = u32::from_be_bytes(chunk);
                if code > 0x10_FFFF || (0xD800..=0xDFFF).contains(&code) {
                    return Err(PkiError::Asn1Decode(
                        "UniversalString contains invalid Unicode scalar value".into(),
                    ));
                }
            }
        }
        _ => {}
    }
    Ok(())
}

/// Returns `true` if `tag_num` is one of the universal ASN.1 string tags (including `OCTET STRING`
/// and `BIT STRING` for `ConstructedString` routing, matching PHP).
#[must_use]
pub const fn is_universal_string_tag(tag_num: u64) -> bool {
    matches!(
        tag_num,
        tag::BIT_STRING
            | tag::OCTET_STRING
            | tag::OBJECT_DESCRIPTOR
            | tag::UTF8_STRING
            | tag::NUMERIC_STRING
            | tag::PRINTABLE_STRING
            | tag::T61_STRING
            | tag::VIDEOTEX_STRING
            | tag::IA5_STRING
            | tag::GRAPHIC_STRING
            | tag::VISIBLE_STRING
            | tag::GENERAL_STRING
            | tag::UNIVERSAL_STRING
            | tag::CHARACTER_STRING
            | tag::BMP_STRING
    )
}

/// A tagged (non-universal) ASN.1 element (`ASN1\Type\Tagged\*` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TaggedElement {
    /// Tag class (`Application`, `ContextSpecific`, or `Private`).
    pub class: TagClass,
    /// `true` if constructed, `false` if primitive.
    pub constructed: bool,
    /// Tag number.
    pub tag: u64,
    /// Raw content octets (inside the outer tag + length).
    pub content: Vec<u8>,
}

impl TaggedElement {
    /// Creates an explicitly tagged element (`ExplicitlyTaggedType::create` in PHP).
    #[must_use]
    pub fn explicit(class: TagClass, tag: u64, inner: &Element) -> Self {
        Self {
            class,
            constructed: true,
            tag,
            content: inner.to_der(),
        }
    }

    /// Creates an explicitly tagged context-specific element.
    #[must_use]
    pub fn explicit_context(tag: u64, inner: &Element) -> Self {
        Self::explicit(TagClass::ContextSpecific, tag, inner)
    }

    /// Creates an implicitly tagged element (`ImplicitlyTaggedType::create` in PHP).
    #[must_use]
    pub fn implicit(class: TagClass, tag: u64, inner: &Element) -> Self {
        Self {
            class,
            constructed: inner.is_constructed(),
            tag,
            content: inner.content_der(),
        }
    }

    /// Creates an implicitly tagged context-specific element.
    #[must_use]
    pub fn implicit_context(tag: u64, inner: &Element) -> Self {
        Self::implicit(TagClass::ContextSpecific, tag, inner)
    }

    /// Unwraps an explicitly tagged value, requiring constructed outer tag and exactly one inner
    /// non-EOC element (matching `DERTaggedType::explicit()`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if primitive, inner is `EOC`, or trailing bytes exist.
    pub fn as_explicit(&self) -> Result<Element> {
        self.as_explicit_with_limits(DecodeLimits::default())
    }

    /// Unwraps an explicitly tagged value using custom [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid content.
    pub fn as_explicit_with_limits(&self, limits: DecodeLimits) -> Result<Element> {
        if !self.constructed {
            return Err(PkiError::Asn1Decode(
                "explicitly tagged element must be constructed".into(),
            ));
        }
        let mut offset = 0usize;
        let inner = Element::from_der_at(&self.content, &mut offset, limits)?;
        if matches!(inner, Element::Eoc) {
            return Err(PkiError::Asn1Decode(
                "explicitly tagged element cannot wrap EOC".into(),
            ));
        }
        if offset != self.content.len() {
            return Err(PkiError::Asn1Decode(
                "explicitly tagged element contains trailing bytes".into(),
            ));
        }
        Ok(inner)
    }

    /// Interprets this tagged element's content under an implicit universal (or other) tag
    /// (`DERTaggedType::implicit()` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] if decoding under the target
    /// tag fails.
    pub fn as_implicit(&self, target_tag: u64) -> Result<Element> {
        self.as_implicit_with_class(TagClass::Universal, target_tag, DecodeLimits::default())
    }

    /// Interprets this tagged element under a target class and tag using custom [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on decode failure.
    pub fn as_implicit_with_class(
        &self,
        target_class: TagClass,
        target_tag: u64,
        limits: DecodeLimits,
    ) -> Result<Element> {
        let synthetic = encode_tlv(
            Identifier::new(target_class, self.constructed, target_tag),
            &self.content,
        );
        let mut offset = 0usize;
        let el = Element::from_der_at(&synthetic, &mut offset, limits)?;
        if offset != synthetic.len() {
            return Err(PkiError::Asn1Decode(
                "implicit tag decode did not consume all content".into(),
            ));
        }
        Ok(el)
    }

    /// Encodes this tagged element to DER.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        encode_tlv(
            Identifier::new(self.class, self.constructed, self.tag),
            &self.content,
        )
    }
}

/// An ASN.1 DER element (`ASN1\Element` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Element {
    /// End-of-contents (`0x00`).
    Eoc,
    /// `BOOLEAN` (`0x01`).
    Boolean(bool),
    /// `INTEGER` (`0x02`).
    Integer(Asn1Integer),
    /// `BIT STRING` (`0x03`).
    BitString(BitString),
    /// `OCTET STRING` (`0x04`).
    OctetString(Vec<u8>),
    /// `NULL` (`0x05`).
    Null,
    /// `OBJECT IDENTIFIER` (`0x06`).
    ObjectIdentifier(ObjectIdentifier),
    /// `REAL` (`0x09`).
    Real(Asn1Real),
    /// `ENUMERATED` (`0x0A`).
    Enumerated(Asn1Integer),
    /// `RELATIVE-OID` (`0x0D`).
    RelativeOid(RelativeOid),
    /// `SEQUENCE` (`0x10`).
    Sequence(Vec<Element>),
    /// `SET` (`0x11`).
    Set(Vec<Element>),
    /// `UTCTime` (`0x17`).
    UtcTime(UtcDateTime),
    /// `GeneralizedTime` (`0x18`).
    GeneralizedTime(UtcDateTime),
    /// Any universal primitive character string (`UTF8String`, `PrintableString`, `IA5String`,
    /// `NumericString`, `VisibleString`, `BMPString`, `UniversalString`, `T61String`,
    /// `VideotexString`, `GraphicString`, `GeneralString`, `CharacterString`, `ObjectDescriptor`).
    PrimitiveString {
        /// Universal tag number.
        tag: u64,
        /// Raw content bytes.
        bytes: Vec<u8>,
    },
    /// Constructed universal string (e.g. constructed `OCTET STRING`, `ConstructedString` in PHP).
    ConstructedString {
        /// Universal string tag number.
        tag: u64,
        /// Child string elements.
        parts: Vec<Element>,
    },
    /// Non-universal tagged element (`Application`, `ContextSpecific`, or `Private`).
    Tagged(TaggedElement),
    /// Raw pre-encoded DER element (`DERData` in PHP).
    DerData(Vec<u8>),
}

impl Element {
    /// Decodes one ASN.1 DER element from the beginning of `data` using default [`DecodeLimits`].
    ///
    /// Note: does not require consuming the entire buffer; use [`Self::from_der_exact`] when
    /// trailing bytes must be rejected.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid or oversized DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        let mut offset = 0usize;
        Self::from_der_at(data, &mut offset, DecodeLimits::default())
    }

    /// Decodes one ASN.1 DER element from `data` and rejects any trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid DER or trailing data.
    pub fn from_der_exact(data: &[u8]) -> Result<Self> {
        Self::from_der_exact_with_limits(data, DecodeLimits::default())
    }

    /// Decodes one ASN.1 DER element using custom [`DecodeLimits`] and rejects trailing bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid DER or trailing data.
    pub fn from_der_exact_with_limits(data: &[u8], limits: DecodeLimits) -> Result<Self> {
        let mut offset = 0usize;
        let el = Self::from_der_at(data, &mut offset, limits)?;
        if offset != data.len() {
            return Err(PkiError::Asn1Decode(format!(
                "trailing bytes after DER element: consumed {offset} of {}",
                data.len()
            )));
        }
        Ok(el)
    }

    /// Decodes one ASN.1 DER element from `data` at `*offset`, advancing `*offset`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid or oversized DER.
    pub fn from_der_at(data: &[u8], offset: &mut usize, limits: DecodeLimits) -> Result<Self> {
        if data.len() > limits.max_der_len {
            return Err(PkiError::Asn1Limit(format!(
                "DER input length {} exceeds limit {}",
                data.len(),
                limits.max_der_len
            )));
        }
        let mut element_count = 0usize;
        decode_element_recursive(data, offset, limits, 0, &mut element_count)
    }

    /// Returns the tag class of this element.
    #[must_use]
    pub fn tag_class(&self) -> TagClass {
        match self {
            Self::Tagged(t) => t.class,
            Self::DerData(raw) => {
                let mut off = 0usize;
                Identifier::from_der(raw, &mut off)
                    .map(|id| id.class)
                    .unwrap_or(TagClass::Universal)
            }
            _ => TagClass::Universal,
        }
    }

    /// Returns `true` if this element is encoded as constructed.
    #[must_use]
    pub fn is_constructed(&self) -> bool {
        match self {
            Self::Sequence(_) | Self::Set(_) | Self::ConstructedString { .. } => true,
            Self::Tagged(t) => t.constructed,
            Self::DerData(raw) => {
                let mut off = 0usize;
                Identifier::from_der(raw, &mut off)
                    .map(|id| id.constructed)
                    .unwrap_or(false)
            }
            _ => false,
        }
    }

    /// Returns the tag number of this element.
    #[must_use]
    pub fn tag_number(&self) -> u64 {
        match self {
            Self::Eoc => tag::EOC,
            Self::Boolean(_) => tag::BOOLEAN,
            Self::Integer(_) => tag::INTEGER,
            Self::BitString(_) => tag::BIT_STRING,
            Self::OctetString(_) => tag::OCTET_STRING,
            Self::Null => tag::NULL,
            Self::ObjectIdentifier(_) => tag::OBJECT_IDENTIFIER,
            Self::Real(_) => tag::REAL,
            Self::Enumerated(_) => tag::ENUMERATED,
            Self::RelativeOid(_) => tag::RELATIVE_OID,
            Self::Sequence(_) => tag::SEQUENCE,
            Self::Set(_) => tag::SET,
            Self::UtcTime(_) => tag::UTC_TIME,
            Self::GeneralizedTime(_) => tag::GENERALIZED_TIME,
            Self::PrimitiveString { tag, .. } | Self::ConstructedString { tag, .. } => *tag,
            Self::Tagged(t) => t.tag,
            Self::DerData(raw) => {
                let mut off = 0usize;
                Identifier::from_der(raw, &mut off).map(|id| id.tag).unwrap_or(0)
            }
        }
    }

    /// Returns the content octets (V of TLV) of this element.
    #[must_use]
    pub fn content_der(&self) -> Vec<u8> {
        match self {
            Self::Eoc | Self::Null => Vec::new(),
            Self::Boolean(b) => vec![if *b { 0xFF } else { 0x00 }],
            Self::Integer(i) | Self::Enumerated(i) => i.content_der().to_vec(),
            Self::BitString(bs) => bs.content_der(),
            Self::OctetString(b) | Self::PrimitiveString { bytes: b, .. } => b.clone(),
            Self::ObjectIdentifier(oid) => oid.content_der().unwrap_or_default(),
            Self::RelativeOid(roid) => roid.content_der(),
            Self::Real(r) => r.content_der(),
            Self::UtcTime(dt) => dt.to_der_utc_time().into_bytes(),
            Self::GeneralizedTime(dt) => dt.to_der_generalized_time().into_bytes(),
            Self::Sequence(items) | Self::Set(items) | Self::ConstructedString { parts: items, .. } => {
                let mut out = Vec::new();
                for item in items {
                    out.extend_from_slice(&item.to_der());
                }
                out
            }
            Self::Tagged(t) => t.content.clone(),
            Self::DerData(raw) => {
                let mut off = 0usize;
                if Identifier::from_der(raw, &mut off).is_ok()
                    && decode_length(raw, &mut off).is_ok()
                    && off <= raw.len()
                {
                    raw[off..].to_vec()
                } else {
                    raw.clone()
                }
            }
        }
    }

    /// Encodes this element to DER octets.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        if let Self::DerData(raw) = self {
            return raw.clone();
        }
        encode_tlv(
            Identifier::new(self.tag_class(), self.is_constructed(), self.tag_number()),
            &self.content_der(),
        )
    }

    /// Creates a `UTF8String` element.
    #[must_use]
    pub fn utf8_string(s: impl Into<String>) -> Self {
        Self::PrimitiveString {
            tag: tag::UTF8_STRING,
            bytes: s.into().into_bytes(),
        }
    }

    /// Creates a `PrintableString` element, validating the character set.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if any character is outside PrintableString.
    pub fn printable_string(s: &str) -> Result<Self> {
        validate_string_bytes(tag::PRINTABLE_STRING, s.as_bytes())?;
        Ok(Self::PrimitiveString {
            tag: tag::PRINTABLE_STRING,
            bytes: s.as_bytes().to_vec(),
        })
    }

    /// Creates an `IA5String` element, validating 7-bit ASCII.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if any byte exceeds `0x7F`.
    pub fn ia5_string(s: &str) -> Result<Self> {
        validate_string_bytes(tag::IA5_STRING, s.as_bytes())?;
        Ok(Self::PrimitiveString {
            tag: tag::IA5_STRING,
            bytes: s.as_bytes().to_vec(),
        })
    }

    /// Creates a `VisibleString` element.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if any byte is outside `0x20..=0x7E`.
    pub fn visible_string(s: &str) -> Result<Self> {
        validate_string_bytes(tag::VISIBLE_STRING, s.as_bytes())?;
        Ok(Self::PrimitiveString {
            tag: tag::VISIBLE_STRING,
            bytes: s.as_bytes().to_vec(),
        })
    }

    /// Creates a `NumericString` element.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if any character is outside `[0-9 ]`.
    pub fn numeric_string(s: &str) -> Result<Self> {
        validate_string_bytes(tag::NUMERIC_STRING, s.as_bytes())?;
        Ok(Self::PrimitiveString {
            tag: tag::NUMERIC_STRING,
            bytes: s.as_bytes().to_vec(),
        })
    }

    /// Creates a validated `DERData` wrapper (`ASN1\DERData::create` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if the prefix identifier/length is malformed or truncated.
    pub fn der_data(bytes: Vec<u8>) -> Result<Self> {
        let mut off = 0usize;
        let _id = Identifier::from_der(&bytes, &mut off)?;
        let len = decode_length(&bytes, &mut off)?;
        let end = off
            .checked_add(len)
            .ok_or_else(|| PkiError::Asn1Decode("DERData length overflow".into()))?;
        if end > bytes.len() {
            return Err(PkiError::Asn1Decode("DERData truncated".into()));
        }
        Ok(Self::DerData(bytes))
    }

    /// Sorts a `SET` by `(tag_class, tag_number)` (`Set::sortedSet` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if this element is not a `Set`.
    pub fn sorted_set(&self) -> Result<Self> {
        let items = self.as_set()?;
        let mut sorted = items.to_vec();
        sorted.sort_by_key(|e| (e.tag_class(), e.tag_number()));
        Ok(Self::Set(sorted))
    }

    /// Sorts a `SET OF` lexicographically by DER encoding (`Set::sortedSetOf` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if this element is not a `Set`.
    pub fn sorted_set_of(&self) -> Result<Self> {
        let items = self.as_set()?;
        let mut keyed: Vec<(Vec<u8>, Element)> = items.iter().map(|e| (e.to_der(), e.clone())).collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        Ok(Self::Set(keyed.into_iter().map(|(_, e)| e).collect()))
    }

    /// Returns a `SET` sorted by DER encoding (`Set::sortedSetOf` helper).
    #[must_use]
    pub fn set_of_sorted(elements: Vec<Element>) -> Self {
        let mut keyed: Vec<(Vec<u8>, Element)> = elements.into_iter().map(|e| (e.to_der(), e)).collect();
        keyed.sort_by(|a, b| a.0.cmp(&b.0));
        Self::Set(keyed.into_iter().map(|(_, e)| e).collect())
    }

    /// Extracts a `Sequence` slice or returns an error.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not a `Sequence`.
    pub fn as_sequence(&self) -> Result<&[Element]> {
        match self {
            Self::Sequence(s) => Ok(s),
            _ => Err(PkiError::Asn1Decode(format!(
                "expected SEQUENCE, got class={:?} tag={}",
                self.tag_class(),
                self.tag_number()
            ))),
        }
    }

    /// Extracts a `Set` slice or returns an error.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not a `Set`.
    pub fn as_set(&self) -> Result<&[Element]> {
        match self {
            Self::Set(s) => Ok(s),
            _ => Err(PkiError::Asn1Decode(format!(
                "expected SET, got class={:?} tag={}",
                self.tag_class(),
                self.tag_number()
            ))),
        }
    }

    /// Extracts a `Boolean`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not a `Boolean`.
    pub fn as_bool(&self) -> Result<bool> {
        match self {
            Self::Boolean(b) => Ok(*b),
            _ => Err(PkiError::Asn1Decode("expected BOOLEAN".into())),
        }
    }

    /// Extracts an `Asn1Integer` (from `Integer`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not an `Integer`.
    pub fn as_integer(&self) -> Result<&Asn1Integer> {
        match self {
            Self::Integer(i) => Ok(i),
            _ => Err(PkiError::Asn1Decode("expected INTEGER".into())),
        }
    }

    /// Extracts an `Asn1Integer` from `Enumerated`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not an `Enumerated`.
    pub fn as_enumerated(&self) -> Result<&Asn1Integer> {
        match self {
            Self::Enumerated(i) => Ok(i),
            _ => Err(PkiError::Asn1Decode("expected ENUMERATED".into())),
        }
    }

    /// Extracts a `BitString`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not a `BitString`.
    pub fn as_bit_string(&self) -> Result<&BitString> {
        match self {
            Self::BitString(bs) => Ok(bs),
            _ => Err(PkiError::Asn1Decode("expected BIT STRING".into())),
        }
    }

    /// Extracts an `OctetString` byte slice.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not an `OctetString`.
    pub fn as_octet_string(&self) -> Result<&[u8]> {
        match self {
            Self::OctetString(b) => Ok(b),
            _ => Err(PkiError::Asn1Decode("expected OCTET STRING".into())),
        }
    }

    /// Verifies this element is `NULL`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not `Null`.
    pub fn expect_null(&self) -> Result<()> {
        match self {
            Self::Null => Ok(()),
            _ => Err(PkiError::Asn1Decode("expected NULL".into())),
        }
    }

    /// Extracts an `ObjectIdentifier`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not an `ObjectIdentifier`.
    pub fn as_oid(&self) -> Result<&ObjectIdentifier> {
        match self {
            Self::ObjectIdentifier(oid) => Ok(oid),
            _ => Err(PkiError::Asn1Decode("expected OBJECT IDENTIFIER".into())),
        }
    }

    /// Extracts a context-specific [`TaggedElement`] (`expectTagged` in PHP: rejects APPLICATION
    /// and PRIVATE classes).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not context-specific or tag does not match.
    pub fn expect_context_tagged(&self, expected_tag: Option<u64>) -> Result<&TaggedElement> {
        match self {
            Self::Tagged(t) if t.class == TagClass::ContextSpecific => {
                if let Some(exp) = expected_tag
                    && t.tag != exp
                {
                    return Err(PkiError::Asn1Decode(format!(
                        "expected context-specific tag [{exp}], got [{}]",
                        t.tag
                    )));
                }
                Ok(t)
            }
            _ => Err(PkiError::Asn1Decode(
                "expected context-specific tagged element".into(),
            )),
        }
    }

    /// Extracts string bytes from any universal string type (including `OctetString`,
    /// `PrimitiveString`, and concatenated `ConstructedString`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not a string element.
    pub fn as_string_bytes(&self) -> Result<Vec<u8>> {
        match self {
            Self::OctetString(b) | Self::PrimitiveString { bytes: b, .. } => Ok(b.clone()),
            Self::BitString(bs) => Ok(bs.bytes().to_vec()),
            Self::UtcTime(dt) => Ok(dt.to_der_utc_time().into_bytes()),
            Self::GeneralizedTime(dt) => Ok(dt.to_der_generalized_time().into_bytes()),
            Self::ConstructedString { parts, .. } => {
                let mut out = Vec::new();
                for part in parts {
                    out.extend_from_slice(&part.as_string_bytes()?);
                }
                Ok(out)
            }
            _ => Err(PkiError::Asn1Decode("expected ASN.1 string element".into())),
        }
    }

    /// Extracts UTF-8 string text from any universal string element.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if not a string element or not valid UTF-8.
    pub fn as_utf8_str(&self) -> Result<String> {
        let bytes = self.as_string_bytes()?;
        String::from_utf8(bytes).map_err(|_| PkiError::Asn1Decode("ASN.1 string is not valid UTF-8".into()))
    }
}

fn decode_element_recursive(
    data: &[u8],
    offset: &mut usize,
    limits: DecodeLimits,
    depth: usize,
    element_count: &mut usize,
) -> Result<Element> {
    let next_depth = depth + 1;
    if next_depth > limits.max_nesting_depth {
        return Err(PkiError::Asn1Limit(format!(
            "ASN.1 nesting depth exceeds maximum {}",
            limits.max_nesting_depth
        )));
    }
    *element_count += 1;
    if *element_count > limits.max_elements {
        return Err(PkiError::Asn1Limit(format!(
            "ASN.1 element count exceeds maximum {}",
            limits.max_elements
        )));
    }

    let id = Identifier::from_der(data, offset)?;
    let len = decode_length(data, offset)?;
    let end = offset
        .checked_add(len)
        .ok_or_else(|| PkiError::Asn1Decode("ASN.1 content length overflow".into()))?;
    let content = data
        .get(*offset..end)
        .ok_or_else(|| PkiError::Asn1Decode("ASN.1 element content truncated".into()))?;
    *offset = end;

    if id.class != TagClass::Universal {
        return Ok(Element::Tagged(TaggedElement {
            class: id.class,
            constructed: id.constructed,
            tag: id.tag,
            content: content.to_vec(),
        }));
    }

    // Primitive-only universal types check
    let primitive_only = matches!(
        id.tag,
        tag::EOC
            | tag::BOOLEAN
            | tag::INTEGER
            | tag::NULL
            | tag::OBJECT_IDENTIFIER
            | tag::REAL
            | tag::ENUMERATED
            | tag::RELATIVE_OID
    );
    if primitive_only && id.constructed {
        return Err(PkiError::Asn1Decode(format!(
            "universal tag 0x{:02x} must be primitive",
            id.tag
        )));
    }

    match id.tag {
        tag::EOC => {
            if !content.is_empty() {
                return Err(PkiError::Asn1Decode("EOC must have length 0".into()));
            }
            Ok(Element::Eoc)
        }
        tag::BOOLEAN => {
            if content.len() != 1 {
                return Err(PkiError::Asn1Decode("BOOLEAN must have length 1".into()));
            }
            match content[0] {
                0x00 => Ok(Element::Boolean(false)),
                0xFF => Ok(Element::Boolean(true)),
                other => Err(PkiError::Asn1Decode(format!(
                    "non-canonical DER BOOLEAN byte: 0x{other:02x}"
                ))),
            }
        }
        tag::INTEGER => Ok(Element::Integer(Asn1Integer::from_content_der(content)?)),
        tag::ENUMERATED => Ok(Element::Enumerated(Asn1Integer::from_content_der(content)?)),
        tag::NULL => {
            if !content.is_empty() {
                return Err(PkiError::Asn1Decode("NULL must have length 0".into()));
            }
            Ok(Element::Null)
        }
        tag::OBJECT_IDENTIFIER => Ok(Element::ObjectIdentifier(ObjectIdentifier::from_content_der(
            content,
        )?)),
        tag::RELATIVE_OID => Ok(Element::RelativeOid(RelativeOid::from_content_der(content)?)),
        tag::REAL => Ok(Element::Real(Asn1Real::from_content_der(content)?)),
        tag::SEQUENCE | tag::SET => {
            if !id.constructed {
                return Err(PkiError::Asn1Decode("SEQUENCE/SET must be constructed".into()));
            }
            let mut inner_off = 0usize;
            let mut items = Vec::new();
            while inner_off < content.len() {
                let child =
                    decode_element_recursive(content, &mut inner_off, limits, next_depth, element_count)?;
                if matches!(child, Element::Eoc) {
                    return Err(PkiError::Asn1Decode(
                        "unexpected EOC inside definite-length structure".into(),
                    ));
                }
                items.push(child);
            }
            if id.tag == tag::SEQUENCE {
                Ok(Element::Sequence(items))
            } else {
                Ok(Element::Set(items))
            }
        }
        tag::UTC_TIME => {
            if id.constructed {
                return Err(PkiError::Asn1Decode("UTCTime must be primitive".into()));
            }
            let s =
                std::str::from_utf8(content).map_err(|_| PkiError::Asn1Decode("non-UTF-8 UTCTime".into()))?;
            Ok(Element::UtcTime(UtcDateTime::parse_der_utc_time(s)?))
        }
        tag::GENERALIZED_TIME => {
            if id.constructed {
                return Err(PkiError::Asn1Decode("GeneralizedTime must be primitive".into()));
            }
            let s = std::str::from_utf8(content)
                .map_err(|_| PkiError::Asn1Decode("non-UTF-8 GeneralizedTime".into()))?;
            Ok(Element::GeneralizedTime(UtcDateTime::parse_der_generalized_time(
                s,
            )?))
        }
        t if is_universal_string_tag(t) => {
            if id.constructed {
                let mut inner_off = 0usize;
                let mut parts = Vec::new();
                while inner_off < content.len() {
                    let child =
                        decode_element_recursive(content, &mut inner_off, limits, next_depth, element_count)?;
                    if matches!(child, Element::Eoc) {
                        return Err(PkiError::Asn1Decode(
                            "unexpected EOC inside ConstructedString".into(),
                        ));
                    }
                    if child.tag_class() != TagClass::Universal || child.tag_number() != t {
                        return Err(PkiError::Asn1Decode(
                            "ConstructedString child tag mismatch".into(),
                        ));
                    }
                    parts.push(child);
                }
                Ok(Element::ConstructedString { tag: t, parts })
            } else if t == tag::BIT_STRING {
                Ok(Element::BitString(BitString::from_content_der(content)?))
            } else if t == tag::OCTET_STRING {
                Ok(Element::OctetString(content.to_vec()))
            } else {
                validate_string_bytes(t, content)?;
                Ok(Element::PrimitiveString {
                    tag: t,
                    bytes: content.to_vec(),
                })
            }
        }
        other => Err(PkiError::Asn1Decode(format!(
            "unsupported universal ASN.1 tag: 0x{other:02x}"
        ))),
    }
}

/// Splits the direct child TLV slices of a definite-length constructed DER element without
/// re-encoding them (`Structure::explodeDER` in PHP).
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] if the outer element is not
/// constructed, has trailing bytes, or any child TLV is malformed.
pub fn explode_der(data: &[u8]) -> Result<Vec<&[u8]>> {
    explode_der_with_limits(data, DecodeLimits::default())
}

/// Splits the direct child TLV slices of a constructed DER element with custom [`DecodeLimits`].
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid DER or trailing bytes.
pub fn explode_der_with_limits(data: &[u8], limits: DecodeLimits) -> Result<Vec<&[u8]>> {
    if data.len() > limits.max_der_len {
        return Err(PkiError::Asn1Limit("DER input exceeds max_der_len".into()));
    }
    let mut off = 0usize;
    let id = Identifier::from_der(data, &mut off)?;
    if !id.constructed {
        return Err(PkiError::Asn1Decode(
            "explode_der requires a constructed element".into(),
        ));
    }
    let len = decode_length(data, &mut off)?;
    let end = off
        .checked_add(len)
        .ok_or_else(|| PkiError::Asn1Decode("explode_der length overflow".into()))?;
    if end != data.len() {
        return Err(PkiError::Asn1Decode(format!(
            "explode_der expected exact length {end}, got {}",
            data.len()
        )));
    }
    let mut parts = Vec::new();
    while off < end {
        let start = off;
        let _child_id = Identifier::from_der(data, &mut off)?;
        let child_len = decode_length(data, &mut off)?;
        let child_end = off
            .checked_add(child_len)
            .ok_or_else(|| PkiError::Asn1Decode("child length overflow".into()))?;
        if child_end > end {
            return Err(PkiError::Asn1Decode("child TLV overflows parent".into()));
        }
        parts.push(&data[start..child_end]);
        off = child_end;
        if parts.len() > limits.max_elements {
            return Err(PkiError::Asn1Limit("explode_der element limit exceeded".into()));
        }
    }
    Ok(parts)
}

/// Rejects duplicate context-specific tags in a sequence (`Structure::assertUniqueTaggedElements`).
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] if any context-specific tag appears more than once.
pub fn assert_unique_tagged_elements(elements: &[Element], what: &str) -> Result<()> {
    let mut seen = HashSet::new();
    for el in elements {
        if let Element::Tagged(t) = el
            && t.class == TagClass::ContextSpecific
            && !seen.insert(t.tag)
        {
            return Err(PkiError::Asn1Decode(format!(
                "{what} contains duplicate context-specific tag [{}]",
                t.tag
            )));
        }
    }
    Ok(())
}

/// Verifies every element from `start_offset` onward is a context-specific tagged element whose
/// tag is in `allowed_tags`, unique, and in strictly ascending order (`Structure::assertTaggedFields`).
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] on non-context-specific elements, unknown tags, duplicates, or
/// out-of-order tags.
pub fn assert_tagged_fields(
    elements: &[Element],
    what: &str,
    start_offset: usize,
    allowed_tags: &[u64],
) -> Result<()> {
    let mut last_tag: Option<u64> = None;
    for el in elements.iter().skip(start_offset) {
        let t = el.expect_context_tagged(None).map_err(|_| {
            PkiError::Asn1Decode(format!("{what} contains unexpected non-tagged trailing element"))
        })?;
        if !allowed_tags.contains(&t.tag) {
            return Err(PkiError::Asn1Decode(format!(
                "{what} contains unexpected context-specific tag [{}]",
                t.tag
            )));
        }
        if let Some(prev) = last_tag
            && t.tag <= prev
        {
            return Err(PkiError::Asn1Decode(format!(
                "{what} has duplicate or out-of-order tag [{}] after [{prev}]",
                t.tag
            )));
        }
        last_tag = Some(t.tag);
    }
    Ok(())
}

/// Finds a context-specific tagged element with `tag_num` in `elements` (last wins if duplicates
/// are not checked beforehand, matching PHP's `Structure::getTagged`).
#[must_use]
pub fn find_context_tagged(elements: &[Element], tag_num: u64) -> Option<&TaggedElement> {
    elements.iter().rev().find_map(|el| match el {
        Element::Tagged(t) if t.class == TagClass::ContextSpecific && t.tag == tag_num => Some(t),
        _ => None,
    })
}
