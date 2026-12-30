//! RFC 7468 textual encodings of cryptographic structures (PEM).
//!
//! PHP equivalents: `SpomkyLabs\Pki\CryptoEncoding\PEM` and `PEMBundle`.

use std::fmt;
use std::path::Path;

use base64::Engine;
use base64::engine::general_purpose::STANDARD;

use crate::error::{PkiError, Result};

/// Well-known PEM type labels (`PEM::TYPE_*` in PHP).
pub mod pem_type {
    /// X.509 certificate (`CERTIFICATE`).
    pub const CERTIFICATE: &str = "CERTIFICATE";
    /// X.509 CRL (`X509 CRL`).
    pub const CRL: &str = "X509 CRL";
    /// PKCS#10 certification request (`CERTIFICATE REQUEST`).
    pub const CERTIFICATE_REQUEST: &str = "CERTIFICATE REQUEST";
    /// X.509 attribute certificate (`ATTRIBUTE CERTIFICATE`).
    pub const ATTRIBUTE_CERTIFICATE: &str = "ATTRIBUTE CERTIFICATE";
    /// PKCS#8 private key (`PRIVATE KEY`).
    pub const PRIVATE_KEY: &str = "PRIVATE KEY";
    /// X.509 SubjectPublicKeyInfo (`PUBLIC KEY`).
    pub const PUBLIC_KEY: &str = "PUBLIC KEY";
    /// Encrypted PKCS#8 private key (`ENCRYPTED PRIVATE KEY`).
    pub const ENCRYPTED_PRIVATE_KEY: &str = "ENCRYPTED PRIVATE KEY";
    /// PKCS#1 RSA private key (`RSA PRIVATE KEY`).
    pub const RSA_PRIVATE_KEY: &str = "RSA PRIVATE KEY";
    /// PKCS#1 RSA public key (`RSA PUBLIC KEY`).
    pub const RSA_PUBLIC_KEY: &str = "RSA PUBLIC KEY";
    /// SEC 1 EC private key (`EC PRIVATE KEY`).
    pub const EC_PRIVATE_KEY: &str = "EC PRIVATE KEY";
    /// PKCS#7 (`PKCS7`).
    pub const PKCS7: &str = "PKCS7";
    /// Cryptographic Message Syntax (`CMS`).
    pub const CMS: &str = "CMS";
}

/// Maximum PEM input length accepted by default (16 MiB).
pub const DEFAULT_MAX_PEM_LEN: usize = 16 * 1024 * 1024;

/// A single PEM-encoded block (`CryptoEncoding\PEM` in PHP).
#[derive(Clone, PartialEq, Eq, Hash)]
pub struct Pem {
    headers: Vec<(String, String)>,
    pem_type: String,
    data: Vec<u8>,
}

impl Pem {
    /// Ordered encapsulation fields (PEM::headers).
    #[must_use]
    pub fn headers(&self) -> &[(String, String)] {
        &self.headers
    }
    /// Looks up a case-sensitive header (PEM::header).
    #[must_use]
    pub fn header(&self, name: &str) -> Option<&str> {
        self.headers
            .iter()
            .find(|(k, _)| k == name)
            .map(|(_, v)| v.as_str())
    }
    /// Identifies traditional OpenSSL PEM encryption (PEM::isEncrypted).
    #[must_use]
    pub fn is_encrypted(&self) -> bool {
        self.header("Proc-Type")
            .and_then(|v| v.split_once(','))
            .is_some_and(|(a, b)| a.trim() == "4" && b.trim() == "ENCRYPTED")
    }

    /// Creates a new PEM block from its label and raw binary DER payload.
    #[must_use]
    pub fn new(pem_type: impl Into<String>, data: Vec<u8>) -> Self {
        Self {
            headers: vec![],
            pem_type: pem_type.into(),
            data,
        }
    }

    /// Parses the first PEM block from a string (`PEM::fromString` in PHP).
    ///
    /// Surrounding explanatory text before/after the block is ignored. Labels must start with an
    /// ASCII alphanumeric character and contain only ASCII alphanumerics and spaces. Base64
    /// payloads require strict 4-character padding and valid Base64 characters.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] if no valid PEM block is found or the Base64 payload is invalid.
    pub fn from_str_pem(input: &str) -> Result<Self> {
        let mut blocks = parse_pem_blocks(input, true, 1)?;
        blocks
            .pop()
            .ok_or_else(|| PkiError::Pem("no PEM block found".into()))
    }

    /// Reads and parses a PEM block from a file (`PEM::fromFile` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] if the file cannot be read or contains no valid PEM block.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .map_err(|e| PkiError::Pem(format!("failed to read PEM file: {e}")))?;
        Self::from_str_pem(&content)
    }

    /// Returns the PEM type label (e.g. `"CERTIFICATE"`).
    #[must_use]
    pub fn pem_type(&self) -> &str {
        &self.pem_type
    }

    /// Returns the decoded binary payload.
    #[must_use]
    pub fn data(&self) -> &[u8] {
        &self.data
    }

    /// Encodes the PEM block with 64-character LF-wrapped Base64 and no trailing newline
    /// (`PEM::string` in PHP).
    #[must_use]
    pub fn to_pem_string(&self) -> String {
        let b64 = STANDARD.encode(&self.data);
        let mut out = String::with_capacity(b64.len() + self.pem_type.len() * 2 + 40);
        out.push_str("-----BEGIN ");
        out.push_str(&self.pem_type);
        out.push_str("-----\n");
        for (name, value) in &self.headers {
            out.push_str(name);
            out.push_str(": ");
            out.push_str(value);
            out.push('\n');
        }
        if !self.headers.is_empty() {
            out.push('\n');
        }
        for chunk in b64.as_bytes().chunks(64) {
            if let Ok(line) = std::str::from_utf8(chunk) {
                out.push_str(line);
                out.push('\n');
            }
        }
        out.push_str("-----END ");
        out.push_str(&self.pem_type);
        out.push_str("-----");
        out
    }
}

impl fmt::Debug for Pem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_struct("Pem")
            .field("label", &self.pem_type)
            .finish_non_exhaustive()
    }
}
impl fmt::Display for Pem {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.pem_type.contains("PRIVATE KEY") {
            return f.write_str("[redacted private key]");
        }
        f.write_str(&self.to_pem_string())
    }
}

/// An ordered collection of PEM blocks (`CryptoEncoding\PEMBundle` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct PemBundle {
    pems: Vec<Pem>,
}

impl PemBundle {
    /// Creates a bundle from a list of [`Pem`] blocks.
    #[must_use]
    pub const fn new(pems: Vec<Pem>) -> Self {
        Self { pems }
    }

    /// Parses all PEM blocks from a string (`PEMBundle::fromString` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] if zero PEM blocks are found or any block has invalid Base64.
    pub fn from_str_pem(input: &str) -> Result<Self> {
        Self::from_str_pem_with_limit(input, 4096)
    }
    /// Parses a PEM bundle with an explicit block count limit.
    pub fn from_str_pem_with_limit(input: &str, limit: usize) -> Result<Self> {
        let pems = parse_pem_blocks(input, false, limit)?;
        if pems.is_empty() {
            return Err(PkiError::Pem("no PEM blocks found in bundle".into()));
        }
        Ok(Self { pems })
    }

    /// Reads and parses all PEM blocks from a file (`PEMBundle::fromFile` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] if the file cannot be read or contains no valid PEM blocks.
    pub fn from_file(path: impl AsRef<Path>) -> Result<Self> {
        let content = std::fs::read_to_string(path.as_ref())
            .map_err(|e| PkiError::Pem(format!("failed to read PEM bundle file: {e}")))?;
        Self::from_str_pem(&content)
    }

    /// Returns a new bundle with `extra` appended (`PEMBundle::withPEMs` in PHP).
    #[must_use]
    pub fn with_pems(&self, extra: impl IntoIterator<Item = Pem>) -> Self {
        let mut pems = self.pems.clone();
        pems.extend(extra);
        Self { pems }
    }

    /// Returns all PEM blocks in the bundle.
    #[must_use]
    pub fn all(&self) -> &[Pem] {
        &self.pems
    }

    /// Returns the first PEM block, or an error if empty.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] if the bundle is empty.
    pub fn first(&self) -> Result<&Pem> {
        self.pems
            .first()
            .ok_or_else(|| PkiError::Pem("PEM bundle is empty".into()))
    }

    /// Returns the last PEM block, or an error if empty.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] if the bundle is empty.
    pub fn last(&self) -> Result<&Pem> {
        self.pems
            .last()
            .ok_or_else(|| PkiError::Pem("PEM bundle is empty".into()))
    }

    /// Returns the number of PEM blocks.
    #[must_use]
    pub fn len(&self) -> usize {
        self.pems.len()
    }

    /// Returns `true` if the bundle contains no blocks.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.pems.is_empty()
    }

    /// Encodes all blocks joined by `"\n"` (`PEMBundle::string` in PHP).
    #[must_use]
    pub fn to_pem_string(&self) -> String {
        self.pems
            .iter()
            .map(Pem::to_pem_string)
            .collect::<Vec<_>>()
            .join("\n")
    }
}

impl fmt::Display for PemBundle {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        if self.all().iter().any(|p| p.pem_type().contains("PRIVATE KEY")) {
            return f.write_str("[redacted PEM bundle]");
        }
        f.write_str(&self.to_pem_string())
    }
}

/// Linear-time scanner matching upstream `PEM::PEM_REGEX` without backtracking/ReDoS risk.
fn parse_pem_blocks(input: &str, stop_after_first: bool, limit: usize) -> Result<Vec<Pem>> {
    if input.len() > DEFAULT_MAX_PEM_LEN {
        return Err(PkiError::Pem(format!(
            "PEM input length {} exceeds limit {DEFAULT_MAX_PEM_LEN}",
            input.len()
        )));
    }
    const BEGIN_PREFIX: &str = "-----BEGIN ";
    const DASHES: &str = "-----";

    let bytes = input.as_bytes();
    let mut pos = 0usize;
    let mut out = Vec::new();

    while pos < bytes.len() {
        let Some(rel) = input[pos..].find(BEGIN_PREFIX) else {
            break;
        };
        let begin_start = pos + rel;
        // Must be at start of string or immediately preceded by \r or \n
        if begin_start > 0 && !matches!(bytes[begin_start - 1], b'\r' | b'\n') {
            pos = begin_start + BEGIN_PREFIX.len();
            continue;
        }
        let label_start = begin_start + BEGIN_PREFIX.len();
        let Some(dashes_rel) = input[label_start..].find(DASHES) else {
            break;
        };
        let label_end = label_start + dashes_rel;
        let label = &input[label_start..label_end];
        let after_header = label_end + DASHES.len();

        if !is_valid_pem_label(label) || !matches!(bytes.get(after_header), Some(b'\r' | b'\n')) {
            pos = label_start;
            continue;
        }

        let end_marker = format!("-----END {label}-----");
        // Scan payload characters (only base64 alphabet + \r \n \t space)
        let mut payload = after_header;
        let mut headers = Vec::new();
        let mut fields = input[after_header..].trim_start_matches(['\r', '\n']);
        let mut seen = std::collections::HashSet::new();
        while let Some(end) = fields.find(['\r', '\n']) {
            let line = &fields[..end];
            if line.is_empty() {
                if !headers.is_empty() {
                    payload = input.len() - fields.len();
                }
                break;
            }
            let Some((name, val)) = line.split_once(':') else {
                break;
            };
            if name.is_empty()
                || !name.as_bytes()[0].is_ascii_alphanumeric()
                || !name.bytes().all(|c| c.is_ascii_alphanumeric() || c == b'-')
                || !val.bytes().all(|c| c == 9 || (32..=126).contains(&c))
                || !seen.insert(name)
            {
                return Err(PkiError::Pem("invalid PEM header".into()));
            }
            headers.push((name.to_owned(), val.trim().to_owned()));
            fields = &fields[end + if fields[end..].starts_with("\r\n") { 2 } else { 1 }..];
        }
        if !headers.is_empty() && payload == after_header {
            return Err(PkiError::Pem("missing header separator".into()));
        }
        let mut scan = payload;
        while scan < bytes.len() {
            let b = bytes[scan];
            if b.is_ascii_alphanumeric() || matches!(b, b'+' | b'/' | b'=' | b'\r' | b'\n' | b'\t' | b' ') {
                scan += 1;
            } else {
                break;
            }
        }
        let payload_len = scan - after_header;
        if payload_len >= 3
            && scan > after_header
            && matches!(bytes[scan - 1], b'\r' | b'\n')
            && input[scan..].starts_with(&end_marker)
        {
            if out.len() >= limit {
                return Err(PkiError::Asn1Limit("PEM block limit exceeded".into()));
            }
            let raw_payload = &input[payload..scan];
            let cleaned: String = raw_payload.chars().filter(|c| !c.is_ascii_whitespace()).collect();
            if !cleaned.len().is_multiple_of(4) {
                return Err(PkiError::Pem(
                    "PEM base64 payload length is not a multiple of 4".into(),
                ));
            }
            let decoded = STANDARD
                .decode(cleaned.as_bytes())
                .map_err(|e| PkiError::Pem(format!("invalid PEM base64 payload: {e}")))?;
            let mut pem = Pem::new(label, decoded);
            pem.headers = headers;
            out.push(pem);
            pos = scan + end_marker.len();
            if stop_after_first {
                return Ok(out);
            }
        } else {
            pos = after_header;
        }
    }

    Ok(out)
}

fn is_valid_pem_label(label: &str) -> bool {
    let mut chars = label.bytes();
    let Some(first) = chars.next() else {
        return false;
    };
    if !first.is_ascii_alphanumeric() {
        return false;
    }
    chars.all(|b| b.is_ascii_alphanumeric() || b == b' ')
}
