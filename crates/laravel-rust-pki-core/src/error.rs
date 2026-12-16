//! Error types for `laravel-rust-pki-core`.

use thiserror::Error;

/// Unified error type returned by PKI encoding, decoding, cryptographic, and validation APIs.
///
/// PHP equivalents: `ASN1\Exception\DecodeException`, `X501\StringPrep\Exception\StringPreparationException`,
/// `X509\CertificationPath\Exception\PathBuildingException`,
/// `X509\CertificationPath\Exception\PathValidationException`, and
/// `X509\AttributeCertificate\Validation\Exception\ACValidationException`.
#[derive(Debug, Clone, PartialEq, Eq, Error)]
#[non_exhaustive]
pub enum PkiError {
    /// ASN.1 DER decoding failure (malformed tag, non-minimal encoding, indefinite length,
    /// truncated input, or structural mismatch).
    #[error("ASN.1 decode error: {0}")]
    Asn1Decode(String),

    /// ASN.1 DER encoding failure (invalid value, length overflow, or missing required fields).
    #[error("ASN.1 encode error: {0}")]
    Asn1Encode(String),

    /// An ASN.1 resource limit (maximum input size, nesting depth, element count, or base-128 length)
    /// was exceeded.
    #[error("ASN.1 limit exceeded: {0}")]
    Asn1Limit(String),

    /// PEM parsing or encoding failure (missing boundaries, mismatched labels, or invalid Base64).
    #[error("PEM error: {0}")]
    Pem(String),

    /// Cryptographic algorithm, key, signature, or cipher error.
    #[error("crypto error: {0}")]
    Crypto(String),

    /// X.501 Distinguished Name parsing or StringPrep (RFC 4518) failure.
    #[error("X.501 error: {0}")]
    X501(String),

    /// X.509 certificate, extension, CSR, or attribute certificate error.
    #[error("X.509 error: {0}")]
    X509(String),

    /// Certification path building failure (no path to trust anchor or builder limit exceeded).
    #[error("path building error: {0}")]
    PathBuilding(String),

    /// Certification path validation failure (RFC 5280 §6.1).
    #[error("path validation error: {0}")]
    PathValidation(String),

    /// Attribute certificate validation failure (RFC 5755 §5).
    #[error("attribute certificate validation error: {0}")]
    AcValidation(String),
}

/// Convenience result alias using [`PkiError`].
pub type Result<T> = std::result::Result<T, PkiError>;
