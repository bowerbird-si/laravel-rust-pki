//! Rust port of spomky-labs/pki-framework: ASN.1 DER, PEM, X.509 certificates, CSRs, attribute certificates, and certification-path validation.
//!
//! Upstream: <https://github.com/Spomky-Labs/pki-framework>
//!
//! ```
//! assert_eq!(laravel_rust_pki::version(), env!("CARGO_PKG_VERSION"));
//! ```
#![forbid(unsafe_code)]
#![deny(missing_docs)]

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_pki::version().is_empty());
/// ```
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}

#[cfg(test)]
mod tests {
    #[test]
    fn version_is_set() {
        assert_eq!(super::version(), env!("CARGO_PKG_VERSION"));
    }
}
