//! Rust port of [`spomky-labs/pki-framework`](https://github.com/Spomky-Labs/pki-framework) 1.6.4
//! for [Laravel for Rust](https://github.com/laravel/rust-framework): ASN.1 DER encoding and
//! decoding, PEM bundles, cryptographic keys and signatures, X.501 distinguished names, X.509
//! certificates, extensions, PKCS#10 CSRs, RFC 5755 attribute certificates, and RFC 5280
//! certification-path validation. Community package, not affiliated with Laravel.
//!
//! # Quick start
//!
//! Register [`PkiServiceProvider`] on your Laravel application to load `PKI_*` configuration and
//! bind [`PkiService`] in the container:
//!
//! ```
//! use laravel::Application;
//! use laravel_rust_pki::PkiServiceProvider;
//!
//! let _app = Application::configure()
//!     .with_providers(|providers| {
//!         providers.add(PkiServiceProvider::new());
//!     })
//!     .create();
//! ```
//!
//! For framework-free usage without Laravel, depend on `laravel-rust-pki-core` directly or use
//! the re-exported [`asn1`], [`pem`], [`crypto`], [`x501`], and [`x509`] modules from this crate.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

mod config;
mod provider;
mod service;

pub use config::{ConfigError, DEFAULT_MAX_PATH_LENGTH, PkiConfig};
pub use provider::PkiServiceProvider;
pub use service::PkiService;

pub use laravel_rust_pki_core::{PkiError, Result, UtcDateTime, asn1, crypto, error, pem, time, x501, x509};

/// The version of this crate.
///
/// ```
/// assert!(!laravel_rust_pki::version().is_empty());
/// ```
#[must_use]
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
