//! Framework-free core for [`laravel-rust-pki`](https://oss.bowerbird.si/pki/): Rust port of
//! [`spomky-labs/pki-framework`](https://github.com/Spomky-Labs/pki-framework) 1.6.4.

#![forbid(unsafe_code)]
#![deny(missing_docs)]

pub mod asn1;
pub mod crypto;
pub mod error;
pub mod pem;
pub mod time;
pub mod x501;
pub mod x509;

pub use error::{PkiError, Result};
pub use time::UtcDateTime;

/// The version of this crate.
#[must_use]
pub fn version() -> &'static str {
    env!("CARGO_PKG_VERSION")
}
