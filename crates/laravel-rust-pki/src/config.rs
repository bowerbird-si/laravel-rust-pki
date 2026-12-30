//! Configuration section for `laravel-rust-pki`.

use laravel::config::{Env, Section};
use laravel_rust_pki_core::asn1::{
    DEFAULT_MAX_DER_LEN, DEFAULT_MAX_ELEMENTS, DEFAULT_MAX_NESTING_DEPTH, DecodeLimits,
};
use laravel_rust_pki_core::x509::PathValidationConfig;

/// Default maximum intermediate certification path length (`PKI_MAX_PATH_LENGTH`).
pub const DEFAULT_MAX_PATH_LENGTH: usize = 3;

/// Error returned when [`PkiConfig`] contains invalid settings or environment values.
#[derive(Debug, Clone, PartialEq, Eq, thiserror::Error)]
#[non_exhaustive]
#[error("{0}")]
pub struct ConfigError(String);

impl ConfigError {
    pub(crate) fn new(message: impl Into<String>) -> Self {
        Self(message.into())
    }
}

/// Typed Laravel configuration section controlling ASN.1 decode limits, certification-path
/// validation policy, and optional trust anchors.
///
/// ```
/// use laravel_rust_pki::PkiConfig;
///
/// let config = PkiConfig::default();
/// config.validate()?;
/// assert_eq!(config.max_nesting_depth, 64);
/// assert!(config.hardened_policy);
/// # Ok::<(), laravel_rust_pki::ConfigError>(())
/// ```
#[derive(Debug, Clone, PartialEq, Eq, Section)]
#[non_exhaustive]
pub struct PkiConfig {
    /// Maximum ASN.1 nesting depth (`PKI_MAX_NESTING_DEPTH`, default `64`).
    #[env(with = read_max_nesting_depth, default = DEFAULT_MAX_NESTING_DEPTH)]
    pub max_nesting_depth: usize,
    /// Maximum ASN.1 elements decoded in one parse call (`PKI_MAX_ELEMENTS`, default `65536`).
    #[env(with = read_max_elements, default = DEFAULT_MAX_ELEMENTS)]
    pub max_elements: usize,
    /// Maximum DER input size in bytes (`PKI_MAX_DER_LEN`, default `16777216` / 16 MiB).
    #[env(with = read_max_der_len, default = DEFAULT_MAX_DER_LEN)]
    pub max_der_len: usize,
    /// Maximum peer certificates per chain, including the target.
    #[env(with = read_max_certificates, default = 100)]
    pub max_certificates: usize,
    /// Maximum trust anchors loaded from the configured PEM file.
    #[env(with = read_max_trust_anchors, default = 4096)]
    pub max_trust_anchors: usize,
    /// Maximum intermediate path length during RFC 5280 validation (`PKI_MAX_PATH_LENGTH`,
    /// default `3`).
    #[env(with = read_max_path_length, default = DEFAULT_MAX_PATH_LENGTH)]
    pub max_path_length: usize,
    /// Whether to use the hardened signature/key-size policy by default (`PKI_HARDENED_POLICY`,
    /// default `true`: rejects SHA-1 and requires RSA >= 2048 bits and EC >= 224 bits).
    #[env("PKI_HARDENED_POLICY", default = true)]
    pub hardened_policy: bool,
    /// Optional explicit minimum RSA modulus size in bits (`PKI_MIN_RSA_KEY_SIZE`).
    /// When unset, uses `2048` if `hardened_policy` is `true` or `1024` otherwise.
    #[env(with = read_min_rsa_key_size)]
    pub minimum_rsa_key_size: Option<usize>,
    /// Optional explicit minimum EC curve group order in bits (`PKI_MIN_EC_KEY_SIZE`).
    /// When unset, uses `224` if `hardened_policy` is `true` or `160` otherwise.
    #[env(with = read_min_ec_key_size)]
    pub minimum_ec_key_size: Option<usize>,
    /// Optional filesystem path to a PEM bundle of trusted CA certificates
    /// (`PKI_TRUST_ANCHORS_PEM_PATH`).
    #[env(with = read_trust_anchors_pem_path)]
    pub trust_anchors_pem_path: Option<String>,
    #[env(with = read_env_error)]
    env_error: Option<ConfigError>,
}

impl PkiConfig {
    /// Validates all configured limits and policy settings.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if any environment variable override was malformed or any resource
    /// limit is zero.
    pub fn validate(&self) -> Result<(), ConfigError> {
        if let Some(ref err) = self.env_error {
            return Err(err.clone());
        }
        if self.max_nesting_depth < 1 {
            return Err(ConfigError::new("PKI_MAX_NESTING_DEPTH must be greater than 0."));
        }
        if self.max_trust_anchors == 0 {
            return Err(ConfigError::new("PKI_MAX_TRUST_ANCHORS must be positive."));
        }
        if self.max_certificates == 0 {
            return Err(ConfigError::new("PKI_MAX_CERTIFICATES must be positive."));
        }
        if self.max_elements < 1 {
            return Err(ConfigError::new("PKI_MAX_ELEMENTS must be greater than 0."));
        }
        if self.max_der_len < 1 {
            return Err(ConfigError::new("PKI_MAX_DER_LEN must be greater than 0."));
        }
        Ok(())
    }

    /// Converts the configured bounds into a core [`DecodeLimits`].
    #[must_use]
    pub const fn decode_limits(&self) -> DecodeLimits {
        DecodeLimits::new()
            .with_max_nesting_depth(self.max_nesting_depth)
            .with_max_elements(self.max_elements)
            .with_max_der_len(self.max_der_len)
    }

    /// Builds a [`PathValidationConfig`] reflecting this section's policy and path length settings.
    #[must_use]
    pub fn path_validation_config(&self) -> PathValidationConfig {
        let mut cfg = if self.hardened_policy {
            PathValidationConfig::hardened()
        } else {
            PathValidationConfig::default_config()
        };
        cfg.max_length = self.max_path_length;
        if let Some(rsa_bits) = self.minimum_rsa_key_size {
            cfg.minimum_rsa_key_size = rsa_bits;
        }
        if let Some(ec_bits) = self.minimum_ec_key_size {
            cfg.minimum_ec_key_size = ec_bits;
        }
        cfg
    }
}

fn read_max_nesting_depth(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MAX_NESTING_DEPTH")
}

fn read_max_elements(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MAX_ELEMENTS")
}

fn read_max_der_len(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MAX_DER_LEN")
}

fn read_max_trust_anchors(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MAX_TRUST_ANCHORS")
}
fn read_max_certificates(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MAX_CERTIFICATES")
}
fn read_max_path_length(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MAX_PATH_LENGTH")
}

fn read_min_rsa_key_size(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MIN_RSA_KEY_SIZE")
}

fn read_min_ec_key_size(env: &Env) -> Option<usize> {
    env.get::<usize>("PKI_MIN_EC_KEY_SIZE")
}

fn read_trust_anchors_pem_path(env: &Env) -> Option<String> {
    env.get::<String>("PKI_TRUST_ANCHORS_PEM_PATH")
        .filter(|value| !value.trim().is_empty())
}

fn read_env_error(env: &Env) -> Option<ConfigError> {
    for key in [
        "PKI_MAX_NESTING_DEPTH",
        "PKI_MAX_ELEMENTS",
        "PKI_MAX_DER_LEN",
        "PKI_MAX_CERTIFICATES",
        "PKI_MAX_TRUST_ANCHORS",
        "PKI_MAX_PATH_LENGTH",
        "PKI_MIN_RSA_KEY_SIZE",
        "PKI_MIN_EC_KEY_SIZE",
    ] {
        if let Some(raw) = env.get::<String>(key)
            && !raw.is_empty()
            && raw.parse::<usize>().is_err()
        {
            return Some(ConfigError::new(format!("{key} must be a non-negative integer.")));
        }
    }
    None
}
