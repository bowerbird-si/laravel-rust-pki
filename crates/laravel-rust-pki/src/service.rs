//! Application-scoped PKI service configured from [`crate::PkiConfig`].

use std::fs;

use laravel_rust_pki_core::asn1::{DecodeLimits, Element};
use laravel_rust_pki_core::crypto::{Crypto, RustCrypto};
use laravel_rust_pki_core::error::{PkiError, Result};
use laravel_rust_pki_core::pem::{Pem, PemBundle};
use laravel_rust_pki_core::time::UtcDateTime;
use laravel_rust_pki_core::x509::{
    AcValidationConfig, AcValidator, AttributeCertificate, Certificate, CertificateBundle, CertificationPath,
    CertificationRequest, PathValidationConfig, PathValidationResult,
};

use crate::config::{ConfigError, PkiConfig};

/// Configured PKI parsing and X.509 validation service bound into the Laravel container.
///
/// Enforces [`PkiConfig::decode_limits`] on every DER/PEM decode call and uses the configured
/// trust anchors and signature policy during RFC 5280 path validation.
///
/// ```
/// use laravel_rust_pki::{PkiConfig, PkiService};
/// use laravel_rust_pki::asn1::{Asn1Integer, Element};
///
/// let service = PkiService::new(PkiConfig::default())?;
/// let der = Element::Integer(Asn1Integer::from_i64(42)).to_der();
/// let decoded = service.decode_der(&der)?;
/// assert_eq!(decoded.as_integer()?.to_i64()?, 42);
/// # Ok::<(), Box<dyn std::error::Error>>(())
/// ```
#[derive(Debug, Clone)]
pub struct PkiService {
    config: PkiConfig,
    trust_anchors: CertificateBundle,
}

impl PkiService {
    /// Creates a new [`PkiService`] after validating `config` and loading any configured
    /// `PKI_TRUST_ANCHORS_PEM_PATH` bundle.
    ///
    /// # Errors
    ///
    /// Returns [`ConfigError`] if `config` is invalid, the trust-anchor PEM file cannot be read,
    /// or its certificates fail to parse under the configured [`DecodeLimits`].
    pub fn new(config: PkiConfig) -> std::result::Result<Self, ConfigError> {
        config.validate()?;
        let mut service = Self {
            config,
            trust_anchors: CertificateBundle::new(Vec::new()),
        };
        if let Some(ref path) = service.config.trust_anchors_pem_path {
            let pem_text = fs::read_to_string(path).map_err(|err| {
                ConfigError::new(format!(
                    "failed to read PKI_TRUST_ANCHORS_PEM_PATH '{path}': {err}"
                ))
            })?;
            let bundle = service
                .parse_bundle(&pem_text, service.config.max_trust_anchors)
                .map_err(|err| {
                    ConfigError::new(format!(
                        "failed to parse PKI_TRUST_ANCHORS_PEM_PATH '{path}': {err}"
                    ))
                })?;
            service.trust_anchors = bundle;
        }
        Ok(service)
    }

    /// Replaces the trusted root CA bundle on this service.
    #[must_use]
    pub fn with_trust_anchors(mut self, trust_anchors: CertificateBundle) -> Self {
        self.trust_anchors = trust_anchors;
        self
    }

    /// Returns the validated [`PkiConfig`].
    #[must_use]
    pub const fn config(&self) -> &PkiConfig {
        &self.config
    }

    /// Returns the [`DecodeLimits`] enforced by this service.
    #[must_use]
    pub const fn decode_limits(&self) -> DecodeLimits {
        self.config.decode_limits()
    }

    /// Returns the configured trust anchors.
    #[must_use]
    pub const fn trust_anchors(&self) -> &CertificateBundle {
        &self.trust_anchors
    }

    /// Returns a fresh [`PathValidationConfig`] built from this service's settings.
    #[must_use]
    pub fn path_validation_config(&self) -> PathValidationConfig {
        self.config.path_validation_config()
    }

    /// Decodes a single ASN.1 DER element strictly under the configured [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] on invalid or oversized DER.
    pub fn decode_der(&self, der: &[u8]) -> Result<Element> {
        Element::from_der_exact_with_limits(der, self.decode_limits())
    }

    /// Parses a single PEM block, checking decoded length against `max_der_len`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] or [`PkiError::Asn1Limit`] on invalid or oversized input.
    pub fn parse_pem(&self, pem_str: &str) -> Result<Pem> {
        self.check_pem_text_len(pem_str)?;
        let pem = Pem::from_str_pem(pem_str)?;
        self.check_der_len(pem.data().len())?;
        Ok(pem)
    }

    /// Parses a PEM bundle, checking each block's decoded length against `max_der_len`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`] or [`PkiError::Asn1Limit`] on invalid or oversized input.
    pub fn parse_pem_bundle(&self, pem_str: &str) -> Result<PemBundle> {
        let bundle = PemBundle::from_str_pem(pem_str)?;
        for pem in bundle.all() {
            self.check_der_len(pem.data().len())?;
        }
        Ok(bundle)
    }

    /// Decodes an X.509 [`Certificate`] from DER bytes under the configured [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if limits are exceeded or the certificate is malformed.
    pub fn parse_certificate_der(&self, der: &[u8]) -> Result<Certificate> {
        Element::from_der_exact_with_limits(der, self.decode_limits())?;
        Certificate::from_der(der)
    }

    /// Parses a single X.509 [`Certificate`] from PEM text under the configured [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if PEM decoding fails, limits are exceeded, or the certificate is
    /// malformed.
    pub fn parse_certificate_pem(&self, pem_str: &str) -> Result<Certificate> {
        let pem = self.parse_pem(pem_str)?;
        self.parse_certificate_der(pem.data())?;
        Certificate::from_pem(&pem)
    }

    /// Parses one or more X.509 certificates from a PEM bundle under the configured
    /// [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if PEM decoding fails, limits are exceeded, or any certificate is
    /// malformed.
    pub fn parse_certificate_bundle_pem(&self, pem_str: &str) -> Result<CertificateBundle> {
        self.parse_bundle(pem_str, self.config.max_certificates)
    }
    fn parse_bundle(&self, pem_str: &str, limit: usize) -> Result<CertificateBundle> {
        let bundle = PemBundle::from_str_pem_with_limit(pem_str, limit)?;
        let mut certs = Vec::with_capacity(bundle.len());
        for pem in bundle.all() {
            Element::from_der_exact_with_limits(pem.data(), self.decode_limits())?;
            certs.push(Certificate::from_pem(pem)?);
        }
        Ok(CertificateBundle::new(certs))
    }

    /// Parses a PKCS#10 [`CertificationRequest`] from PEM text under the configured
    /// [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if PEM decoding fails, limits are exceeded, or the CSR is malformed.
    pub fn parse_csr_pem(&self, pem_str: &str) -> Result<CertificationRequest> {
        let pem = self.parse_pem(pem_str)?;
        Element::from_der_exact_with_limits(pem.data(), self.decode_limits())?;
        CertificationRequest::from_pem(&pem)
    }

    /// Parses an RFC 5755 [`AttributeCertificate`] from PEM text under the configured
    /// [`DecodeLimits`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError`] if PEM decoding fails, limits are exceeded, or the attribute
    /// certificate is malformed.
    pub fn parse_attribute_certificate_pem(&self, pem_str: &str) -> Result<AttributeCertificate> {
        let pem = self.parse_pem(pem_str)?;
        Element::from_der_exact_with_limits(pem.data(), self.decode_limits())?;
        AttributeCertificate::from_pem(&pem)
    }

    /// Builds the shortest [`CertificationPath`] from this service's trust anchors to `target`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathBuilding`] if no trust anchors are configured or no path exists.
    pub fn build_path(
        &self,
        target: &Certificate,
        intermediates: Option<&CertificateBundle>,
    ) -> Result<CertificationPath> {
        self.check_bundle_sizes(intermediates)?;
        CertificationPath::to_target(target, &self.trust_anchors, intermediates)
    }
    fn check_bundle_sizes(&self, intermediates: Option<&CertificateBundle>) -> Result<()> {
        if self.trust_anchors.len() > self.config.max_trust_anchors {
            return Err(PkiError::PathBuilding("trust anchor limit exceeded".into()));
        }
        if intermediates.is_some_and(|b| b.len() >= self.config.max_certificates) {
            return Err(PkiError::PathBuilding("certificate limit exceeded".into()));
        }
        Ok(())
    }

    /// Validates `path` using this service's configured [`PathValidationConfig`] and the default
    /// [`RustCrypto`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathValidation`] if any RFC 5280 check fails.
    pub fn validate_path(
        &self,
        path: &CertificationPath,
        eval_time: Option<UtcDateTime>,
    ) -> Result<PathValidationResult> {
        self.validate_path_with_crypto(path, eval_time, &RustCrypto::new())
    }

    /// Validates `path` using this service's configured [`PathValidationConfig`] and a custom
    /// [`Crypto`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathValidation`] if any RFC 5280 check fails.
    pub fn validate_path_with_crypto(
        &self,
        path: &CertificationPath,
        eval_time: Option<UtcDateTime>,
        crypto: &dyn Crypto,
    ) -> Result<PathValidationResult> {
        let mut cfg = self.path_validation_config();
        if let Some(dt) = eval_time {
            cfg.date_time = Some(dt);
        }
        path.validate(&cfg, crypto)
    }

    /// Tries candidate paths to `target` shortest first and returns the first valid result
    /// under the configured policy.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathBuilding`] or [`PkiError::PathValidation`] on failure.
    pub fn validate_certificate(
        &self,
        target: &Certificate,
        intermediates: Option<&CertificateBundle>,
        eval_time: Option<UtcDateTime>,
    ) -> Result<PathValidationResult> {
        self.check_bundle_sizes(intermediates)?;
        let mut cfg = self.path_validation_config();
        cfg.date_time = eval_time.or(cfg.date_time);
        laravel_rust_pki_core::x509::CertificationPathBuilder::new(self.trust_anchors.clone())
            .validate_to_target(target, intermediates, &cfg, &RustCrypto::new())
    }

    /// Validates an RFC 5755 [`AttributeCertificate`] against `config` using [`RustCrypto`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::AcValidation`] if validation fails.
    pub fn validate_attribute_certificate<'a>(
        &self,
        ac: &'a AttributeCertificate,
        config: &AcValidationConfig,
    ) -> Result<&'a AttributeCertificate> {
        let effective = self.attribute_validation_config(config);
        AcValidator::validate_default(ac, &effective)
    }

    /// Applies service policy while retaining caller trust anchors and stricter limits.
    #[must_use]
    pub fn attribute_validation_config(&self, config: &AcValidationConfig) -> AcValidationConfig {
        let mut effective = config.clone();
        let policy = self.path_validation_config();
        let path = &mut effective.path_validation_config;
        path.minimum_rsa_key_size = path.minimum_rsa_key_size.max(policy.minimum_rsa_key_size);
        path.minimum_ec_key_size = path.minimum_ec_key_size.max(policy.minimum_ec_key_size);
        path.allowed_signature_algorithms
            .retain(|id| policy.allowed_signature_algorithms.contains(id));
        path.max_length = path.max_length.min(policy.max_length);
        effective
    }

    fn check_der_len(&self, len: usize) -> Result<()> {
        let max = self.config.max_der_len;
        if len > max {
            return Err(PkiError::Asn1Limit(format!(
                "DER length {len} exceeds limit {max}"
            )));
        }
        Ok(())
    }

    fn check_pem_text_len(&self, pem_str: &str) -> Result<()> {
        let max_text = self.config.max_der_len.saturating_mul(2).saturating_add(4096);
        if pem_str.len() > max_text {
            return Err(PkiError::Asn1Limit(format!(
                "PEM length {} exceeds limit {max_text}",
                pem_str.len()
            )));
        }
        Ok(())
    }
}
