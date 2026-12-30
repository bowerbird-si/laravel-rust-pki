//! X.509 certificates, TBS certificates, validity periods, bundles, and chains.
//!
//! PHP equivalents: `SpomkyLabs\Pki\X509\Certificate\*` and `Feature\SignedDER`.

use rand::RngExt;
use subtle::ConstantTimeEq;

use crate::asn1::{
    Asn1Integer, BitString, Element, TaggedElement, assert_tagged_fields, assert_unique_tagged_elements,
    explode_der, tag,
};
use crate::crypto::{AlgorithmIdentifier, Crypto, OneAsymmetricKey, PublicKeyInfo, RustCrypto, Signature};
use crate::error::{PkiError, Result};
use crate::pem::{Pem, PemBundle, pem_type};
use crate::time::UtcDateTime;
use crate::x501::Name;
use crate::x509::csr::CertificationRequest;
use crate::x509::extension::{Extension, ExtensionValue, Extensions, decode_serial_number, ext_oid};

/// Default random serial number byte length (20 octets = 159 bits after clearing MSB sign bit).
pub const DEFAULT_RANDOM_SERIAL_SIZE: usize = 20;

/// Extension OIDs that `TBSCertificate::from_csr` never copies from a CSR (`FORBIDDEN_CSR_EXTENSIONS`).
pub const FORBIDDEN_CSR_EXTENSIONS: &[&str] = &[
    ext_oid::BASIC_CONSTRAINTS,
    ext_oid::KEY_USAGE,
    ext_oid::EXT_KEY_USAGE,
    ext_oid::NAME_CONSTRAINTS,
    ext_oid::POLICY_CONSTRAINTS,
    ext_oid::POLICY_MAPPINGS,
    ext_oid::INHIBIT_ANY_POLICY,
    ext_oid::CERTIFICATE_POLICIES,
    ext_oid::AUTHORITY_KEY_IDENTIFIER,
    ext_oid::SUBJECT_KEY_IDENTIFIER,
    ext_oid::CRL_DISTRIBUTION_POINTS,
    ext_oid::AUTHORITY_INFO_ACCESS,
];

/// Shared `SignedDER` outer structure decoder (`X509\Feature\SignedDER` in PHP).
///
/// Rejects trailing bytes, indefinite lengths, non-3-element outer sequences, and signature bit
/// strings with non-zero unused bits. Returns `(tbs_raw_der, algo_raw_der, algo, signature)`.
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on malformed signed DER.
pub(crate) fn decode_signed_der<'a>(
    data: &'a [u8],
    what: &str,
) -> Result<(&'a [u8], &'a [u8], AlgorithmIdentifier, Signature)> {
    let parts = explode_der(data)?;
    if parts.len() != 3 {
        return Err(PkiError::Asn1Decode(format!(
            "{what} must have 3 elements, got {}",
            parts.len()
        )));
    }
    let algo_el = Element::from_der_exact(parts[1])?;
    let algo = AlgorithmIdentifier::from_asn1(&algo_el)?;
    if !algo.is_signature_algorithm() {
        return Err(PkiError::X509(format!(
            "{what} signatureAlgorithm {} is not a signature algorithm",
            algo.oid()
        )));
    }
    let sig_el = Element::from_der_exact(parts[2])?;
    let sig_bs = sig_el.as_bit_string()?;
    if sig_bs.unused_bits() != 0 {
        return Err(PkiError::Asn1Decode(format!(
            "{what} signature BIT STRING must have 0 unused bits, got {}",
            sig_bs.unused_bits()
        )));
    }
    let sig = Signature::from_signature_data(sig_bs.bytes(), &algo)?;
    Ok((parts[0], parts[1], algo, sig))
}

/// X.509 `Time ::= CHOICE { utcTime UTCTime, generalTime GeneralizedTime }` (`X509\Certificate\Time`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct X509Time {
    dt: UtcDateTime,
    generalized: bool,
}

impl X509Time {
    /// Creates an `X509Time`, choosing `GeneralizedTime` for years `>= 2050` and `UTCTime`
    /// otherwise (matching PHP's `Time::determineType`).
    #[must_use]
    pub const fn new(dt: UtcDateTime) -> Self {
        Self {
            dt,
            generalized: dt.year() >= 2050,
        }
    }

    /// Creates an `X509Time` with an explicit tag choice.
    #[must_use]
    pub const fn with_tag(dt: UtcDateTime, generalized: bool) -> Self {
        Self { dt, generalized }
    }

    /// Decodes `Time` from an ASN.1 `UTCTime` or `GeneralizedTime`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if neither `UTCTime` nor `GeneralizedTime`.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        match el {
            Element::UtcTime(dt) => Ok(Self {
                dt: *dt,
                generalized: false,
            }),
            Element::GeneralizedTime(dt) => Ok(Self {
                dt: *dt,
                generalized: true,
            }),
            _ => Err(PkiError::Asn1Decode("expected UTCTime or GeneralizedTime".into())),
        }
    }

    /// Returns the underlying [`UtcDateTime`].
    #[must_use]
    pub const fn date_time(&self) -> UtcDateTime {
        self.dt
    }

    /// Encodes as `UTCTime` or `GeneralizedTime` (truncating subseconds per RFC 5280 §4.1.2.5.2).
    #[must_use]
    pub fn to_asn1(&self) -> Element {
        let dt = self.dt.without_subseconds();
        if self.generalized {
            Element::GeneralizedTime(dt)
        } else {
            Element::UtcTime(dt)
        }
    }
}

/// X.509 `Validity ::= SEQUENCE { notBefore Time, notAfter Time }` (`X509\Certificate\Validity`).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct Validity {
    not_before: X509Time,
    not_after: X509Time,
}

impl Validity {
    /// Creates a `Validity` period from two [`UtcDateTime`] bounds.
    #[must_use]
    pub const fn new(not_before: UtcDateTime, not_after: UtcDateTime) -> Self {
        Self {
            not_before: X509Time::new(not_before),
            not_after: X509Time::new(not_after),
        }
    }

    /// Decodes `Validity` from an ASN.1 `Sequence` (requiring exactly 2 elements).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if length != 2 or timestamps are invalid.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(format!(
                "Validity must have 2 elements, got {}",
                seq.len()
            )));
        }
        Ok(Self {
            not_before: X509Time::from_asn1(&seq[0])?,
            not_after: X509Time::from_asn1(&seq[1])?,
        })
    }

    /// Returns `notBefore`.
    #[must_use]
    pub const fn not_before(&self) -> UtcDateTime {
        self.not_before.date_time()
    }

    /// Returns `notAfter`.
    #[must_use]
    pub const fn not_after(&self) -> UtcDateTime {
        self.not_after.date_time()
    }

    /// Encodes as an ASN.1 `Sequence`.
    #[must_use]
    pub fn to_asn1(&self) -> Element {
        Element::Sequence(vec![self.not_before.to_asn1(), self.not_after.to_asn1()])
    }
}

/// X.509 `TBSCertificate` (`X509\Certificate\TBSCertificate` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct TbsCertificate {
    version: Option<u8>,
    serial_number: Option<Asn1Integer>,
    signature: Option<AlgorithmIdentifier>,
    issuer: Name,
    validity: Validity,
    subject: Name,
    subject_public_key_info: PublicKeyInfo,
    issuer_unique_id: Option<BitString>,
    subject_unique_id: Option<BitString>,
    extensions: Extensions,
}

impl TbsCertificate {
    /// X.509 v1 (`0`).
    pub const VERSION_1: u8 = 0;
    /// X.509 v2 (`1`).
    pub const VERSION_2: u8 = 1;
    /// X.509 v3 (`2`).
    pub const VERSION_3: u8 = 2;

    /// Creates a new `TBSCertificate` (`TBSCertificate::create` in PHP).
    #[must_use]
    pub fn new(
        subject: Name,
        subject_public_key_info: PublicKeyInfo,
        issuer: Name,
        validity: Validity,
    ) -> Self {
        Self {
            version: None,
            serial_number: None,
            signature: None,
            issuer,
            validity,
            subject,
            subject_public_key_info,
            issuer_unique_id: None,
            subject_unique_id: None,
            extensions: Extensions::default(),
        }
    }

    /// Builds a `TBSCertificate` from a [`CertificationRequest`] (`TBSCertificate::fromCSR`).
    ///
    /// **Does NOT verify the CSR signature.** Call [`CertificationRequest::verify`] first.
    ///
    /// - Only explicitly listed extensions are copied. `None` and an empty list copy none.
    /// - Passing any OID from [`FORBIDDEN_CSR_EXTENSIONS`] in `allowed_extension_oids` returns an
    ///   error.
    /// - Any unknown critical extension in the CSR is never copied, even if allowlisted.
    /// - Always appends a non-critical `SubjectKeyIdentifier` derived from the CSR public key.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if `allowed_extension_oids` contains a forbidden OID.
    pub fn from_csr(csr: &CertificationRequest, allowed_extension_oids: Option<&[&str]>) -> Result<Self> {
        if let Some(allowed) = allowed_extension_oids {
            for &oid in allowed {
                if FORBIDDEN_CSR_EXTENSIONS.contains(&oid) {
                    return Err(PkiError::X509(format!(
                        "extension {oid} is forbidden when building a certificate from a CSR"
                    )));
                }
            }
        }
        let info = csr.certification_request_info();
        let requested = info.extension_request()?;
        let mut copied = Vec::new();
        if let Some(allowed) = allowed_extension_oids
            && !allowed.is_empty()
            && let Some(req_exts) = requested
        {
            for ext in req_exts.all() {
                if FORBIDDEN_CSR_EXTENSIONS.contains(&ext.oid()) {
                    continue;
                }
                if !allowed.contains(&ext.oid()) {
                    continue;
                }
                if ext.is_critical() && ext.is_unknown() {
                    continue;
                }
                copied.push(ext.clone());
            }
        }
        let ski = Extension::subject_key_identifier(
            false,
            info.subject_public_key_info().key_identifier().to_vec(),
        );
        copied.push(ski);

        let now = UtcDateTime::now().without_subseconds();
        let mut tbs = Self::new(
            info.subject().clone(),
            info.subject_public_key_info().clone(),
            Name::empty(),
            Validity::new(now, now),
        );
        tbs.extensions = Extensions::new(copied);
        Ok(tbs)
    }

    /// Sets the explicit X.509 version (`0`, `1`, or `2`).
    #[must_use]
    pub fn with_version(mut self, version: u8) -> Self {
        self.version = Some(version);
        self
    }

    /// Sets the certificate serial number.
    #[must_use]
    pub fn with_serial_number(mut self, serial: Asn1Integer) -> Self {
        self.serial_number = Some(serial);
        self
    }

    /// Sets the issuer from an issuer [`Certificate`] and adds a non-critical
    /// `AuthorityKeyIdentifier` (`TBSCertificate::withIssuerCertificate`).
    #[must_use]
    pub fn with_issuer_certificate(mut self, issuer_cert: &Certificate) -> Self {
        self.issuer = issuer_cert.tbs_certificate().subject().clone();
        let aki = Extension::authority_key_identifier(
            false,
            issuer_cert
                .tbs_certificate()
                .subject_public_key_info()
                .key_identifier()
                .to_vec(),
        );
        self.extensions = self.extensions.with_additional([aki]);
        self
    }

    /// Sets the validity period.
    #[must_use]
    pub fn with_validity(mut self, validity: Validity) -> Self {
        self.validity = validity;
        self
    }

    /// Replaces the certificate extensions.
    #[must_use]
    pub fn with_extensions(mut self, extensions: Extensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Adds additional extensions (overwriting matching OIDs).
    #[must_use]
    pub fn with_additional_extensions(mut self, extra: impl IntoIterator<Item = Extension>) -> Self {
        self.extensions = self.extensions.with_additional(extra);
        self
    }

    /// Decodes `TBSCertificate` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on invalid fields or tag ordering.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        assert_unique_tagged_elements(seq, "TBSCertificate")?;
        let mut idx = 0usize;
        let version = if let Some(first) = seq.first()
            && let Ok(t) = first.expect_context_tagged(Some(0))
        {
            let v = t.as_explicit()?.as_integer()?.to_i64()?;
            if !(0..=2).contains(&v) {
                return Err(PkiError::X509(format!("invalid TBSCertificate version {v}")));
            }
            idx += 1;
            v as u8
        } else {
            Self::VERSION_1
        };

        if seq.len() < idx + 6 {
            return Err(PkiError::Asn1Decode(
                "TBSCertificate missing required fields".into(),
            ));
        }
        let serial_number = decode_serial_number(&seq[idx])?;
        let signature = AlgorithmIdentifier::from_asn1(&seq[idx + 1])?;
        if !signature.is_signature_algorithm() {
            return Err(PkiError::X509(format!(
                "TBSCertificate signature {} is not a signature algorithm",
                signature.oid()
            )));
        }
        let issuer = Name::from_asn1(&seq[idx + 2])?;
        let validity = Validity::from_asn1(&seq[idx + 3])?;
        let subject = Name::from_asn1(&seq[idx + 4])?;
        let subject_public_key_info = PublicKeyInfo::from_asn1(&seq[idx + 5])?;
        idx += 6;

        assert_tagged_fields(seq, "TBSCertificate", idx, &[1, 2, 3])?;
        let mut issuer_unique_id = None;
        let mut subject_unique_id = None;
        let mut extensions = Extensions::default();
        for item in &seq[idx..] {
            let t = item.expect_context_tagged(None)?;
            match t.tag {
                1 => {
                    issuer_unique_id = Some(t.as_implicit(tag::BIT_STRING)?.as_bit_string()?.clone());
                }
                2 => {
                    subject_unique_id = Some(t.as_implicit(tag::BIT_STRING)?.as_bit_string()?.clone());
                }
                3 => {
                    extensions = Extensions::from_asn1(&t.as_explicit()?)?;
                }
                _ => {}
            }
        }
        Ok(Self {
            version: Some(version),
            serial_number: Some(serial_number),
            signature: Some(signature),
            issuer,
            validity,
            subject,
            subject_public_key_info,
            issuer_unique_id,
            subject_unique_id,
            extensions,
        })
    }

    /// Returns the X.509 version (`0` = v1, `1` = v2, `2` = v3).
    #[must_use]
    pub fn version(&self) -> u8 {
        self.version.unwrap_or_else(|| self.determine_version())
    }

    /// Returns the serial number if set.
    #[must_use]
    pub const fn serial_number(&self) -> Option<&Asn1Integer> {
        self.serial_number.as_ref()
    }

    /// Returns the inner signature algorithm identifier if set.
    #[must_use]
    pub const fn signature(&self) -> Option<&AlgorithmIdentifier> {
        self.signature.as_ref()
    }

    /// Returns the issuer DN.
    #[must_use]
    pub const fn issuer(&self) -> &Name {
        &self.issuer
    }

    /// Returns the validity period.
    #[must_use]
    pub const fn validity(&self) -> &Validity {
        &self.validity
    }

    /// Returns the subject DN.
    #[must_use]
    pub const fn subject(&self) -> &Name {
        &self.subject
    }

    /// Returns the subject `PublicKeyInfo`.
    #[must_use]
    pub const fn subject_public_key_info(&self) -> &PublicKeyInfo {
        &self.subject_public_key_info
    }

    /// Returns the optional `issuerUniqueID`.
    #[must_use]
    pub const fn issuer_unique_id(&self) -> Option<&BitString> {
        self.issuer_unique_id.as_ref()
    }

    /// Returns the optional `subjectUniqueID`.
    #[must_use]
    pub const fn subject_unique_id(&self) -> Option<&BitString> {
        self.subject_unique_id.as_ref()
    }

    /// Returns the certificate extensions.
    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    fn determine_version(&self) -> u8 {
        if !self.extensions.is_empty() {
            Self::VERSION_3
        } else if self.issuer_unique_id.is_some() || self.subject_unique_id.is_some() {
            Self::VERSION_2
        } else {
            Self::VERSION_1
        }
    }

    /// Encodes as an ASN.1 `Sequence` (`TBSCertificate::toASN1`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Encode`] if version, serial, or signature
    /// algorithm is unset.
    pub fn to_asn1(&self) -> Result<Element> {
        let version = self
            .version
            .ok_or_else(|| PkiError::X509("TBSCertificate version not set".into()))?;
        let serial = self
            .serial_number
            .as_ref()
            .ok_or_else(|| PkiError::X509("TBSCertificate serial number not set".into()))?;
        let sig = self
            .signature
            .as_ref()
            .ok_or_else(|| PkiError::X509("TBSCertificate signature algorithm not set".into()))?;

        let mut items = Vec::with_capacity(10);
        if version != Self::VERSION_1 {
            let v_el = Element::Integer(Asn1Integer::from_i64(i64::from(version)));
            items.push(Element::Tagged(TaggedElement::explicit_context(0, &v_el)));
        }
        items.push(Element::Integer(serial.clone()));
        items.push(sig.to_asn1()?);
        items.push(self.issuer.to_asn1()?);
        items.push(self.validity.to_asn1());
        items.push(self.subject.to_asn1()?);
        items.push(self.subject_public_key_info.to_asn1()?);
        if let Some(ref iuid) = self.issuer_unique_id {
            let bs = Element::BitString(iuid.clone());
            items.push(Element::Tagged(TaggedElement::implicit_context(1, &bs)));
        }
        if let Some(ref suid) = self.subject_unique_id {
            let bs = Element::BitString(suid.clone());
            items.push(Element::Tagged(TaggedElement::implicit_context(2, &bs)));
        }
        if !self.extensions.is_empty() {
            let ext_el = self.extensions.to_asn1()?;
            items.push(Element::Tagged(TaggedElement::explicit_context(3, &ext_el)));
        }
        Ok(Element::Sequence(items))
    }

    /// Signs this `TBSCertificate` using `algo`, `issuer_key`, and `crypto` (`TBSCertificate::sign`).
    ///
    /// Auto-determines `version` if unset and generates a positive 20-byte CSPRNG serial if unset.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::X509`] if encoding or signing fails.
    pub fn sign(
        &self,
        algo: &AlgorithmIdentifier,
        issuer_key: &OneAsymmetricKey,
        crypto: &dyn Crypto,
    ) -> Result<Certificate> {
        let mut tbs = self.clone();
        if tbs.version.is_none() {
            tbs.version = Some(tbs.determine_version());
        }
        if tbs.serial_number.is_none() {
            tbs.serial_number = Some(generate_random_serial(DEFAULT_RANDOM_SERIAL_SIZE));
        }
        tbs.signature = Some(algo.clone());

        let tbs_der = tbs.to_asn1()?.to_der();
        let sig = crypto.sign(&tbs_der, issuer_key, algo)?;
        let cert_der = Element::Sequence(vec![
            Element::DerData(tbs_der.clone()),
            algo.to_asn1()?,
            Element::BitString(sig.bit_string()),
        ])
        .to_der();

        Ok(Certificate {
            tbs,
            signature_algorithm: algo.clone(),
            signature: sig,
            raw_tbs_der: Some(tbs_der),
            raw_der: Some(cert_der),
        })
    }

    /// Signs using the default [`RustCrypto`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::X509`] on failure.
    pub fn sign_default(
        &self,
        algo: &AlgorithmIdentifier,
        issuer_key: &OneAsymmetricKey,
    ) -> Result<Certificate> {
        self.sign(algo, issuer_key, &RustCrypto::new())
    }
}

/// Generates a positive CSPRNG serial number of `size` octets (clearing MSB `0x7F`, falling back
/// to `1` if all zero).
pub(crate) fn generate_random_serial(size: usize) -> Asn1Integer {
    let mut bytes = vec![0u8; size.max(1)];
    let mut rng = rand::rng();
    rng.fill(&mut bytes[..]);
    bytes[0] &= 0x7F;
    if bytes.iter().all(|&b| b == 0) {
        Asn1Integer::from_i64(1)
    } else {
        Asn1Integer::from_unsigned_bytes_be(&bytes)
    }
}

/// X.509 public key certificate (`X509\Certificate\Certificate` in PHP).
#[derive(Debug, Clone)]
pub struct Certificate {
    tbs: TbsCertificate,
    signature_algorithm: AlgorithmIdentifier,
    signature: Signature,
    raw_tbs_der: Option<Vec<u8>>,
    raw_der: Option<Vec<u8>>,
}

impl Certificate {
    /// Decodes a DER X.509 certificate, preserving raw DER & TBS bytes and verifying that the
    /// outer `signatureAlgorithm` DER matches `tbsCertificate.signature` byte-for-byte.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on invalid DER, trailing bytes, or
    /// algorithm mismatch.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        let (tbs_raw, algo_raw, algo, sig) = decode_signed_der(data, "Certificate")?;
        let tbs_parts = explode_der(tbs_raw)?;
        let tbs_el = Element::from_der_exact(tbs_raw)?;
        let tbs = TbsCertificate::from_asn1(&tbs_el)?;

        let inner_algo_idx = if tbs_el
            .as_sequence()?
            .first()
            .and_then(|e| e.expect_context_tagged(Some(0)).ok())
            .is_some()
        {
            2
        } else {
            1
        };
        let inner_algo_raw = tbs_parts
            .get(inner_algo_idx)
            .copied()
            .ok_or_else(|| PkiError::Asn1Decode("TBSCertificate missing signature algorithm field".into()))?;
        if algo_raw != inner_algo_raw {
            return Err(PkiError::X509(
                "Certificate outer signatureAlgorithm does not match TBSCertificate signature DER".into(),
            ));
        }

        Ok(Self {
            tbs,
            signature_algorithm: algo,
            signature: sig,
            raw_tbs_der: Some(tbs_raw.to_vec()),
            raw_der: Some(data.to_vec()),
        })
    }

    /// Decodes a `CERTIFICATE` PEM block (`Certificate::fromPEM`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Decode`] if PEM label != `CERTIFICATE` or DER
    /// is invalid.
    pub fn from_pem(pem: &Pem) -> Result<Self> {
        if pem.pem_type() != pem_type::CERTIFICATE {
            return Err(PkiError::X509(format!(
                "expected PEM type CERTIFICATE, got {}",
                pem.pem_type()
            )));
        }
        Self::from_der(pem.data())
    }

    /// Parses a PEM string into a [`Certificate`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`], [`PkiError::X509`], or [`PkiError::Asn1Decode`] on failure.
    pub fn from_pem_str(pem_str: &str) -> Result<Self> {
        Self::from_pem(&Pem::from_str_pem(pem_str)?)
    }

    /// Returns the `TBSCertificate`.
    #[must_use]
    pub const fn tbs_certificate(&self) -> &TbsCertificate {
        &self.tbs
    }

    /// Returns the outer signature algorithm identifier.
    #[must_use]
    pub const fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// Returns the parsed signature value.
    #[must_use]
    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Returns the DER bytes (verbatim if decoded from DER; `Certificate::toDER`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] if encoding fails.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        if let Some(ref raw) = self.raw_der {
            return Ok(raw.clone());
        }
        let tbs_der = match &self.raw_tbs_der {
            Some(b) => b.clone(),
            None => self.tbs.to_asn1()?.to_der(),
        };
        Ok(Element::Sequence(vec![
            Element::DerData(tbs_der),
            self.signature_algorithm.to_asn1()?,
            Element::BitString(self.signature.bit_string()),
        ])
        .to_der())
    }

    /// Encodes as a `CERTIFICATE` [`Pem`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_pem(&self) -> Result<Pem> {
        Ok(Pem::new(pem_type::CERTIFICATE, self.to_der()?))
    }

    /// Constant-time DER octet equality (`Certificate::equals` in PHP).
    #[must_use]
    pub fn der_equals(&self, other: &Self) -> bool {
        match (self.to_der(), other.to_der()) {
            (Ok(a), Ok(b)) => a.len() == b.len() && bool::from(a.ct_eq(&b)),
            _ => false,
        }
    }

    /// Returns `true` if subject DN equals issuer DN (`Certificate::isSelfIssued`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails (fail-closed).
    pub fn is_self_issued(&self) -> Result<bool> {
        self.tbs.subject().rfc5280_equals(self.tbs.issuer())
    }

    /// Looser subject-identity check matching serial, computed SPKI key ID, and subject DN
    /// (`Certificate::hasEqualSubjectIdentity`). Not a full identity check.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn has_equal_subject_identity(&self, other: &Self) -> Result<bool> {
        let same_serial = self.tbs.serial_number() == other.tbs.serial_number();
        let same_kid = self.tbs.subject_public_key_info().key_identifier()
            == other.tbs.subject_public_key_info().key_identifier();
        Ok(same_serial && same_kid && self.tbs.subject().rfc5280_equals(other.tbs.subject())?)
    }

    /// Verifies the certificate signature over the original raw `TBSCertificate` DER bytes
    /// (`Certificate::verify` in PHP; fail-closed bool predicate).
    #[must_use]
    pub fn verify(&self, issuer_public_key: &PublicKeyInfo, crypto: &dyn Crypto) -> bool {
        let tbs_der = match &self.raw_tbs_der {
            Some(b) => b.clone(),
            None => match self.tbs.to_asn1() {
                Ok(el) => el.to_der(),
                Err(_) => return false,
            },
        };
        crypto
            .verify(
                &tbs_der,
                &self.signature,
                issuer_public_key,
                &self.signature_algorithm,
            )
            .unwrap_or(false)
    }

    /// Verifies the certificate signature using the default [`RustCrypto`] backend.
    #[must_use]
    pub fn verify_default(&self, issuer_public_key: &PublicKeyInfo) -> bool {
        self.verify(issuer_public_key, &RustCrypto::new())
    }
}

impl PartialEq for Certificate {
    fn eq(&self, other: &Self) -> bool {
        self.der_equals(other)
    }
}

impl Eq for Certificate {}

/// Collection of certificates indexed by computed SPKI key ID and declared SKI extension
/// (`X509\Certificate\CertificateBundle` in PHP).
#[derive(Debug, Clone, Default)]
pub struct CertificateBundle {
    certs: Vec<Certificate>,
}

impl CertificateBundle {
    /// Creates a bundle from certificates.
    #[must_use]
    pub const fn new(certs: Vec<Certificate>) -> Self {
        Self { certs }
    }

    /// Parses all `CERTIFICATE` blocks from a PEM bundle string.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`], [`PkiError::X509`], or [`PkiError::Asn1Decode`] on failure.
    pub fn from_pem_str(pem_str: &str) -> Result<Self> {
        let bundle = PemBundle::from_str_pem(pem_str)?;
        let mut certs = Vec::with_capacity(bundle.len());
        for pem in bundle.all() {
            certs.push(Certificate::from_pem(pem)?);
        }
        Ok(Self { certs })
    }

    /// Returns all certificates in the bundle.
    #[must_use]
    pub fn all(&self) -> &[Certificate] {
        &self.certs
    }

    /// Returns the number of certificates.
    #[must_use]
    pub fn len(&self) -> usize {
        self.certs.len()
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.certs.is_empty()
    }

    /// Returns `true` if the bundle contains a byte-identical certificate (`CertificateBundle::contains`).
    #[must_use]
    pub fn contains(&self, target: &Certificate) -> bool {
        let target_kid = target
            .tbs_certificate()
            .subject_public_key_info()
            .key_identifier();
        self.certs.iter().any(|c| {
            c.tbs_certificate().subject_public_key_info().key_identifier() == target_kid
                && c.der_equals(target)
        })
    }

    /// Returns certificates matching `key_id`, ordering computed SPKI matches FIRST ahead of
    /// certificates that only declare `key_id` in their `SubjectKeyIdentifier` extension
    /// (`CertificateBundle::allBySubjectKeyIdentifier` in PHP).
    #[must_use]
    pub fn all_by_subject_key_identifier(&self, key_id: &[u8]) -> Vec<&Certificate> {
        let mut computed = Vec::new();
        let mut declared_only = Vec::new();
        for cert in &self.certs {
            let spki_kid = cert.tbs_certificate().subject_public_key_info().key_identifier();
            if spki_kid.as_slice() == key_id {
                computed.push(cert);
            } else if let Some(ext) = cert
                .tbs_certificate()
                .extensions()
                .get(ext_oid::SUBJECT_KEY_IDENTIFIER)
                && let ExtensionValue::SubjectKeyIdentifier(ski) = ext.value()
                && ski.as_slice() == key_id
            {
                declared_only.push(cert);
            }
        }
        computed.extend(declared_only);
        computed
    }
}

/// Ordered certificate chain from end-entity (index 0) to trust anchor (last)
/// (`X509\Certificate\CertificateChain` in PHP).
#[derive(Debug, Clone, Default)]
pub struct CertificateChain {
    certs: Vec<Certificate>,
}

impl CertificateChain {
    /// Creates a `CertificateChain` (end-entity first, trust anchor last).
    #[must_use]
    pub const fn new(certs: Vec<Certificate>) -> Self {
        Self { certs }
    }

    /// Parses a PEM string containing a certificate chain (`CertificateChain::fromPEMString`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`], [`PkiError::X509`], or [`PkiError::Asn1Decode`] on failure.
    pub fn from_pem_str(pem_str: &str) -> Result<Self> {
        let bundle = CertificateBundle::from_pem_str(pem_str)?;
        Ok(Self { certs: bundle.certs })
    }

    /// Returns all certificates (end-entity first).
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certs
    }

    /// Encodes all certificates as concatenated PEM blocks.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on encoding failure.
    pub fn to_pem_string(&self) -> Result<String> {
        let mut pems = Vec::with_capacity(self.certs.len());
        for c in &self.certs {
            pems.push(c.to_pem()?);
        }
        Ok(PemBundle::new(pems).to_pem_string())
    }
}
