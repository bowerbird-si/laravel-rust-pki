//! RFC 5755 X.509 Attribute Certificates and validation (`X509\AttributeCertificate\*` in PHP).

use crate::asn1::{
    Asn1Integer, BitString, Element, ObjectIdentifier, TaggedElement, assert_tagged_fields, explode_der, tag,
};
use crate::crypto::{AlgorithmIdentifier, Crypto, OneAsymmetricKey, PublicKeyInfo, RustCrypto, Signature};
use crate::error::{PkiError, Result};
use crate::pem::{Pem, pem_type};
use crate::time::UtcDateTime;
use crate::x501::{Attribute, Name};
use crate::x509::certificate::{
    Certificate, CertificateBundle, DEFAULT_RANDOM_SERIAL_SIZE, decode_signed_der, generate_random_serial,
};
use crate::x509::extension::{
    ExtensionValue, Extensions, KeyUsageFlags, Target, decode_serial_number, ext_oid,
};
use crate::x509::general_name::{GeneralName, GeneralNames};
use crate::x509::path::{CertificationPath, PathValidationConfig, check_signature_policy};

/// RFC 5755 attribute certificate attribute OIDs.
pub mod ac_attr_oid {
    /// `id-aca-authenticationInfo` (`1.3.6.1.5.5.7.10.1`).
    pub const AUTHENTICATION_INFO: &str = "1.3.6.1.5.5.7.10.1";
    /// `id-aca-accessIdentity` (`1.3.6.1.5.5.7.10.2`).
    pub const ACCESS_IDENTITY: &str = "1.3.6.1.5.5.7.10.2";
    /// `id-aca-chargingIdentity` (`1.3.6.1.5.5.7.10.3`).
    pub const CHARGING_IDENTITY: &str = "1.3.6.1.5.5.7.10.3";
    /// `id-aca-group` (`1.3.6.1.5.5.7.10.4`).
    pub const GROUP: &str = "1.3.6.1.5.5.7.10.4";
    /// `id-at-role` (`2.5.4.72`).
    pub const ROLE: &str = crate::x501::attr_oid::ROLE;
}

/// RFC 5755 `IssuerSerial` (`AttributeCertificate\IssuerSerial` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct IssuerSerial {
    /// Issuer `GeneralNames`.
    pub issuer: GeneralNames,
    /// Certificate serial number.
    pub serial: Asn1Integer,
    /// Optional issuer unique identifier.
    pub issuer_uid: Option<BitString>,
}

impl IssuerSerial {
    /// Creates an `IssuerSerial` referencing `cert` (`IssuerSerial::fromPKC`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if `cert` has no serial number.
    pub fn from_certificate(cert: &Certificate) -> Result<Self> {
        let tbs = cert.tbs_certificate();
        let serial = tbs
            .serial_number()
            .ok_or_else(|| PkiError::X509("certificate missing serial number".into()))?
            .clone();
        Ok(Self {
            issuer: GeneralNames::new(vec![GeneralName::DirectoryName(tbs.issuer().clone())])?,
            serial,
            issuer_uid: tbs.issuer_unique_id().cloned(),
        })
    }

    /// Decodes `IssuerSerial` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() < 2 || seq.len() > 3 {
            return Err(PkiError::Asn1Decode(format!(
                "IssuerSerial must have 2 or 3 elements, got {}",
                seq.len()
            )));
        }
        let issuer = GeneralNames::from_asn1(&seq[0])?;
        let serial = decode_serial_number(&seq[1])?;
        let issuer_uid = seq.get(2).map(|e| e.as_bit_string().cloned()).transpose()?;
        Ok(Self {
            issuer,
            serial,
            issuer_uid,
        })
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = vec![self.issuer.to_asn1()?, Element::Integer(self.serial.clone())];
        if let Some(ref uid) = self.issuer_uid {
            items.push(Element::BitString(uid.clone()));
        }
        Ok(Element::Sequence(items))
    }

    /// Checks whether this `IssuerSerial` identifies `cert` (`IssuerSerial::identifiesPKC`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn identifies_certificate(&self, cert: &Certificate) -> Result<bool> {
        let tbs = cert.tbs_certificate();
        let Some(dn) = self.issuer.first_dn() else {
            return Ok(false);
        };
        if !dn.rfc5280_equals(tbs.issuer())? {
            return Ok(false);
        }
        if tbs.serial_number() != Some(&self.serial) {
            return Ok(false);
        }
        if let Some(ref uid) = self.issuer_uid {
            match tbs.issuer_unique_id() {
                Some(cert_uid) if cert_uid.bytes() == uid.bytes() => {}
                _ => return Ok(false),
            }
        }
        Ok(true)
    }
}

/// RFC 5755 `ObjectDigestInfo` (`AttributeCertificate\ObjectDigestInfo` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ObjectDigestInfo {
    /// `0 = publicKey`, `1 = publicKeyCert`, `2 = otherObjectTypes`.
    pub digested_object_type: u8,
    /// Optional `otherObjectTypeID`.
    pub other_object_type_id: Option<String>,
    /// Digest algorithm identifier.
    pub digest_algorithm: AlgorithmIdentifier,
    /// Object digest bit string.
    pub object_digest: BitString,
}

impl ObjectDigestInfo {
    /// Decodes `ObjectDigestInfo` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() < 3 || seq.len() > 4 {
            return Err(PkiError::Asn1Decode(
                "ObjectDigestInfo must have 3 or 4 elements".into(),
            ));
        }
        let dot = seq[0].as_enumerated()?.to_i64()?;
        if !(0..=2).contains(&dot) {
            return Err(PkiError::X509(format!(
                "invalid ObjectDigestInfo digestedObjectType {dot}"
            )));
        }
        let mut idx = 1usize;
        let mut other_id = None;
        if let Some(Element::ObjectIdentifier(o)) = seq.get(idx) {
            other_id = Some(o.as_str().to_owned());
            idx += 1;
        }
        if seq.len() != idx + 2 {
            return Err(PkiError::Asn1Decode("ObjectDigestInfo length mismatch".into()));
        }
        let digest_algorithm = AlgorithmIdentifier::from_asn1(&seq[idx])?;
        let object_digest = seq[idx + 1].as_bit_string()?.clone();
        Ok(Self {
            digested_object_type: dot as u8,
            other_object_type_id: other_id,
            digest_algorithm,
            object_digest,
        })
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = vec![Element::Enumerated(Asn1Integer::from_i64(i64::from(
            self.digested_object_type,
        )))];
        if let Some(ref oid_str) = self.other_object_type_id {
            items.push(Element::ObjectIdentifier(ObjectIdentifier::new(oid_str)?));
        }
        items.push(self.digest_algorithm.to_asn1()?);
        items.push(Element::BitString(self.object_digest.clone()));
        Ok(Element::Sequence(items))
    }
}

/// RFC 5755 `Holder` (`AttributeCertificate\Holder` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Holder {
    /// Optional `[0] IMPLICIT IssuerSerial`.
    pub base_certificate_id: Option<IssuerSerial>,
    /// Optional `[1] IMPLICIT GeneralNames`.
    pub entity_name: Option<GeneralNames>,
    /// Optional `[2] IMPLICIT ObjectDigestInfo`.
    pub object_digest_info: Option<ObjectDigestInfo>,
}

impl Holder {
    /// Decodes `Holder` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        assert_tagged_fields(seq, "Holder", 0, &[0, 1, 2])?;
        let mut out = Self::default();
        for item in seq {
            let t = item.expect_context_tagged(None)?;
            match t.tag {
                0 => {
                    out.base_certificate_id = Some(IssuerSerial::from_asn1(&t.as_implicit(tag::SEQUENCE)?)?);
                }
                1 => {
                    out.entity_name = Some(GeneralNames::from_asn1(&t.as_implicit(tag::SEQUENCE)?)?);
                }
                2 => {
                    out.object_digest_info =
                        Some(ObjectDigestInfo::from_asn1(&t.as_implicit(tag::SEQUENCE)?)?);
                }
                _ => {}
            }
        }
        Ok(out)
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = Vec::new();
        if let Some(ref bcid) = self.base_certificate_id {
            items.push(Element::Tagged(TaggedElement::implicit_context(
                0,
                &bcid.to_asn1()?,
            )));
        }
        if let Some(ref en) = self.entity_name {
            items.push(Element::Tagged(TaggedElement::implicit_context(
                1,
                &en.to_asn1()?,
            )));
        }
        if let Some(ref odi) = self.object_digest_info {
            items.push(Element::Tagged(TaggedElement::implicit_context(
                2,
                &odi.to_asn1()?,
            )));
        }
        Ok(Element::Sequence(items))
    }

    /// Checks whether this `Holder` identifies `cert` (`Holder::identifiesPKC` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn identifies_certificate(&self, cert: &Certificate) -> Result<bool> {
        if self.base_certificate_id.is_none() && self.entity_name.is_none() {
            return Ok(false);
        }
        if let Some(ref bcid) = self.base_certificate_id
            && !bcid.identifies_certificate(cert)?
        {
            return Ok(false);
        }
        if let Some(ref en) = self.entity_name {
            let Some(dn) = en.first_dn() else {
                return Ok(false);
            };
            let tbs = cert.tbs_certificate();
            let mut matched = dn.rfc5280_equals(tbs.subject())?;
            if !matched
                && let Some(ext) = tbs.extensions().get(ext_oid::SUBJECT_ALT_NAME)
                && let ExtensionValue::SubjectAltName(gns) = ext.value()
            {
                for g in gns.all() {
                    if let GeneralName::DirectoryName(san_dn) = g
                        && dn.rfc5280_equals(san_dn)?
                    {
                        matched = true;
                        break;
                    }
                }
            }
            if !matched {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

/// RFC 5755 `V2Form` (`AttCertIssuer` `[0] IMPLICIT V2Form` in PHP; v1Form is rejected).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct V2Form {
    /// Optional `issuerName`.
    pub issuer_name: Option<GeneralNames>,
    /// Optional `[0] IMPLICIT IssuerSerial`.
    pub base_certificate_id: Option<IssuerSerial>,
    /// Optional `[1] IMPLICIT ObjectDigestInfo`.
    pub object_digest_info: Option<ObjectDigestInfo>,
}

impl V2Form {
    /// Creates a `V2Form` from a DN.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] on failure.
    pub fn from_name(name: Name) -> Result<Self> {
        Ok(Self {
            issuer_name: Some(GeneralNames::new(vec![GeneralName::DirectoryName(name)])?),
            base_certificate_id: None,
            object_digest_info: None,
        })
    }

    /// Decodes `AttCertIssuer` (rejecting v1Form, supporting `[0] IMPLICIT V2Form`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if v1Form or malformed.
    pub fn from_att_cert_issuer_asn1(el: &Element) -> Result<Self> {
        let t = el.expect_context_tagged(Some(0)).map_err(|_| {
            PkiError::X509("AttCertIssuer v1Form is not supported (expected [0] V2Form)".into())
        })?;
        let seq_el = t.as_implicit(tag::SEQUENCE)?;
        let seq = seq_el.as_sequence()?;
        let mut idx = 0usize;
        let mut issuer_name = None;
        if let Some(Element::Sequence(_)) = seq.first() {
            issuer_name = Some(GeneralNames::from_asn1(&seq[0])?);
            idx = 1;
        }
        assert_tagged_fields(seq, "V2Form", idx, &[0, 1])?;
        let mut base_certificate_id = None;
        let mut object_digest_info = None;
        for item in &seq[idx..] {
            let f = item.expect_context_tagged(None)?;
            match f.tag {
                0 => {
                    base_certificate_id = Some(IssuerSerial::from_asn1(&f.as_implicit(tag::SEQUENCE)?)?);
                }
                1 => {
                    object_digest_info = Some(ObjectDigestInfo::from_asn1(&f.as_implicit(tag::SEQUENCE)?)?);
                }
                _ => {}
            }
        }
        Ok(Self {
            issuer_name,
            base_certificate_id,
            object_digest_info,
        })
    }

    /// Encodes as `[0] IMPLICIT V2Form`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_att_cert_issuer_asn1(&self) -> Result<Element> {
        let mut items = Vec::new();
        if let Some(ref names) = self.issuer_name {
            items.push(names.to_asn1()?);
        }
        if let Some(ref bcid) = self.base_certificate_id {
            items.push(Element::Tagged(TaggedElement::implicit_context(
                0,
                &bcid.to_asn1()?,
            )));
        }
        if let Some(ref odi) = self.object_digest_info {
            items.push(Element::Tagged(TaggedElement::implicit_context(
                1,
                &odi.to_asn1()?,
            )));
        }
        let seq = Element::Sequence(items);
        Ok(Element::Tagged(TaggedElement::implicit_context(0, &seq)))
    }

    /// Returns the first `DirectoryName` from `issuer_name` (`V2Form::name`).
    #[must_use]
    pub fn name(&self) -> Option<&Name> {
        self.issuer_name.as_ref().and_then(GeneralNames::first_dn)
    }

    /// Checks whether this issuer identifies `cert` (`V2Form::identifiesPKC`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn identifies_certificate(&self, cert: &Certificate) -> Result<bool> {
        let Some(dn) = self.name() else {
            return Ok(false);
        };
        dn.rfc5280_equals(cert.tbs_certificate().subject())
    }
}

/// RFC 5755 `AttCertValidityPeriod` (`GeneralizedTime` pair).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttCertValidityPeriod {
    /// `notBeforeTime`.
    pub not_before: UtcDateTime,
    /// `notAfterTime`.
    pub not_after: UtcDateTime,
}

impl AttCertValidityPeriod {
    /// Decodes from an ASN.1 `Sequence(GeneralizedTime, GeneralizedTime)`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(
                "AttCertValidityPeriod must have 2 elements".into(),
            ));
        }
        let Element::GeneralizedTime(nb) = seq[0] else {
            return Err(PkiError::Asn1Decode(
                "AttCertValidityPeriod notBeforeTime must be GeneralizedTime".into(),
            ));
        };
        let Element::GeneralizedTime(na) = seq[1] else {
            return Err(PkiError::Asn1Decode(
                "AttCertValidityPeriod notAfterTime must be GeneralizedTime".into(),
            ));
        };
        Ok(Self {
            not_before: nb,
            not_after: na,
        })
    }

    /// Encodes as an ASN.1 `Sequence`.
    #[must_use]
    pub fn to_asn1(&self) -> Element {
        Element::Sequence(vec![
            Element::GeneralizedTime(self.not_before.without_subseconds()),
            Element::GeneralizedTime(self.not_after.without_subseconds()),
        ])
    }
}

/// RFC 5755 `AttributeCertificateInfo` (`AttributeCertificate\AttributeCertificateInfo` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeCertificateInfo {
    version: u8,
    holder: Holder,
    issuer: V2Form,
    signature: Option<AlgorithmIdentifier>,
    serial_number: Option<Asn1Integer>,
    validity: AttCertValidityPeriod,
    attributes: Vec<Attribute>,
    issuer_unique_id: Option<BitString>,
    extensions: Extensions,
}

impl AttributeCertificateInfo {
    /// RFC 5755 v2 (`1`).
    pub const VERSION_2: u8 = 1;

    /// Creates a new v2 `AttributeCertificateInfo`.
    #[must_use]
    pub fn new(
        holder: Holder,
        issuer: V2Form,
        validity: AttCertValidityPeriod,
        attributes: Vec<Attribute>,
    ) -> Self {
        Self {
            version: Self::VERSION_2,
            holder,
            issuer,
            signature: None,
            serial_number: None,
            validity,
            attributes,
            issuer_unique_id: None,
            extensions: Extensions::default(),
        }
    }

    /// Sets the serial number.
    #[must_use]
    pub fn with_serial_number(mut self, serial: Asn1Integer) -> Self {
        self.serial_number = Some(serial);
        self
    }

    /// Sets the extensions.
    #[must_use]
    pub fn with_extensions(mut self, extensions: Extensions) -> Self {
        self.extensions = extensions;
        self
    }

    /// Decodes `AttributeCertificateInfo` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if version != 1 or malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() < 7 {
            return Err(PkiError::Asn1Decode("AttributeCertificateInfo too short".into()));
        }
        let ver = seq[0].as_integer()?.to_i64()?;
        if ver != 1 {
            return Err(PkiError::X509(format!(
                "unsupported AttributeCertificateInfo version {ver} (expected 1)"
            )));
        }
        let holder = Holder::from_asn1(&seq[1])?;
        let issuer = V2Form::from_att_cert_issuer_asn1(&seq[2])?;
        let signature = AlgorithmIdentifier::from_asn1(&seq[3])?;
        if !signature.is_signature_algorithm() {
            return Err(PkiError::X509(
                "AttributeCertificateInfo signature is not a signature algorithm".into(),
            ));
        }
        let serial_number = decode_serial_number(&seq[4])?;
        let validity = AttCertValidityPeriod::from_asn1(&seq[5])?;
        let mut attributes = Vec::new();
        for item in seq[6].as_sequence()? {
            attributes.push(Attribute::from_asn1(item)?);
        }
        let mut idx = 7usize;
        let mut issuer_unique_id = None;
        let mut extensions = Extensions::default();
        if let Some(Element::BitString(bs)) = seq.get(idx) {
            issuer_unique_id = Some(bs.clone());
            idx += 1;
        }
        if let Some(Element::Sequence(_)) = seq.get(idx) {
            extensions = Extensions::from_asn1(&seq[idx])?;
            idx += 1;
        }
        if idx != seq.len() {
            return Err(PkiError::Asn1Decode(
                "unexpected trailing elements in AttributeCertificateInfo".into(),
            ));
        }
        Ok(Self {
            version: Self::VERSION_2,
            holder,
            issuer,
            signature: Some(signature),
            serial_number: Some(serial_number),
            validity,
            attributes,
            issuer_unique_id,
            extensions,
        })
    }

    /// Returns the AC version (`1`).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the AC holder.
    #[must_use]
    pub const fn holder(&self) -> &Holder {
        &self.holder
    }

    /// Returns the AC issuer (`V2Form`).
    #[must_use]
    pub const fn issuer(&self) -> &V2Form {
        &self.issuer
    }

    /// Returns the serial number if set.
    #[must_use]
    pub const fn serial_number(&self) -> Option<&Asn1Integer> {
        self.serial_number.as_ref()
    }

    /// Returns the validity period.
    #[must_use]
    pub const fn validity_period(&self) -> &AttCertValidityPeriod {
        &self.validity
    }

    /// Returns the AC attributes.
    #[must_use]
    pub fn attributes(&self) -> &[Attribute] {
        &self.attributes
    }

    /// Returns the AC extensions.
    #[must_use]
    pub const fn extensions(&self) -> &Extensions {
        &self.extensions
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Encode`] if required fields are unset.
    pub fn to_asn1(&self) -> Result<Element> {
        let sig = self
            .signature
            .as_ref()
            .ok_or_else(|| PkiError::X509("AttributeCertificateInfo signature not set".into()))?;
        let serial = self
            .serial_number
            .as_ref()
            .ok_or_else(|| PkiError::X509("AttributeCertificateInfo serial not set".into()))?;
        let mut attr_els = Vec::with_capacity(self.attributes.len());
        for a in &self.attributes {
            attr_els.push(a.to_asn1()?);
        }
        let mut items = vec![
            Element::Integer(Asn1Integer::from_i64(i64::from(self.version))),
            self.holder.to_asn1()?,
            self.issuer.to_att_cert_issuer_asn1()?,
            sig.to_asn1()?,
            Element::Integer(serial.clone()),
            self.validity.to_asn1(),
            Element::Sequence(attr_els),
        ];
        if let Some(ref uid) = self.issuer_unique_id {
            items.push(Element::BitString(uid.clone()));
        }
        if !self.extensions.is_empty() {
            items.push(self.extensions.to_asn1()?);
        }
        Ok(Element::Sequence(items))
    }

    /// Signs this `AttributeCertificateInfo` into an [`AttributeCertificate`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::X509`] on failure.
    pub fn sign(
        &self,
        algo: &AlgorithmIdentifier,
        issuer_key: &OneAsymmetricKey,
        crypto: &dyn Crypto,
    ) -> Result<AttributeCertificate> {
        let mut info = self.clone();
        if info.serial_number.is_none() {
            info.serial_number = Some(generate_random_serial(DEFAULT_RANDOM_SERIAL_SIZE));
        }
        info.signature = Some(algo.clone());
        let info_der = info.to_asn1()?.to_der();
        let sig = crypto.sign(&info_der, issuer_key, algo)?;
        let ac_der = Element::Sequence(vec![
            Element::DerData(info_der.clone()),
            algo.to_asn1()?,
            Element::BitString(sig.bit_string()),
        ])
        .to_der();
        Ok(AttributeCertificate {
            info,
            signature_algorithm: algo.clone(),
            signature: sig,
            raw_info_der: Some(info_der),
            raw_der: Some(ac_der),
        })
    }
}

/// RFC 5755 `AttributeCertificate` (`X509\AttributeCertificate\AttributeCertificate` in PHP).
#[derive(Debug, Clone)]
pub struct AttributeCertificate {
    info: AttributeCertificateInfo,
    signature_algorithm: AlgorithmIdentifier,
    signature: Signature,
    raw_info_der: Option<Vec<u8>>,
    raw_der: Option<Vec<u8>>,
}

impl AttributeCertificate {
    /// Decodes a DER `AttributeCertificate`, preserving raw DER & info bytes and checking
    /// outer/inner signatureAlgorithm DER equality.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on malformed DER or mismatch.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        let (info_raw, algo_raw, algo, sig) = decode_signed_der(data, "AttributeCertificate")?;
        let info_parts = explode_der(info_raw)?;
        let info_el = Element::from_der_exact(info_raw)?;
        let info = AttributeCertificateInfo::from_asn1(&info_el)?;
        let inner_algo_raw = info_parts
            .get(3)
            .copied()
            .ok_or_else(|| PkiError::Asn1Decode("AttributeCertificateInfo missing signature field".into()))?;
        if algo_raw != inner_algo_raw {
            return Err(PkiError::X509(
                "AttributeCertificate outer signatureAlgorithm does not match acinfo signature DER".into(),
            ));
        }
        Ok(Self {
            info,
            signature_algorithm: algo,
            signature: sig,
            raw_info_der: Some(info_raw.to_vec()),
            raw_der: Some(data.to_vec()),
        })
    }

    /// Decodes an `ATTRIBUTE CERTIFICATE` PEM block.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Decode`] if label mismatches or DER is invalid.
    pub fn from_pem(pem: &Pem) -> Result<Self> {
        if pem.pem_type() != pem_type::ATTRIBUTE_CERTIFICATE {
            return Err(PkiError::X509(format!(
                "expected PEM type ATTRIBUTE CERTIFICATE, got {}",
                pem.pem_type()
            )));
        }
        Self::from_der(pem.data())
    }

    /// Parses a PEM string into an [`AttributeCertificate`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`], [`PkiError::X509`], or [`PkiError::Asn1Decode`] on failure.
    pub fn from_pem_str(pem_str: &str) -> Result<Self> {
        Self::from_pem(&Pem::from_str_pem(pem_str)?)
    }

    /// Returns the inner `AttributeCertificateInfo`.
    #[must_use]
    pub const fn ac_info(&self) -> &AttributeCertificateInfo {
        &self.info
    }

    /// Returns the outer signature algorithm identifier.
    #[must_use]
    pub const fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// Returns the DER bytes (verbatim if decoded from DER).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        if let Some(ref raw) = self.raw_der {
            return Ok(raw.clone());
        }
        let info_der = match &self.raw_info_der {
            Some(b) => b.clone(),
            None => self.info.to_asn1()?.to_der(),
        };
        Ok(Element::Sequence(vec![
            Element::DerData(info_der),
            self.signature_algorithm.to_asn1()?,
            Element::BitString(self.signature.bit_string()),
        ])
        .to_der())
    }

    /// Encodes as an `ATTRIBUTE CERTIFICATE` [`Pem`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_pem(&self) -> Result<Pem> {
        Ok(Pem::new(pem_type::ATTRIBUTE_CERTIFICATE, self.to_der()?))
    }

    /// Returns `true` if `cert` is the holder of this attribute certificate (`isHeldBy`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn is_held_by(&self, cert: &Certificate) -> Result<bool> {
        self.info.holder.identifies_certificate(cert)
    }

    /// Returns `true` if `cert` is the issuer of this attribute certificate (`isIssuedBy`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn is_issued_by(&self, cert: &Certificate) -> Result<bool> {
        self.info.issuer.identifies_certificate(cert)
    }

    /// Verifies the attribute certificate signature over original `acinfo` DER bytes (`verify`).
    #[must_use]
    pub fn verify(&self, issuer_public_key: &PublicKeyInfo, crypto: &dyn Crypto) -> bool {
        let info_der = match &self.raw_info_der {
            Some(b) => b.clone(),
            None => match self.info.to_asn1() {
                Ok(el) => el.to_der(),
                Err(_) => return false,
            },
        };
        crypto
            .verify(
                &info_der,
                &self.signature,
                issuer_public_key,
                &self.signature_algorithm,
            )
            .unwrap_or(false)
    }

    /// Verifies using the default [`RustCrypto`] backend.
    #[must_use]
    pub fn verify_default(&self, issuer_public_key: &PublicKeyInfo) -> bool {
        self.verify(issuer_public_key, &RustCrypto::new())
    }
}

/// Configuration for RFC 5755 attribute certificate validation (`ACValidationConfig` in PHP).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct AcValidationConfig {
    /// Check the optional holder digest in addition to holder identity. Off by default.
    pub object_digest_info_checked: bool,
    /// Holder's certification path.
    pub holder_path: CertificationPath,
    /// Attribute authority's certification path.
    pub issuer_path: CertificationPath,
    /// Optional explicit evaluation time (defaults lazily to `UtcDateTime::now()`).
    pub evaluation_time: Option<UtcDateTime>,
    /// Acceptable AC target identifiers (matched against `TargetInformation` if present).
    pub targets: Vec<Target>,
    /// Optional explicit bundle of trusted Attribute Authorities (RFC 5755 §5 check 4).
    pub trusted_attribute_authorities: Option<CertificateBundle>,
    /// Certification path validation configuration used for holder & issuer paths and signature policy.
    pub path_validation_config: PathValidationConfig,
    /// Additional critical AC extension OIDs accepted by the application.
    pub additional_critical_extensions: Vec<String>,
}

impl AcValidationConfig {
    /// Creates an `AcValidationConfig` with holder and issuer certification paths.
    #[must_use]
    pub fn new(holder_path: CertificationPath, issuer_path: CertificationPath) -> Self {
        Self {
            holder_path,
            issuer_path,
            evaluation_time: None,
            object_digest_info_checked: false,
            targets: Vec::new(),
            trusted_attribute_authorities: None,
            path_validation_config: PathValidationConfig::default_config(),
            additional_critical_extensions: Vec::new(),
        }
    }
}

/// RFC 5755 Attribute Certificate validator (`ACValidator` in PHP).
pub struct AcValidator;

impl AcValidator {
    /// Validates `ac` against `config` using `crypto` (`ACValidator::validate`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::AcValidation`] if holder path, issuer path, signature policy, AA
    /// profile (KeyUsage/BasicConstraints/trusted AAs), validity period, targeting, or critical
    /// extension checks fail.
    pub fn validate<'a>(
        ac: &'a AttributeCertificate,
        config: &AcValidationConfig,
        crypto: &dyn Crypto,
    ) -> Result<&'a AttributeCertificate> {
        let eval_time = config.evaluation_time.unwrap_or_else(UtcDateTime::now);

        // 1. Validate holder path and holder identity
        let mut holder_cfg = config.path_validation_config.clone();
        holder_cfg.date_time = eval_time;
        let holder_res = config
            .holder_path
            .validate(&holder_cfg, crypto)
            .map_err(|e| PkiError::AcValidation(format!("holder path invalid: {e}")))?;
        if config.object_digest_info_checked
            && let Some(d) = &ac.ac_info().holder().object_digest_info
            && !d.identifies_pkc(holder_res.certificate())
        {
            return Err(PkiError::AcValidation("holder digest mismatch".into()));
        }
        let held = ac
            .is_held_by(holder_res.certificate())
            .map_err(|e| PkiError::AcValidation(e.to_string()))?;
        if !held {
            return Err(PkiError::AcValidation(
                "attribute certificate is not held by holder certificate".into(),
            ));
        }

        // 2. Validate issuer path, issuer identity, signature policy, and AC signature
        let mut issuer_cfg = config.path_validation_config.clone();
        issuer_cfg.date_time = eval_time;
        let issuer_res = config
            .issuer_path
            .validate(&issuer_cfg, crypto)
            .map_err(|e| PkiError::AcValidation(format!("issuer path invalid: {e}")))?;
        let issuer_cert = issuer_res.certificate();
        let issued = ac
            .is_issued_by(issuer_cert)
            .map_err(|e| PkiError::AcValidation(e.to_string()))?;
        if !issued {
            return Err(PkiError::AcValidation(
                "attribute certificate is not issued by issuer certificate".into(),
            ));
        }
        let issuer_spki = issuer_cert.tbs_certificate().subject_public_key_info();
        if let Some(reason) = check_signature_policy(
            ac.signature_algorithm(),
            issuer_spki,
            &config.path_validation_config.allowed_signature_algorithms,
            config.path_validation_config.minimum_rsa_key_size,
            config.path_validation_config.minimum_ec_key_size,
        ) {
            return Err(PkiError::AcValidation(reason));
        }
        if !ac.verify(issuer_spki, crypto) {
            return Err(PkiError::AcValidation(
                "attribute certificate signature verification failed".into(),
            ));
        }

        // 3. Validate issuer AA profile (RFC 5755 §4.5 & §5 check 4)
        let issuer_exts = issuer_cert.tbs_certificate().extensions();
        if let Some(ku_ext) = issuer_exts.get(ext_oid::KEY_USAGE)
            && let ExtensionValue::KeyUsage(ku) = ku_ext.value()
            && !ku.has(KeyUsageFlags::DIGITAL_SIGNATURE)
            && !ku.has(KeyUsageFlags::NON_REPUDIATION)
        {
            return Err(PkiError::AcValidation(
                "attribute authority certificate lacks digitalSignature or nonRepudiation key usage".into(),
            ));
        }
        if let Some(bc_ext) = issuer_exts.get(ext_oid::BASIC_CONSTRAINTS)
            && let ExtensionValue::BasicConstraints { ca: true, .. } = bc_ext.value()
        {
            return Err(PkiError::AcValidation(
                "attribute authority certificate must not have BasicConstraints cA=true".into(),
            ));
        }
        if let Some(ref trusted_aas) = config.trusted_attribute_authorities
            && !trusted_aas.contains(issuer_cert)
        {
            return Err(PkiError::AcValidation(
                "issuer certificate is not in trusted attribute authorities".into(),
            ));
        }

        // 4. Validity window
        let vp = ac.ac_info().validity_period();
        if eval_time < vp.not_before || eval_time > vp.not_after {
            return Err(PkiError::AcValidation(format!(
                "attribute certificate is not valid at {eval_time}"
            )));
        }

        // 5. Target information
        if let Some(ti_ext) = ac.ac_info().extensions().get(ext_oid::TARGET_INFORMATION)
            && let ExtensionValue::TargetInformation(groups) = ti_ext.value()
        {
            let matched = groups.iter().flatten().any(|ac_target| {
                config
                    .targets
                    .iter()
                    .any(|cfg_target| ac_target.der_equals(cfg_target))
            });
            if !matched {
                return Err(PkiError::AcValidation(
                    "attribute certificate targetInformation does not match any configured target".into(),
                ));
            }
        }

        // 6. Critical AC extensions (RFC 5755 §5 check 7)
        for ext in ac.ac_info().extensions().all() {
            if ext.is_critical()
                && ext.oid() != ext_oid::TARGET_INFORMATION
                && ext.oid() != ext_oid::NO_REV_AVAIL
                && !config
                    .additional_critical_extensions
                    .iter()
                    .any(|o| o == ext.oid())
            {
                return Err(PkiError::AcValidation(format!(
                    "unrecognized critical AC extension: {}",
                    ext.oid()
                )));
            }
        }

        Ok(ac)
    }

    /// Validates using the default [`RustCrypto`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::AcValidation`] on failure.
    pub fn validate_default<'a>(
        ac: &'a AttributeCertificate,
        config: &AcValidationConfig,
    ) -> Result<&'a AttributeCertificate> {
        Self::validate(ac, config, &RustCrypto::new())
    }
}

impl ObjectDigestInfo {
    /// Checks the holder public key or certificate digest (ObjectDigestInfo::identifiesPKC).
    #[must_use]
    pub fn identifies_pkc(&self, cert: &Certificate) -> bool {
        use crate::crypto::oid;
        use sha2::Digest;
        use subtle::ConstantTimeEq;
        if self.other_object_type_id.is_some() || self.object_digest.unused_bits() != 0 {
            return false;
        }
        let Ok(data) = (match self.digested_object_type {
            0 => cert.tbs_certificate().subject_public_key_info().to_der(),
            1 => cert.to_der(),
            _ => return false,
        }) else {
            return false;
        };
        let digest = match self.digest_algorithm.oid() {
            oid::SHA1 => sha1::Sha1::digest(data).to_vec(),
            oid::SHA224 => sha2::Sha224::digest(data).to_vec(),
            oid::SHA256 => sha2::Sha256::digest(data).to_vec(),
            oid::SHA384 => sha2::Sha384::digest(data).to_vec(),
            oid::SHA512 => sha2::Sha512::digest(data).to_vec(),
            _ => return false,
        };
        bool::from(digest.ct_eq(self.object_digest.bytes()))
    }
}
