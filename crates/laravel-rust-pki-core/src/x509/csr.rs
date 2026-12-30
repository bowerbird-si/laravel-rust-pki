//! PKCS#10 Certification Signing Requests (RFC 2986; `X509\CertificationRequest\*` in PHP).

use crate::asn1::{
    Asn1Integer, Element, TaggedElement, assert_tagged_fields, assert_unique_tagged_elements, tag,
};
use crate::crypto::{AlgorithmIdentifier, Crypto, OneAsymmetricKey, PublicKeyInfo, RustCrypto, Signature};
use crate::error::{PkiError, Result};
use crate::pem::{Pem, pem_type};
use crate::x501::{Attribute, AttributeType, AttributeValue, Name};
use crate::x509::certificate::decode_signed_der;
use crate::x509::extension::Extensions;

/// PKCS#9 `extensionRequest` attribute OID (`1.2.840.113549.1.9.14`).
pub const OID_EXTENSION_REQUEST: &str = "1.2.840.113549.1.9.14";

/// PKCS#10 `CertificationRequestInfo` (`X509\CertificationRequest\CertificationRequestInfo`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct CertificationRequestInfo {
    version: u8,
    subject: Name,
    subject_public_key_info: PublicKeyInfo,
    attributes: Vec<Attribute>,
}

impl CertificationRequestInfo {
    /// PKCS#10 v1 (`0`).
    pub const VERSION_1: u8 = 0;

    /// Creates a new v1 `CertificationRequestInfo`.
    #[must_use]
    pub const fn new(subject: Name, subject_public_key_info: PublicKeyInfo) -> Self {
        Self {
            version: Self::VERSION_1,
            subject,
            subject_public_key_info,
            attributes: Vec::new(),
        }
    }

    /// Sets/replaces the PKCS#9 `extensionRequest` attribute (`withExtensionRequest` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on extension encoding failure.
    pub fn with_extension_request(mut self, extensions: &Extensions) -> Result<Self> {
        if extensions.is_empty() {
            return Err(PkiError::X509("empty extensionRequest".into()));
        }
        self.attributes.retain(|a| a.oid() != OID_EXTENSION_REQUEST);
        let attr_type = AttributeType::new(OID_EXTENSION_REQUEST)?;
        let ext_el = extensions.to_asn1()?;
        let val = AttributeValue::from_asn1(OID_EXTENSION_REQUEST, ext_el)?;
        self.attributes.push(Attribute::new(attr_type, vec![val])?);
        Ok(self)
    }

    /// Decodes `CertificationRequestInfo` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if version != 0 or malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        assert_unique_tagged_elements(seq, "CertificationRequestInfo")?;
        if seq.len() < 3 {
            return Err(PkiError::Asn1Decode("CertificationRequestInfo too short".into()));
        }
        let ver = seq[0].as_integer()?.to_i64()?;
        if ver != 0 {
            return Err(PkiError::X509(format!(
                "unsupported CertificationRequestInfo version {ver}"
            )));
        }
        let subject = Name::from_asn1(&seq[1])?;
        let subject_public_key_info = PublicKeyInfo::from_asn1(&seq[2])?;
        assert_tagged_fields(seq, "CertificationRequestInfo", 3, &[0])?;

        let mut attributes = Vec::new();
        if let Some(attr_el) = seq.get(3) {
            let t = attr_el.expect_context_tagged(Some(0))?;
            let set_el = t.as_implicit(tag::SET)?;
            for item in set_el.as_set()? {
                attributes.push(Attribute::from_asn1(item)?);
            }
        }
        let info = Self {
            version: Self::VERSION_1,
            subject,
            subject_public_key_info,
            attributes,
        };
        info.extension_request()?;
        Ok(info)
    }

    /// Returns the CSR version (`0`).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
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

    /// Returns all CSR attributes.
    #[must_use]
    pub fn attributes(&self) -> &[Attribute] {
        &self.attributes
    }

    /// Extracts the parsed [`Extensions`] from the `extensionRequest` attribute if present.
    pub fn extension_request(&self) -> Result<Option<Extensions>> {
        let mut requests = self
            .attributes
            .iter()
            .filter(|a| a.oid() == OID_EXTENSION_REQUEST);
        let Some(attr) = requests.next() else {
            return Ok(None);
        };
        if requests.next().is_some() || attr.values().len() != 1 {
            return Err(PkiError::X509("expected one extensionRequest value".into()));
        }
        let exts = Extensions::from_asn1(attr.values()[0].element())?;
        if exts.is_empty() {
            return Err(PkiError::X509("empty extensionRequest".into()));
        }
        Ok(Some(exts))
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut attr_els = Vec::with_capacity(self.attributes.len());
        for a in &self.attributes {
            attr_els.push(a.to_asn1()?);
        }
        let attrs_set = Element::set_of_sorted(attr_els);
        let items = vec![
            Element::Integer(Asn1Integer::from_i64(i64::from(self.version))),
            self.subject.to_asn1()?,
            self.subject_public_key_info.to_asn1()?,
            Element::Tagged(TaggedElement::implicit_context(0, &attrs_set)),
        ];
        Ok(Element::Sequence(items))
    }

    /// Signs this `CertificationRequestInfo` into a [`CertificationRequest`] (`sign` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Encode`] on failure.
    pub fn sign(
        &self,
        algo: &AlgorithmIdentifier,
        private_key: &OneAsymmetricKey,
        crypto: &dyn Crypto,
    ) -> Result<CertificationRequest> {
        let info_der = self.to_asn1()?.to_der();
        let sig = crypto.sign(&info_der, private_key, algo)?;
        let csr_der = Element::Sequence(vec![
            Element::DerData(info_der.clone()),
            algo.to_asn1()?,
            Element::BitString(sig.bit_string()),
        ])
        .to_der();
        Ok(CertificationRequest {
            info: self.clone(),
            signature_algorithm: algo.clone(),
            signature: sig,
            raw_info_der: Some(info_der),
            raw_der: Some(csr_der),
        })
    }

    /// Signs using the default [`RustCrypto`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Encode`] on failure.
    pub fn sign_default(
        &self,
        algo: &AlgorithmIdentifier,
        private_key: &OneAsymmetricKey,
    ) -> Result<CertificationRequest> {
        self.sign(algo, private_key, &RustCrypto::new())
    }
}

/// PKCS#10 `CertificationRequest` (`X509\CertificationRequest\CertificationRequest` in PHP).
#[derive(Debug, Clone)]
pub struct CertificationRequest {
    info: CertificationRequestInfo,
    signature_algorithm: AlgorithmIdentifier,
    signature: Signature,
    raw_info_der: Option<Vec<u8>>,
    raw_der: Option<Vec<u8>>,
}

impl CertificationRequest {
    /// Decodes a DER PKCS#10 certification request, preserving raw DER & info bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on invalid DER or trailing bytes.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        let (info_raw, _algo_raw, algo, sig) = decode_signed_der(data, "CertificationRequest")?;
        let info_el = Element::from_der_exact(info_raw)?;
        let info = CertificationRequestInfo::from_asn1(&info_el)?;
        Ok(Self {
            info,
            signature_algorithm: algo,
            signature: sig,
            raw_info_der: Some(info_raw.to_vec()),
            raw_der: Some(data.to_vec()),
        })
    }

    /// Decodes a `CERTIFICATE REQUEST` PEM block (`CertificationRequest::fromPEM`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Decode`] if label != `CERTIFICATE REQUEST`.
    pub fn from_pem(pem: &Pem) -> Result<Self> {
        if pem.pem_type() != pem_type::CERTIFICATE_REQUEST {
            return Err(PkiError::X509(format!(
                "expected PEM type CERTIFICATE REQUEST, got {}",
                pem.pem_type()
            )));
        }
        Self::from_der(pem.data())
    }

    /// Parses a PEM string into a [`CertificationRequest`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Pem`], [`PkiError::X509`], or [`PkiError::Asn1Decode`] on failure.
    pub fn from_pem_str(pem_str: &str) -> Result<Self> {
        Self::from_pem(&Pem::from_str_pem(pem_str)?)
    }

    /// Returns the inner `CertificationRequestInfo`.
    #[must_use]
    pub const fn certification_request_info(&self) -> &CertificationRequestInfo {
        &self.info
    }

    /// Returns the outer signature algorithm identifier.
    #[must_use]
    pub const fn signature_algorithm(&self) -> &AlgorithmIdentifier {
        &self.signature_algorithm
    }

    /// Returns the signature value.
    #[must_use]
    pub const fn signature(&self) -> &Signature {
        &self.signature
    }

    /// Encodes to DER bytes (verbatim if decoded from DER).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on failure.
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

    /// Encodes as a `CERTIFICATE REQUEST` [`Pem`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on failure.
    pub fn to_pem(&self) -> Result<Pem> {
        Ok(Pem::new(pem_type::CERTIFICATE_REQUEST, self.to_der()?))
    }

    /// Verifies the CSR's self-signature using its own `subjectPublicKeyInfo`
    /// (`CertificationRequest::verify` in PHP; fail-closed bool predicate).
    #[must_use]
    pub fn verify(&self, crypto: &dyn Crypto) -> bool {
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
                self.info.subject_public_key_info(),
                &self.signature_algorithm,
            )
            .unwrap_or(false)
    }

    /// Verifies the CSR signature using the default [`RustCrypto`] backend.
    #[must_use]
    pub fn verify_default(&self) -> bool {
        self.verify(&RustCrypto::new())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn extension_request_values() -> Result<()> {
        let key = OneAsymmetricKey::from_ed25519_seed([42; 32])?;
        for el in [
            Element::Sequence(vec![]),
            Element::Integer(Asn1Integer::from_i64(1)),
        ] {
            let mut info =
                CertificationRequestInfo::new(Name::from_str_dn("CN=Test")?, key.public_key_info()?);
            let value = AttributeValue::from_asn1(OID_EXTENSION_REQUEST, el)?;
            info.attributes.push(Attribute::new(
                AttributeType::new(OID_EXTENSION_REQUEST)?,
                vec![value],
            )?);
            assert!(CertificationRequestInfo::from_asn1(&info.to_asn1()?).is_err());
        }
        Ok(())
    }
}
