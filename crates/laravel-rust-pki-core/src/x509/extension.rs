//! X.509 v3 and Attribute Certificate extensions (`X509\Certificate\Extensions` & `Extension\*`).

use std::collections::HashSet;

use crate::asn1::{Asn1Integer, Element, Flags, ObjectIdentifier, TaggedElement, assert_tagged_fields, tag};
use crate::error::{PkiError, Result};
use crate::x501::{Attribute, Rdn};
use crate::x509::general_name::{GeneralName, GeneralNames};

/// Maximum octet length accepted for a certificate serial number (`TBSCertificate::MAX_SERIAL_NUMBER_SIZE`).
pub const MAX_SERIAL_NUMBER_OCTETS: usize = 64;

/// Standard X.509 extension OID constants (`Extension::OID_*` in PHP).
pub mod ext_oid {
    /// Subject Directory Attributes (`2.5.29.9`).
    pub const SUBJECT_DIRECTORY_ATTRIBUTES: &str = "2.5.29.9";
    /// Subject Key Identifier (`2.5.29.14`).
    pub const SUBJECT_KEY_IDENTIFIER: &str = "2.5.29.14";
    /// Key Usage (`2.5.29.15`).
    pub const KEY_USAGE: &str = "2.5.29.15";
    /// Subject Alternative Name (`2.5.29.17`).
    pub const SUBJECT_ALT_NAME: &str = "2.5.29.17";
    /// Issuer Alternative Name (`2.5.29.18`).
    pub const ISSUER_ALT_NAME: &str = "2.5.29.18";
    /// Basic Constraints (`2.5.29.19`).
    pub const BASIC_CONSTRAINTS: &str = "2.5.29.19";
    /// Name Constraints (`2.5.29.30`).
    pub const NAME_CONSTRAINTS: &str = "2.5.29.30";
    /// CRL Distribution Points (`2.5.29.31`).
    pub const CRL_DISTRIBUTION_POINTS: &str = "2.5.29.31";
    /// Certificate Policies (`2.5.29.32`).
    pub const CERTIFICATE_POLICIES: &str = "2.5.29.32";
    /// `anyPolicy` (`2.5.29.32.0`).
    pub const ANY_POLICY: &str = "2.5.29.32.0";
    /// Policy Mappings (`2.5.29.33`).
    pub const POLICY_MAPPINGS: &str = "2.5.29.33";
    /// Authority Key Identifier (`2.5.29.35`).
    pub const AUTHORITY_KEY_IDENTIFIER: &str = "2.5.29.35";
    /// Policy Constraints (`2.5.29.36`).
    pub const POLICY_CONSTRAINTS: &str = "2.5.29.36";
    /// Extended Key Usage (`2.5.29.37`).
    pub const EXT_KEY_USAGE: &str = "2.5.29.37";
    /// Freshest CRL (`2.5.29.46`).
    pub const FRESHEST_CRL: &str = "2.5.29.46";
    /// Inhibit anyPolicy (`2.5.29.54`).
    pub const INHIBIT_ANY_POLICY: &str = "2.5.29.54";
    /// Target Information (`2.5.29.55`).
    pub const TARGET_INFORMATION: &str = "2.5.29.55";
    /// No Revocation Available (`2.5.29.56`).
    pub const NO_REV_AVAIL: &str = "2.5.29.56";
    /// Authority Information Access (`1.3.6.1.5.5.7.1.1`).
    pub const AUTHORITY_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.1";
    /// AA Controls (`1.3.6.1.5.5.7.1.6`).
    pub const AA_CONTROLS: &str = "1.3.6.1.5.5.7.1.6";
    /// Subject Information Access (`1.3.6.1.5.5.7.1.11`).
    pub const SUBJECT_INFO_ACCESS: &str = "1.3.6.1.5.5.7.1.11";
    /// CPS policy qualifier (`1.3.6.1.5.5.7.2.1`).
    pub const QUALIFIER_CPS: &str = "1.3.6.1.5.5.7.2.1";
    /// User Notice policy qualifier (`1.3.6.1.5.5.7.2.2`).
    pub const QUALIFIER_UNOTICE: &str = "1.3.6.1.5.5.7.2.2";
    /// EKU: serverAuth (`1.3.6.1.5.5.7.3.1`).
    pub const EKU_SERVER_AUTH: &str = "1.3.6.1.5.5.7.3.1";
    /// EKU: clientAuth (`1.3.6.1.5.5.7.3.2`).
    pub const EKU_CLIENT_AUTH: &str = "1.3.6.1.5.5.7.3.2";
    /// EKU: codeSigning (`1.3.6.1.5.5.7.3.3`).
    pub const EKU_CODE_SIGNING: &str = "1.3.6.1.5.5.7.3.3";
    /// EKU: emailProtection (`1.3.6.1.5.5.7.3.4`).
    pub const EKU_EMAIL_PROTECTION: &str = "1.3.6.1.5.5.7.3.4";
    /// EKU: timeStamping (`1.3.6.1.5.5.7.3.8`).
    pub const EKU_TIME_STAMPING: &str = "1.3.6.1.5.5.7.3.8";
    /// EKU: OCSPSigning (`1.3.6.1.5.5.7.3.9`).
    pub const EKU_OCSP_SIGNING: &str = "1.3.6.1.5.5.7.3.9";
    /// AIA access method: OCSP (`1.3.6.1.5.5.7.48.1`).
    pub const METHOD_OCSP: &str = "1.3.6.1.5.5.7.48.1";
    /// AIA access method: caIssuers (`1.3.6.1.5.5.7.48.2`).
    pub const METHOD_CA_ISSUERS: &str = "1.3.6.1.5.5.7.48.2";
    /// SIA access method: timeStamping (`1.3.6.1.5.5.7.48.3`).
    pub const METHOD_TIME_STAMPING: &str = "1.3.6.1.5.5.7.48.3";
    /// SIA access method: caRepository (`1.3.6.1.5.5.7.48.5`).
    pub const METHOD_CA_REPOSITORY: &str = "1.3.6.1.5.5.7.48.5";
}

/// Validates and decodes a serial number integer enforcing the 64-octet cap
/// (`TBSCertificate::serialNumberFromASN1` in PHP).
///
/// # Errors
///
/// Returns [`PkiError::Asn1Decode`] or [`PkiError::Asn1Limit`] if not an integer or > 64 octets.
pub fn decode_serial_number(el: &Element) -> Result<Asn1Integer> {
    let i = el.as_integer()?;
    if i.content_der().len() > MAX_SERIAL_NUMBER_OCTETS {
        return Err(PkiError::Asn1Limit(format!(
            "serial number length {} exceeds maximum {MAX_SERIAL_NUMBER_OCTETS} octets",
            i.content_der().len()
        )));
    }
    Ok(i.clone())
}

/// 9-bit `KeyUsage` bitmask (`KeyUsageExtension` in PHP).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct KeyUsageFlags(pub u16);

impl KeyUsageFlags {
    /// Bit 0 (`0x100`): `digitalSignature`.
    pub const DIGITAL_SIGNATURE: u16 = 0x100;
    /// Bit 1 (`0x080`): `nonRepudiation` / `contentCommitment`.
    pub const NON_REPUDIATION: u16 = 0x080;
    /// Bit 2 (`0x040`): `keyEncipherment`.
    pub const KEY_ENCIPHERMENT: u16 = 0x040;
    /// Bit 3 (`0x020`): `dataEncipherment`.
    pub const DATA_ENCIPHERMENT: u16 = 0x020;
    /// Bit 4 (`0x010`): `keyAgreement`.
    pub const KEY_AGREEMENT: u16 = 0x010;
    /// Bit 5 (`0x008`): `keyCertSign`.
    pub const KEY_CERT_SIGN: u16 = 0x008;
    /// Bit 6 (`0x004`): `cRLSign`.
    pub const CRL_SIGN: u16 = 0x004;
    /// Bit 7 (`0x002`): `encipherOnly`.
    pub const ENCIPHER_ONLY: u16 = 0x002;
    /// Bit 8 (`0x001`): `decipherOnly`.
    pub const DECIPHER_ONLY: u16 = 0x001;

    /// Returns `true` if `flag` is set.
    #[must_use]
    pub const fn has(self, flag: u16) -> bool {
        (self.0 & flag) == flag
    }
}

/// `DisplayText` choice (`CertificatePolicy\DisplayText` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DisplayText {
    /// Universal ASN.1 string tag (`IA5`, `Visible`, `BMP`, or `UTF8`).
    pub tag: u64,
    /// UTF-8 string value.
    pub text: String,
}

impl DisplayText {
    /// Creates a UTF-8 `DisplayText`.
    #[must_use]
    pub fn utf8(text: impl Into<String>) -> Self {
        Self {
            tag: tag::UTF8_STRING,
            text: text.into(),
        }
    }

    /// Decodes `DisplayText` from an ASN.1 string element.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if tag is not IA5, Visible, BMP, or UTF8.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let (t, bytes) = match el {
            Element::PrimitiveString { tag: t, bytes }
                if matches!(
                    *t,
                    tag::IA5_STRING | tag::VISIBLE_STRING | tag::BMP_STRING | tag::UTF8_STRING
                ) =>
            {
                (*t, bytes)
            }
            _ => return Err(PkiError::X509("invalid DisplayText ASN.1 tag".into())),
        };
        let text = crate::x501::stringprep::transcode(t, bytes)?;
        Ok(Self { tag: t, text })
    }

    /// Encodes as an ASN.1 primitive string preserving original tag.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_asn1(&self) -> Result<Element> {
        match self.tag {
            tag::UTF8_STRING => Ok(Element::utf8_string(self.text.clone())),
            tag::IA5_STRING => Element::ia5_string(&self.text),
            tag::VISIBLE_STRING => Element::visible_string(&self.text),
            tag::BMP_STRING => {
                let mut bytes = Vec::with_capacity(self.text.len() * 2);
                for ch in self.text.chars() {
                    let code = u16::try_from(ch as u32)
                        .map_err(|_| PkiError::Asn1Encode("char outside BMP range".into()))?;
                    bytes.extend_from_slice(&code.to_be_bytes());
                }
                Ok(Element::PrimitiveString {
                    tag: tag::BMP_STRING,
                    bytes,
                })
            }
            other => Err(PkiError::Asn1Encode(format!(
                "invalid DisplayText tag 0x{other:02x}"
            ))),
        }
    }
}

/// `NoticeReference` (`CertificatePolicy\NoticeReference` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct NoticeReference {
    /// Organization display text.
    pub organization: DisplayText,
    /// Notice numbers.
    pub notice_numbers: Vec<i64>,
}

/// `PolicyQualifierInfo` (`CertificatePolicy\PolicyQualifierInfo` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum PolicyQualifier {
    /// `id-qt-cps` URI (`CPSQualifier`).
    Cps(String),
    /// `id-qt-unotice` (`UserNoticeQualifier`).
    UserNotice {
        /// Optional notice reference.
        notice_ref: Option<NoticeReference>,
        /// Optional explicit text.
        explicit_text: Option<DisplayText>,
    },
}

impl PolicyQualifier {
    /// Returns the qualifier OID.
    #[must_use]
    pub const fn oid(&self) -> &'static str {
        match self {
            Self::Cps(_) => ext_oid::QUALIFIER_CPS,
            Self::UserNotice { .. } => ext_oid::QUALIFIER_UNOTICE,
        }
    }

    /// Decodes a `PolicyQualifierInfo` sequence.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] on unknown qualifier OID or malformed structure.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::X509("PolicyQualifierInfo must have 2 elements".into()));
        }
        let q_oid = seq[0].as_oid()?.as_str();
        match q_oid {
            ext_oid::QUALIFIER_CPS => Ok(Self::Cps(seq[1].as_utf8_str()?)),
            ext_oid::QUALIFIER_UNOTICE => {
                let un_seq = seq[1].as_sequence()?;
                let mut idx = 0usize;
                let mut notice_ref = None;
                let mut explicit_text = None;
                if let Some(first) = un_seq.get(idx)
                    && matches!(first, Element::Sequence(_))
                {
                    let nr = first.as_sequence()?;
                    if nr.len() != 2 {
                        return Err(PkiError::X509("NoticeReference must have 2 elements".into()));
                    }
                    let org = DisplayText::from_asn1(&nr[0])?;
                    let nums_seq = nr[1].as_sequence()?;
                    let mut nums = Vec::with_capacity(nums_seq.len());
                    for n in nums_seq {
                        nums.push(n.as_integer()?.to_i64()?);
                    }
                    notice_ref = Some(NoticeReference {
                        organization: org,
                        notice_numbers: nums,
                    });
                    idx += 1;
                }
                if let Some(next) = un_seq.get(idx) {
                    explicit_text = Some(DisplayText::from_asn1(next)?);
                    idx += 1;
                }
                if idx != un_seq.len() {
                    return Err(PkiError::X509("trailing elements in UserNotice".into()));
                }
                Ok(Self::UserNotice {
                    notice_ref,
                    explicit_text,
                })
            }
            other => Err(PkiError::X509(format!(
                "unsupported PolicyQualifierInfo OID: {other}"
            ))),
        }
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_asn1(&self) -> Result<Element> {
        match self {
            Self::Cps(uri) => Ok(Element::Sequence(vec![
                Element::ObjectIdentifier(ObjectIdentifier::new(ext_oid::QUALIFIER_CPS)?),
                Element::ia5_string(uri)?,
            ])),
            Self::UserNotice {
                notice_ref,
                explicit_text,
            } => {
                let mut items = Vec::new();
                if let Some(nr) = notice_ref {
                    let nums = nr
                        .notice_numbers
                        .iter()
                        .map(|&n| Element::Integer(Asn1Integer::from_i64(n)))
                        .collect();
                    items.push(Element::Sequence(vec![
                        nr.organization.to_asn1()?,
                        Element::Sequence(nums),
                    ]));
                }
                if let Some(et) = explicit_text {
                    items.push(et.to_asn1()?);
                }
                Ok(Element::Sequence(vec![
                    Element::ObjectIdentifier(ObjectIdentifier::new(ext_oid::QUALIFIER_UNOTICE)?),
                    Element::Sequence(items),
                ]))
            }
        }
    }
}

/// `PolicyInformation` (`CertificatePolicy\PolicyInformation` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyInformation {
    /// Policy OID.
    pub oid: String,
    /// Optional policy qualifiers.
    pub qualifiers: Vec<PolicyQualifier>,
}

/// `PolicyMapping` (`PolicyMappings\PolicyMapping` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PolicyMapping {
    /// Issuer domain policy OID.
    pub issuer_domain_policy: String,
    /// Subject domain policy OID.
    pub subject_domain_policy: String,
}

/// `GeneralSubtree` (`NameConstraints\GeneralSubtree` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralSubtree {
    /// Base `GeneralName` (if IP address, MUST carry a subnet mask).
    pub base: GeneralName,
    /// Minimum distance (default 0).
    pub min: i64,
    /// Optional maximum distance.
    pub max: Option<i64>,
}

impl GeneralSubtree {
    /// Decodes a `GeneralSubtree` sequence, rejecting unmasked IP addresses (RFC 5280 §4.2.1.10).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Decode`] if malformed or unmasked IP.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.is_empty() {
            return Err(PkiError::X509("empty GeneralSubtree".into()));
        }
        let base = GeneralName::from_asn1(&seq[0])?;
        if base.is_unmasked_ip() {
            return Err(PkiError::X509(
                "NameConstraints IPAddress subtree must include a subnet mask".into(),
            ));
        }
        assert_tagged_fields(seq, "GeneralSubtree", 1, &[0, 1])?;
        let mut min = 0i64;
        let mut max = None;
        for item in &seq[1..] {
            let t = item.expect_context_tagged(None)?;
            match t.tag {
                0 => min = t.as_implicit(tag::INTEGER)?.as_integer()?.to_i64()?,
                1 => max = Some(t.as_implicit(tag::INTEGER)?.as_integer()?.to_i64()?),
                _ => {}
            }
        }
        if min < 0 || max.is_some_and(|v| v < 0) {
            return Err(PkiError::X509("negative GeneralSubtree distance".into()));
        }
        Ok(Self { base, min, max })
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on invalid fields.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = vec![self.base.to_asn1()?];
        if self.min != 0 {
            let min_el = Element::Integer(Asn1Integer::from_i64(self.min));
            items.push(Element::Tagged(TaggedElement::implicit_context(0, &min_el)));
        }
        if let Some(m) = self.max {
            let max_el = Element::Integer(Asn1Integer::from_i64(m));
            items.push(Element::Tagged(TaggedElement::implicit_context(1, &max_el)));
        }
        Ok(Element::Sequence(items))
    }
}

/// `DistributionPointName` (`DistributionPoint\DistributionPointName` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DistributionPointName {
    /// `[0] IMPLICIT GeneralNames`.
    FullName(GeneralNames),
    /// `[1] IMPLICIT RelativeDistinguishedName`.
    RelativeName(Rdn),
}

/// `DistributionPoint` (`DistributionPoint\DistributionPoint` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct DistributionPoint {
    /// Optional `[0] EXPLICIT DistributionPointName`.
    pub name: Option<DistributionPointName>,
    /// Optional `[1] IMPLICIT ReasonFlags` (9-bit mask).
    pub reasons: Option<u16>,
    /// Optional `[2] IMPLICIT GeneralNames`.
    pub crl_issuer: Option<GeneralNames>,
}

/// `AccessDescription` (`AccessDescription\AccessDescription` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AccessDescription {
    /// Access method OID (e.g. OCSP, caIssuers, timeStamping, caRepository).
    pub access_method: String,
    /// Access location `GeneralName`.
    pub access_location: GeneralName,
}

/// RFC 5755 `Target` choice (`Target\Target` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Target {
    /// `[0] EXPLICIT GeneralName` (`TargetName`).
    TargetName(GeneralName),
    /// `[1] EXPLICIT GeneralName` (`TargetGroup`).
    TargetGroup(GeneralName),
}

impl Target {
    /// Checks equality by target variant and DER encoding (`Target::equals` in PHP).
    #[must_use]
    pub fn der_equals(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::TargetName(a), Self::TargetName(b)) | (Self::TargetGroup(a), Self::TargetGroup(b)) => {
                a.der_equals(b)
            }
            _ => false,
        }
    }

    /// Returns the string value of the inner `GeneralName`.
    #[must_use]
    pub fn string_value(&self) -> String {
        match self {
            Self::TargetName(g) | Self::TargetGroup(g) => g.to_string_value(),
        }
    }
}

/// Typed extension payload covering all 20 concrete extensions in `spomky-labs/pki-framework` 1.7.0
/// plus [`ExtensionValue::Unknown`].
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum ExtensionValue {
    /// `BasicConstraints` (`2.5.29.19`).
    BasicConstraints {
        /// `cA` flag (default `false`).
        ca: bool,
        /// Optional non-negative `pathLenConstraint`.
        path_len: Option<u64>,
    },
    /// `KeyUsage` (`2.5.29.15`).
    KeyUsage(KeyUsageFlags),
    /// `ExtendedKeyUsage` (`2.5.29.37`).
    ExtendedKeyUsage(Vec<String>),
    /// `SubjectKeyIdentifier` (`2.5.29.14`).
    SubjectKeyIdentifier(Vec<u8>),
    /// `AuthorityKeyIdentifier` (`2.5.29.35`).
    AuthorityKeyIdentifier {
        /// Optional `[0] keyIdentifier`.
        key_identifier: Option<Vec<u8>>,
        /// Optional `[1] authorityCertIssuer` (paired with `serial`).
        authority_cert_issuer: Option<GeneralNames>,
        /// Optional `[2] authorityCertSerialNumber` (paired with `authority_cert_issuer`).
        authority_cert_serial: Option<Asn1Integer>,
    },
    /// `SubjectAlternativeName` (`2.5.29.17`).
    SubjectAltName(GeneralNames),
    /// `IssuerAlternativeName` (`2.5.29.18`).
    IssuerAltName(GeneralNames),
    /// `CertificatePolicies` (`2.5.29.32`).
    CertificatePolicies(Vec<PolicyInformation>),
    /// `PolicyMappings` (`2.5.29.33`).
    PolicyMappings(Vec<PolicyMapping>),
    /// `PolicyConstraints` (`2.5.29.36`).
    PolicyConstraints {
        /// Optional `[0] requireExplicitPolicy`.
        require_explicit_policy: Option<i64>,
        /// Optional `[1] inhibitPolicyMapping`.
        inhibit_policy_mapping: Option<i64>,
    },
    /// `InhibitAnyPolicy` (`2.5.29.54`).
    InhibitAnyPolicy(i64),
    /// `NameConstraints` (`2.5.29.30`).
    NameConstraints {
        /// Optional `[0] permittedSubtrees`.
        permitted: Option<Vec<GeneralSubtree>>,
        /// Optional `[1] excludedSubtrees`.
        excluded: Option<Vec<GeneralSubtree>>,
    },
    /// `CRLDistributionPoints` (`2.5.29.31`).
    CrlDistributionPoints(Vec<DistributionPoint>),
    /// `FreshestCRL` (`2.5.29.46`).
    FreshestCrl(Vec<DistributionPoint>),
    /// `AuthorityInformationAccess` (`1.3.6.1.5.5.7.1.1`).
    AuthorityInfoAccess(Vec<AccessDescription>),
    /// `SubjectInformationAccess` (`1.3.6.1.5.5.7.1.11`).
    SubjectInfoAccess(Vec<AccessDescription>),
    /// `SubjectDirectoryAttributes` (`2.5.29.9`).
    SubjectDirectoryAttributes(Vec<Attribute>),
    /// `AAControls` (`1.3.6.1.5.5.7.1.6`).
    AaControls {
        /// Optional `pathLenConstraint`.
        path_len: Option<i64>,
        /// Optional `[0] permittedAttrs`.
        permitted_attrs: Option<Vec<String>>,
        /// Optional `[1] excludedAttrs`.
        excluded_attrs: Option<Vec<String>>,
        /// `permitUnSpecified` (default `true`).
        permit_unspecified: bool,
    },
    /// `NoRevocationAvailable` (`2.5.29.56`).
    NoRevocationAvailable,
    /// `TargetInformation` (`2.5.29.55`).
    TargetInformation(Vec<Vec<Target>>),
    /// Unrecognized extension storing raw `extnValue` DER bytes verbatim (`UnknownExtension`).
    Unknown(Vec<u8>),
}

/// An X.509 v3 / Attribute Certificate `Extension` (`X509\Certificate\Extension\Extension` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Extension {
    oid: String,
    critical: bool,
    value: ExtensionValue,
}

impl Extension {
    /// Creates an [`Extension`] from its OID, criticality flag, and typed payload.
    #[must_use]
    pub fn new(oid: impl Into<String>, critical: bool, value: ExtensionValue) -> Self {
        Self {
            oid: oid.into(),
            critical,
            value,
        }
    }

    /// Creates a `BasicConstraints` extension.
    #[must_use]
    pub fn basic_constraints(critical: bool, ca: bool, path_len: Option<u64>) -> Self {
        Self::new(
            ext_oid::BASIC_CONSTRAINTS,
            critical,
            ExtensionValue::BasicConstraints { ca, path_len },
        )
    }

    /// Creates a `KeyUsage` extension.
    #[must_use]
    pub fn key_usage(critical: bool, flags: u16) -> Self {
        Self::new(
            ext_oid::KEY_USAGE,
            critical,
            ExtensionValue::KeyUsage(KeyUsageFlags(flags)),
        )
    }

    /// Creates a `SubjectKeyIdentifier` extension.
    #[must_use]
    pub fn subject_key_identifier(critical: bool, key_id: Vec<u8>) -> Self {
        Self::new(
            ext_oid::SUBJECT_KEY_IDENTIFIER,
            critical,
            ExtensionValue::SubjectKeyIdentifier(key_id),
        )
    }

    /// Creates an `AuthorityKeyIdentifier` extension from key identifier bytes.
    #[must_use]
    pub fn authority_key_identifier(critical: bool, key_id: Vec<u8>) -> Self {
        Self::new(
            ext_oid::AUTHORITY_KEY_IDENTIFIER,
            critical,
            ExtensionValue::AuthorityKeyIdentifier {
                key_identifier: Some(key_id),
                authority_cert_issuer: None,
                authority_cert_serial: None,
            },
        )
    }

    /// Decodes an `Extension` from an ASN.1 `Sequence(extnID, [critical], extnValue)`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on malformed extension structure or
    /// payload.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        let (oid_str, critical, raw_val) = match seq {
            [oid_el, val_el] => (
                oid_el.as_oid()?.as_str().to_owned(),
                false,
                val_el.as_octet_string()?,
            ),
            [oid_el, crit_el, val_el] => (
                oid_el.as_oid()?.as_str().to_owned(),
                crit_el.as_bool()?,
                val_el.as_octet_string()?,
            ),
            _ => {
                return Err(PkiError::Asn1Decode(format!(
                    "Extension sequence must have 2 or 3 elements, got {}",
                    seq.len()
                )));
            }
        };
        let value = decode_extension_value(&oid_str, raw_val)?;
        Ok(Self {
            oid: oid_str,
            critical,
            value,
        })
    }

    /// Returns the extension OID string.
    #[must_use]
    pub fn oid(&self) -> &str {
        &self.oid
    }

    /// Returns whether this extension is marked critical.
    #[must_use]
    pub const fn is_critical(&self) -> bool {
        self.critical
    }

    /// Returns the parsed extension value.
    #[must_use]
    pub const fn value(&self) -> &ExtensionValue {
        &self.value
    }

    /// Returns `true` if this is an [`ExtensionValue::Unknown`].
    #[must_use]
    pub const fn is_unknown(&self) -> bool {
        matches!(self.value, ExtensionValue::Unknown(_))
    }

    /// Returns the short extension name matching PHP's `Extension::extensionName()`.
    #[must_use]
    pub fn extension_name(&self) -> &str {
        match self.oid.as_str() {
            ext_oid::SUBJECT_DIRECTORY_ATTRIBUTES => "subjectDirectoryAttributes",
            ext_oid::SUBJECT_KEY_IDENTIFIER => "subjectKeyIdentifier",
            ext_oid::KEY_USAGE => "keyUsage",
            ext_oid::SUBJECT_ALT_NAME => "subjectAltName",
            ext_oid::ISSUER_ALT_NAME => "issuerAltName",
            ext_oid::BASIC_CONSTRAINTS => "basicConstraints",
            ext_oid::NAME_CONSTRAINTS => "nameConstraints",
            ext_oid::CRL_DISTRIBUTION_POINTS => "cRLDistributionPoints",
            ext_oid::CERTIFICATE_POLICIES => "certificatePolicies",
            ext_oid::POLICY_MAPPINGS => "policyMappings",
            ext_oid::AUTHORITY_KEY_IDENTIFIER => "authorityKeyIdentifier",
            ext_oid::POLICY_CONSTRAINTS => "policyConstraints",
            ext_oid::EXT_KEY_USAGE => "extKeyUsage",
            ext_oid::FRESHEST_CRL => "freshestCRL",
            ext_oid::INHIBIT_ANY_POLICY => "inhibitAnyPolicy",
            ext_oid::TARGET_INFORMATION => "targetInformation",
            ext_oid::NO_REV_AVAIL => "noRevAvail",
            ext_oid::AUTHORITY_INFO_ACCESS => "authorityInfoAccess",
            ext_oid::AA_CONTROLS => "aaControls",
            ext_oid::SUBJECT_INFO_ACCESS => "subjectInfoAccess",
            _ => &self.oid,
        }
    }

    /// Returns the PHP class short name for conformance reporting.
    #[must_use]
    pub const fn php_class_name(&self) -> &'static str {
        match self.value {
            ExtensionValue::BasicConstraints { .. } => "BasicConstraintsExtension",
            ExtensionValue::KeyUsage(_) => "KeyUsageExtension",
            ExtensionValue::ExtendedKeyUsage(_) => "ExtendedKeyUsageExtension",
            ExtensionValue::SubjectKeyIdentifier(_) => "SubjectKeyIdentifierExtension",
            ExtensionValue::AuthorityKeyIdentifier { .. } => "AuthorityKeyIdentifierExtension",
            ExtensionValue::SubjectAltName(_) => "SubjectAlternativeNameExtension",
            ExtensionValue::IssuerAltName(_) => "IssuerAlternativeNameExtension",
            ExtensionValue::CertificatePolicies(_) => "CertificatePoliciesExtension",
            ExtensionValue::PolicyMappings(_) => "PolicyMappingsExtension",
            ExtensionValue::PolicyConstraints { .. } => "PolicyConstraintsExtension",
            ExtensionValue::InhibitAnyPolicy(_) => "InhibitAnyPolicyExtension",
            ExtensionValue::NameConstraints { .. } => "NameConstraintsExtension",
            ExtensionValue::CrlDistributionPoints(_) => "CRLDistributionPointsExtension",
            ExtensionValue::FreshestCrl(_) => "FreshestCRLExtension",
            ExtensionValue::AuthorityInfoAccess(_) => "AuthorityInformationAccessExtension",
            ExtensionValue::SubjectInfoAccess(_) => "SubjectInformationAccessExtension",
            ExtensionValue::SubjectDirectoryAttributes(_) => "SubjectDirectoryAttributesExtension",
            ExtensionValue::AaControls { .. } => "AAControlsExtension",
            ExtensionValue::NoRevocationAvailable => "NoRevocationAvailableExtension",
            ExtensionValue::TargetInformation(_) => "TargetInformationExtension",
            ExtensionValue::Unknown(_) => "UnknownExtension",
        }
    }

    /// Encodes this extension as an ASN.1 `Sequence` (omitting `critical` when `false`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on invalid extension values.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = vec![Element::ObjectIdentifier(ObjectIdentifier::new(&self.oid)?)];
        if self.critical {
            items.push(Element::Boolean(true));
        }
        let val_bytes = encode_extension_value(&self.value)?;
        items.push(Element::OctetString(val_bytes));
        Ok(Element::Sequence(items))
    }

    /// Encodes this extension to DER octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.to_asn1()?.to_der())
    }
}

fn decode_extension_value(oid_str: &str, raw: &[u8]) -> Result<ExtensionValue> {
    if !matches!(
        oid_str,
        ext_oid::BASIC_CONSTRAINTS
            | ext_oid::KEY_USAGE
            | ext_oid::EXT_KEY_USAGE
            | ext_oid::SUBJECT_KEY_IDENTIFIER
            | ext_oid::AUTHORITY_KEY_IDENTIFIER
            | ext_oid::SUBJECT_ALT_NAME
            | ext_oid::ISSUER_ALT_NAME
            | ext_oid::CERTIFICATE_POLICIES
            | ext_oid::POLICY_MAPPINGS
            | ext_oid::POLICY_CONSTRAINTS
            | ext_oid::INHIBIT_ANY_POLICY
            | ext_oid::NAME_CONSTRAINTS
            | ext_oid::CRL_DISTRIBUTION_POINTS
            | ext_oid::FRESHEST_CRL
            | ext_oid::AUTHORITY_INFO_ACCESS
            | ext_oid::SUBJECT_INFO_ACCESS
            | ext_oid::SUBJECT_DIRECTORY_ATTRIBUTES
            | ext_oid::AA_CONTROLS
            | ext_oid::NO_REV_AVAIL
            | ext_oid::TARGET_INFORMATION
    ) {
        return Ok(ExtensionValue::Unknown(raw.to_vec()));
    }

    let el = Element::from_der_exact(raw)?;
    match oid_str {
        ext_oid::BASIC_CONSTRAINTS => {
            let seq = el.as_sequence()?;
            let mut idx = 0usize;
            let mut ca = false;
            let mut path_len = None;
            if let Some(Element::Boolean(b)) = seq.get(idx) {
                ca = *b;
                idx += 1;
            }
            if let Some(Element::Integer(i)) = seq.get(idx) {
                let v = i.to_i64()?;
                if v < 0 {
                    return Err(PkiError::X509(
                        "BasicConstraints pathLenConstraint cannot be negative".into(),
                    ));
                }
                path_len = Some(v as u64);
                idx += 1;
            }
            if idx != seq.len() {
                return Err(PkiError::Asn1Decode(
                    "unexpected trailing elements in BasicConstraints".into(),
                ));
            }
            Ok(ExtensionValue::BasicConstraints { ca, path_len })
        }
        ext_oid::KEY_USAGE => {
            let bs = el.as_bit_string()?;
            let flags = Flags::from_bit_string(bs, 9);
            Ok(ExtensionValue::KeyUsage(KeyUsageFlags(
                flags.as_u64().unwrap_or(0) as u16,
            )))
        }
        ext_oid::EXT_KEY_USAGE => {
            let seq = el.as_sequence()?;
            let mut purposes = Vec::with_capacity(seq.len());
            for item in seq {
                purposes.push(item.as_oid()?.as_str().to_owned());
            }
            Ok(ExtensionValue::ExtendedKeyUsage(purposes))
        }
        ext_oid::SUBJECT_KEY_IDENTIFIER => Ok(ExtensionValue::SubjectKeyIdentifier(
            el.as_octet_string()?.to_vec(),
        )),
        ext_oid::AUTHORITY_KEY_IDENTIFIER => {
            let seq = el.as_sequence()?;
            assert_tagged_fields(seq, "AuthorityKeyIdentifier", 0, &[0, 1, 2])?;
            let mut key_id = None;
            let mut issuer = None;
            let mut serial = None;
            for item in seq {
                let t = item.expect_context_tagged(None)?;
                match t.tag {
                    0 => key_id = Some(t.as_implicit(tag::OCTET_STRING)?.as_octet_string()?.to_vec()),
                    1 => issuer = Some(GeneralNames::from_asn1(&t.as_implicit(tag::SEQUENCE)?)?),
                    2 => serial = Some(decode_serial_number(&t.as_implicit(tag::INTEGER)?)?),
                    _ => {}
                }
            }
            if issuer.is_some() != serial.is_some() {
                return Err(PkiError::X509(
                    "AuthorityKeyIdentifier issuer and serial must both be present or both absent".into(),
                ));
            }
            Ok(ExtensionValue::AuthorityKeyIdentifier {
                key_identifier: key_id,
                authority_cert_issuer: issuer,
                authority_cert_serial: serial,
            })
        }
        ext_oid::SUBJECT_ALT_NAME => Ok(ExtensionValue::SubjectAltName(GeneralNames::from_asn1(&el)?)),
        ext_oid::ISSUER_ALT_NAME => Ok(ExtensionValue::IssuerAltName(GeneralNames::from_asn1(&el)?)),
        ext_oid::CERTIFICATE_POLICIES => {
            let seq = el.as_sequence()?;
            if seq.is_empty() {
                return Err(PkiError::X509("CertificatePolicies cannot be empty".into()));
            }
            let mut seen = HashSet::new();
            let mut policies = Vec::with_capacity(seq.len());
            for item in seq {
                let pi_seq = item.as_sequence()?;
                if pi_seq.is_empty() || pi_seq.len() > 2 {
                    return Err(PkiError::Asn1Decode(
                        "PolicyInformation must have 1 or 2 elements".into(),
                    ));
                }
                let p_oid = pi_seq[0].as_oid()?.as_str().to_owned();
                if !seen.insert(p_oid.clone()) {
                    return Err(PkiError::X509(format!(
                        "duplicate policy OID in CertificatePolicies: {p_oid}"
                    )));
                }
                let mut qualifiers = Vec::new();
                if let Some(q_el) = pi_seq.get(1) {
                    for q in q_el.as_sequence()? {
                        qualifiers.push(PolicyQualifier::from_asn1(q)?);
                    }
                }
                policies.push(PolicyInformation {
                    oid: p_oid,
                    qualifiers,
                });
            }
            Ok(ExtensionValue::CertificatePolicies(policies))
        }
        ext_oid::POLICY_MAPPINGS => {
            let seq = el.as_sequence()?;
            if seq.is_empty() {
                return Err(PkiError::X509("PolicyMappings cannot be empty".into()));
            }
            let mut mappings = Vec::with_capacity(seq.len());
            for item in seq {
                let m = item.as_sequence()?;
                if m.len() != 2 {
                    return Err(PkiError::X509("PolicyMapping must have 2 elements".into()));
                }
                mappings.push(PolicyMapping {
                    issuer_domain_policy: m[0].as_oid()?.as_str().to_owned(),
                    subject_domain_policy: m[1].as_oid()?.as_str().to_owned(),
                });
            }
            Ok(ExtensionValue::PolicyMappings(mappings))
        }
        ext_oid::POLICY_CONSTRAINTS => {
            let seq = el.as_sequence()?;
            assert_tagged_fields(seq, "PolicyConstraints", 0, &[0, 1])?;
            let mut req = None;
            let mut inh = None;
            for item in seq {
                let t = item.expect_context_tagged(None)?;
                match t.tag {
                    0 => req = Some(t.as_implicit(tag::INTEGER)?.as_integer()?.to_i64()?),
                    1 => inh = Some(t.as_implicit(tag::INTEGER)?.as_integer()?.to_i64()?),
                    _ => {}
                }
            }
            Ok(ExtensionValue::PolicyConstraints {
                require_explicit_policy: req,
                inhibit_policy_mapping: inh,
            })
        }
        ext_oid::INHIBIT_ANY_POLICY => Ok(ExtensionValue::InhibitAnyPolicy(el.as_integer()?.to_i64()?)),
        ext_oid::NAME_CONSTRAINTS => {
            let seq = el.as_sequence()?;
            assert_tagged_fields(seq, "NameConstraints", 0, &[0, 1])?;
            let mut permitted = None;
            let mut excluded = None;
            for item in seq {
                let t = item.expect_context_tagged(None)?;
                let sub_seq = t.as_implicit(tag::SEQUENCE)?;
                let subs = sub_seq.as_sequence()?;
                if subs.is_empty() {
                    return Err(PkiError::X509("GeneralSubtrees cannot be empty".into()));
                }
                let mut parsed = Vec::with_capacity(subs.len());
                for s in subs {
                    parsed.push(GeneralSubtree::from_asn1(s)?);
                }
                match t.tag {
                    0 => permitted = Some(parsed),
                    1 => excluded = Some(parsed),
                    _ => {}
                }
            }
            Ok(ExtensionValue::NameConstraints { permitted, excluded })
        }
        ext_oid::CRL_DISTRIBUTION_POINTS | ext_oid::FRESHEST_CRL => {
            let seq = el.as_sequence()?;
            if seq.is_empty() {
                return Err(PkiError::X509("CRLDistributionPoints cannot be empty".into()));
            }
            let mut dps = Vec::with_capacity(seq.len());
            for item in seq {
                let dp_seq = item.as_sequence()?;
                assert_tagged_fields(dp_seq, "DistributionPoint", 0, &[0, 1, 2])?;
                let mut name = None;
                let mut reasons = None;
                let mut crl_issuer = None;
                for f in dp_seq {
                    let t = f.expect_context_tagged(None)?;
                    match t.tag {
                        0 => {
                            let inner = t.as_explicit()?;
                            let inner_t = inner.expect_context_tagged(None)?;
                            name = match inner_t.tag {
                                0 => Some(DistributionPointName::FullName(GeneralNames::from_asn1(
                                    &inner_t.as_implicit(tag::SEQUENCE)?,
                                )?)),
                                1 => Some(DistributionPointName::RelativeName(Rdn::from_asn1(
                                    &inner_t.as_implicit(tag::SET)?,
                                )?)),
                                other => {
                                    return Err(PkiError::X509(format!(
                                        "unknown DistributionPointName tag [{other}]"
                                    )));
                                }
                            };
                        }
                        1 => {
                            let bs = t.as_implicit(tag::BIT_STRING)?.as_bit_string()?.clone();
                            let flags = Flags::from_bit_string(&bs, 9);
                            reasons = Some(flags.as_u64().unwrap_or(0) as u16);
                        }
                        2 => {
                            crl_issuer = Some(GeneralNames::from_asn1(&t.as_implicit(tag::SEQUENCE)?)?);
                        }
                        _ => {}
                    }
                }
                dps.push(DistributionPoint {
                    name,
                    reasons,
                    crl_issuer,
                });
            }
            if oid_str == ext_oid::FRESHEST_CRL {
                Ok(ExtensionValue::FreshestCrl(dps))
            } else {
                Ok(ExtensionValue::CrlDistributionPoints(dps))
            }
        }
        ext_oid::AUTHORITY_INFO_ACCESS | ext_oid::SUBJECT_INFO_ACCESS => {
            let seq = el.as_sequence()?;
            let mut descs = Vec::with_capacity(seq.len());
            for item in seq {
                let ad = item.as_sequence()?;
                if ad.len() != 2 {
                    return Err(PkiError::X509("AccessDescription must have 2 elements".into()));
                }
                descs.push(AccessDescription {
                    access_method: ad[0].as_oid()?.as_str().to_owned(),
                    access_location: GeneralName::from_asn1(&ad[1])?,
                });
            }
            if oid_str == ext_oid::AUTHORITY_INFO_ACCESS {
                Ok(ExtensionValue::AuthorityInfoAccess(descs))
            } else {
                Ok(ExtensionValue::SubjectInfoAccess(descs))
            }
        }
        ext_oid::SUBJECT_DIRECTORY_ATTRIBUTES => {
            let seq = el.as_sequence()?;
            if seq.is_empty() {
                return Err(PkiError::X509(
                    "SubjectDirectoryAttributes cannot be empty".into(),
                ));
            }
            let mut attrs = Vec::with_capacity(seq.len());
            for item in seq {
                attrs.push(Attribute::from_asn1(item)?);
            }
            Ok(ExtensionValue::SubjectDirectoryAttributes(attrs))
        }
        ext_oid::AA_CONTROLS => {
            let seq = el.as_sequence()?;
            let mut idx = 0usize;
            let mut path_len = None;
            let mut permitted_attrs = None;
            let mut excluded_attrs = None;
            let mut permit_unspecified = true;
            if let Some(Element::Integer(i)) = seq.get(idx) {
                path_len = Some(i.to_i64()?);
                idx += 1;
            }
            while idx < seq.len() {
                match &seq[idx] {
                    Element::Tagged(t) if t.tag == 0 => {
                        let s = t.as_implicit(tag::SEQUENCE)?;
                        let mut oids = Vec::new();
                        for o in s.as_sequence()? {
                            oids.push(o.as_oid()?.as_str().to_owned());
                        }
                        permitted_attrs = Some(oids);
                    }
                    Element::Tagged(t) if t.tag == 1 => {
                        let s = t.as_implicit(tag::SEQUENCE)?;
                        let mut oids = Vec::new();
                        for o in s.as_sequence()? {
                            oids.push(o.as_oid()?.as_str().to_owned());
                        }
                        excluded_attrs = Some(oids);
                    }
                    Element::Boolean(b) => {
                        permit_unspecified = *b;
                    }
                    _ => return Err(PkiError::X509("unexpected element in AAControls".into())),
                }
                idx += 1;
            }
            Ok(ExtensionValue::AaControls {
                path_len,
                permitted_attrs,
                excluded_attrs,
                permit_unspecified,
            })
        }
        ext_oid::NO_REV_AVAIL => {
            el.expect_null()?;
            Ok(ExtensionValue::NoRevocationAvailable)
        }
        ext_oid::TARGET_INFORMATION => {
            let outer = el.as_sequence()?;
            let mut groups = Vec::with_capacity(outer.len());
            for targets_el in outer {
                let inner = targets_el.as_sequence()?;
                let mut targets = Vec::with_capacity(inner.len());
                for t_el in inner {
                    let t = t_el.expect_context_tagged(None)?;
                    match t.tag {
                        0 => targets.push(Target::TargetName(GeneralName::from_asn1(&t.as_explicit()?)?)),
                        1 => targets.push(Target::TargetGroup(GeneralName::from_asn1(&t.as_explicit()?)?)),
                        2 => return Err(PkiError::X509("targetCert is not supported".into())),
                        other => {
                            return Err(PkiError::X509(format!("unknown Target choice tag [{other}]")));
                        }
                    }
                }
                groups.push(targets);
            }
            Ok(ExtensionValue::TargetInformation(groups))
        }
        _ => Ok(ExtensionValue::Unknown(raw.to_vec())),
    }
}

fn encode_extension_value(value: &ExtensionValue) -> Result<Vec<u8>> {
    match value {
        ExtensionValue::Unknown(raw) => Ok(raw.clone()),
        ExtensionValue::BasicConstraints { ca, path_len } => {
            let mut items = Vec::new();
            if *ca {
                items.push(Element::Boolean(true));
            }
            if let Some(pl) = path_len {
                items.push(Element::Integer(Asn1Integer::from_i64(*pl as i64)));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::KeyUsage(ku) => {
            let flags = Flags::new(num_bigint::BigUint::from(ku.0), 9);
            let bs = flags.to_bit_string().without_trailing_zeroes();
            Ok(Element::BitString(bs).to_der())
        }
        ExtensionValue::ExtendedKeyUsage(oids) => {
            let mut els = Vec::with_capacity(oids.len());
            for o in oids {
                els.push(Element::ObjectIdentifier(ObjectIdentifier::new(o)?));
            }
            Ok(Element::Sequence(els).to_der())
        }
        ExtensionValue::SubjectKeyIdentifier(kid) => Ok(Element::OctetString(kid.clone()).to_der()),
        ExtensionValue::AuthorityKeyIdentifier {
            key_identifier,
            authority_cert_issuer,
            authority_cert_serial,
        } => {
            if authority_cert_issuer.is_some() != authority_cert_serial.is_some() {
                return Err(PkiError::X509(
                    "AuthorityKeyIdentifier issuer and serial must both be present or both absent".into(),
                ));
            }
            let mut items = Vec::new();
            if let Some(kid) = key_identifier {
                let el = Element::OctetString(kid.clone());
                items.push(Element::Tagged(TaggedElement::implicit_context(0, &el)));
            }
            if let Some(iss) = authority_cert_issuer {
                let el = iss.to_asn1()?;
                items.push(Element::Tagged(TaggedElement::implicit_context(1, &el)));
            }
            if let Some(ser) = authority_cert_serial {
                let el = Element::Integer(ser.clone());
                items.push(Element::Tagged(TaggedElement::implicit_context(2, &el)));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::SubjectAltName(gns) | ExtensionValue::IssuerAltName(gns) => {
            Ok(gns.to_asn1()?.to_der())
        }
        ExtensionValue::CertificatePolicies(policies) => {
            if policies.is_empty() {
                return Err(PkiError::X509("CertificatePolicies cannot be empty".into()));
            }
            let mut items = Vec::with_capacity(policies.len());
            for pi in policies {
                let mut pi_els = vec![Element::ObjectIdentifier(ObjectIdentifier::new(&pi.oid)?)];
                if !pi.qualifiers.is_empty() {
                    let mut qs = Vec::with_capacity(pi.qualifiers.len());
                    for q in &pi.qualifiers {
                        qs.push(q.to_asn1()?);
                    }
                    pi_els.push(Element::Sequence(qs));
                }
                items.push(Element::Sequence(pi_els));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::PolicyMappings(mappings) => {
            if mappings.is_empty() {
                return Err(PkiError::X509("PolicyMappings cannot be empty".into()));
            }
            let mut items = Vec::with_capacity(mappings.len());
            for m in mappings {
                items.push(Element::Sequence(vec![
                    Element::ObjectIdentifier(ObjectIdentifier::new(&m.issuer_domain_policy)?),
                    Element::ObjectIdentifier(ObjectIdentifier::new(&m.subject_domain_policy)?),
                ]));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::PolicyConstraints {
            require_explicit_policy,
            inhibit_policy_mapping,
        } => {
            let mut items = Vec::new();
            if let Some(req) = require_explicit_policy {
                let el = Element::Integer(Asn1Integer::from_i64(*req));
                items.push(Element::Tagged(TaggedElement::implicit_context(0, &el)));
            }
            if let Some(inh) = inhibit_policy_mapping {
                let el = Element::Integer(Asn1Integer::from_i64(*inh));
                items.push(Element::Tagged(TaggedElement::implicit_context(1, &el)));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::InhibitAnyPolicy(skip) => Ok(Element::Integer(Asn1Integer::from_i64(*skip)).to_der()),
        ExtensionValue::NameConstraints { permitted, excluded } => {
            let mut items = Vec::new();
            if let Some(p) = permitted {
                if p.is_empty() {
                    return Err(PkiError::X509("GeneralSubtrees cannot be empty".into()));
                }
                let mut els = Vec::with_capacity(p.len());
                for s in p {
                    els.push(s.to_asn1()?);
                }
                let seq = Element::Sequence(els);
                items.push(Element::Tagged(TaggedElement::implicit_context(0, &seq)));
            }
            if let Some(e) = excluded {
                if e.is_empty() {
                    return Err(PkiError::X509("GeneralSubtrees cannot be empty".into()));
                }
                let mut els = Vec::with_capacity(e.len());
                for s in e {
                    els.push(s.to_asn1()?);
                }
                let seq = Element::Sequence(els);
                items.push(Element::Tagged(TaggedElement::implicit_context(1, &seq)));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::CrlDistributionPoints(dps) | ExtensionValue::FreshestCrl(dps) => {
            if dps.is_empty() {
                return Err(PkiError::X509("CRLDistributionPoints cannot be empty".into()));
            }
            let mut items = Vec::with_capacity(dps.len());
            for dp in dps {
                let mut dp_els = Vec::new();
                if let Some(ref name) = dp.name {
                    let choice = match name {
                        DistributionPointName::FullName(gns) => {
                            let s = gns.to_asn1()?;
                            Element::Tagged(TaggedElement::implicit_context(0, &s))
                        }
                        DistributionPointName::RelativeName(rdn) => {
                            let s = rdn.to_asn1()?;
                            Element::Tagged(TaggedElement::implicit_context(1, &s))
                        }
                    };
                    dp_els.push(Element::Tagged(TaggedElement::explicit_context(0, &choice)));
                }
                if let Some(r) = dp.reasons {
                    let flags = Flags::new(num_bigint::BigUint::from(r), 9);
                    let bs = Element::BitString(flags.to_bit_string().without_trailing_zeroes());
                    dp_els.push(Element::Tagged(TaggedElement::implicit_context(1, &bs)));
                }
                if let Some(ref issuer) = dp.crl_issuer {
                    let s = issuer.to_asn1()?;
                    dp_els.push(Element::Tagged(TaggedElement::implicit_context(2, &s)));
                }
                items.push(Element::Sequence(dp_els));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::AuthorityInfoAccess(ads) | ExtensionValue::SubjectInfoAccess(ads) => {
            let mut items = Vec::with_capacity(ads.len());
            for ad in ads {
                items.push(Element::Sequence(vec![
                    Element::ObjectIdentifier(ObjectIdentifier::new(&ad.access_method)?),
                    ad.access_location.to_asn1()?,
                ]));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::SubjectDirectoryAttributes(attrs) => {
            if attrs.is_empty() {
                return Err(PkiError::X509(
                    "SubjectDirectoryAttributes cannot be empty".into(),
                ));
            }
            let mut items = Vec::with_capacity(attrs.len());
            for a in attrs {
                items.push(a.to_asn1()?);
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::AaControls {
            path_len,
            permitted_attrs,
            excluded_attrs,
            permit_unspecified,
        } => {
            let mut items = Vec::new();
            if let Some(pl) = path_len {
                items.push(Element::Integer(Asn1Integer::from_i64(*pl)));
            }
            if let Some(pa) = permitted_attrs {
                let mut oids = Vec::with_capacity(pa.len());
                for o in pa {
                    oids.push(Element::ObjectIdentifier(ObjectIdentifier::new(o)?));
                }
                let seq = Element::Sequence(oids);
                items.push(Element::Tagged(TaggedElement::implicit_context(0, &seq)));
            }
            if let Some(ea) = excluded_attrs {
                let mut oids = Vec::with_capacity(ea.len());
                for o in ea {
                    oids.push(Element::ObjectIdentifier(ObjectIdentifier::new(o)?));
                }
                let seq = Element::Sequence(oids);
                items.push(Element::Tagged(TaggedElement::implicit_context(1, &seq)));
            }
            if !*permit_unspecified {
                items.push(Element::Boolean(false));
            }
            Ok(Element::Sequence(items).to_der())
        }
        ExtensionValue::NoRevocationAvailable => Ok(Element::Null.to_der()),
        ExtensionValue::TargetInformation(groups) => {
            let mut outer = Vec::with_capacity(groups.len());
            for group in groups {
                let mut inner = Vec::with_capacity(group.len());
                for t in group {
                    let el = match t {
                        Target::TargetName(g) => {
                            Element::Tagged(TaggedElement::explicit_context(0, &g.to_asn1()?))
                        }
                        Target::TargetGroup(g) => {
                            Element::Tagged(TaggedElement::explicit_context(1, &g.to_asn1()?))
                        }
                    };
                    inner.push(el);
                }
                outer.push(Element::Sequence(inner));
            }
            Ok(Element::Sequence(outer).to_der())
        }
    }
}

/// Ordered collection of X.509 extensions rejecting duplicate OIDs (`X509\Certificate\Extensions`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Extensions {
    extensions: Vec<Extension>,
}

impl Extensions {
    /// Creates an `Extensions` collection, deduplicating by OID (later overwrites earlier,
    /// matching `Extensions::withExtensions`).
    #[must_use]
    pub fn new(extensions: Vec<Extension>) -> Self {
        let mut out: Vec<Extension> = Vec::new();
        for ext in extensions {
            if let Some(pos) = out.iter().position(|e| e.oid() == ext.oid()) {
                out[pos] = ext;
            } else {
                out.push(ext);
            }
        }
        Self { extensions: out }
    }

    /// Decodes `Extensions ::= SEQUENCE OF Extension`, rejecting duplicate OIDs (RFC 5280 §4.2).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] or [`PkiError::Asn1Decode`] if duplicate OIDs or malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        let mut seen = HashSet::new();
        let mut extensions = Vec::with_capacity(seq.len());
        for item in seq {
            let ext = Extension::from_asn1(item)?;
            if !seen.insert(ext.oid().to_owned()) {
                return Err(PkiError::X509(format!("duplicate extension OID: {}", ext.oid())));
            }
            extensions.push(ext);
        }
        Ok(Self { extensions })
    }

    /// Returns all extensions in insertion/encoded order.
    #[must_use]
    pub fn all(&self) -> &[Extension] {
        &self.extensions
    }

    /// Returns `true` if empty.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.extensions.is_empty()
    }

    /// Returns the number of extensions.
    #[must_use]
    pub fn len(&self) -> usize {
        self.extensions.len()
    }

    /// Looks up an extension by OID.
    #[must_use]
    pub fn get(&self, oid_str: &str) -> Option<&Extension> {
        self.extensions.iter().find(|e| e.oid() == oid_str)
    }

    /// Returns `true` if an extension with `oid_str` is present.
    #[must_use]
    pub fn has(&self, oid_str: &str) -> bool {
        self.get(oid_str).is_some()
    }

    /// Returns a copy with additional extensions added (overwriting matching OIDs).
    #[must_use]
    pub fn with_additional(&self, extra: impl IntoIterator<Item = Extension>) -> Self {
        let mut all = self.extensions.clone();
        all.extend(extra);
        Self::new(all)
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut els = Vec::with_capacity(self.extensions.len());
        for ext in &self.extensions {
            els.push(ext.to_asn1()?);
        }
        Ok(Element::Sequence(els))
    }
}
