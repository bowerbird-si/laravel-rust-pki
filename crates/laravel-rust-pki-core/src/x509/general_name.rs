//! X.509 `GeneralName` and `GeneralNames` (RFC 5280 §4.2.1.6; `X509\GeneralName\*` in PHP).

use std::fmt;
use std::net::{Ipv4Addr, Ipv6Addr};

use crate::asn1::{Element, ObjectIdentifier, TaggedElement, tag};
use crate::error::{PkiError, Result};
use crate::x501::Name;

/// Maximum length of a DNS name in octets (`DNSName::MAX_DNS_NAME_LENGTH = 255` in PHP).
pub const MAX_DNS_NAME_LENGTH: usize = 255;

/// `GeneralName` context-specific choice tags (`GeneralName::TAG_*` in PHP).
pub mod gn_tag {
    /// `[0] OtherName`.
    pub const OTHER_NAME: u64 = 0;
    /// `[1] rfc822Name`.
    pub const RFC822_NAME: u64 = 1;
    /// `[2] dNSName`.
    pub const DNS_NAME: u64 = 2;
    /// `[3] x400Address`.
    pub const X400_ADDRESS: u64 = 3;
    /// `[4] directoryName`.
    pub const DIRECTORY_NAME: u64 = 4;
    /// `[5] ediPartyName`.
    pub const EDI_PARTY_NAME: u64 = 5;
    /// `[6] uniformResourceIdentifier`.
    pub const URI: u64 = 6;
    /// `[7] iPAddress`.
    pub const IP_ADDRESS: u64 = 7;
    /// `[8] registeredID`.
    pub const REGISTERED_ID: u64 = 8;
}

/// An X.509 `GeneralName` choice (`X509\GeneralName\GeneralName` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum GeneralName {
    /// `[0] IMPLICIT OtherName ::= SEQUENCE { type-id OID, value [0] EXPLICIT ANY }`.
    OtherName {
        /// `type-id` OID.
        type_id: String,
        /// Wrapped value element.
        value: Element,
    },
    /// `[1] IMPLICIT IA5String` (`RFC822Name`).
    Rfc822Name(String),
    /// `[2] IMPLICIT IA5String` (`DNSName`, max 255 bytes).
    DnsName(String),
    /// `[3] IMPLICIT ORAddress` (`X400Address`, raw `Sequence`).
    X400Address(Element),
    /// `[4] EXPLICIT Name` (`DirectoryName`).
    DirectoryName(Name),
    /// `[5] IMPLICIT EDIPartyName` (raw `Sequence`).
    EdiPartyName(Element),
    /// `[6] IMPLICIT IA5String` (`UniformResourceIdentifier`).
    Uri(String),
    /// `[7] IMPLICIT OCTET STRING` IPv4 address with optional subnet mask (`IPv4Address`).
    Ipv4 {
        /// IPv4 address.
        addr: Ipv4Addr,
        /// Optional subnet mask (required in `NameConstraints` subtrees).
        mask: Option<Ipv4Addr>,
    },
    /// `[7] IMPLICIT OCTET STRING` IPv6 address with optional subnet mask (`IPv6Address`).
    Ipv6 {
        /// IPv6 address.
        addr: Ipv6Addr,
        /// Optional subnet mask (required in `NameConstraints` subtrees).
        mask: Option<Ipv6Addr>,
    },
    /// `[8] IMPLICIT OBJECT IDENTIFIER` (`RegisteredID`).
    RegisteredId(String),
}

impl GeneralName {
    /// Creates a validated `RFC822Name` (rejecting ASCII control characters).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if non-ASCII or contains control characters.
    pub fn rfc822(email: impl Into<String>) -> Result<Self> {
        let s = email.into();
        assert_valid_ia5_no_control(&s, "RFC822Name")?;
        Ok(Self::Rfc822Name(s))
    }

    /// Creates a validated `DNSName` (rejecting control characters and lengths > 255).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if non-ASCII, contains control chars, or exceeds 255 octets.
    pub fn dns(name: impl Into<String>) -> Result<Self> {
        let s = name.into();
        assert_valid_ia5_no_control(&s, "DNSName")?;
        if s.len() > MAX_DNS_NAME_LENGTH {
            return Err(PkiError::X509(format!(
                "DNSName length {} exceeds maximum {MAX_DNS_NAME_LENGTH}",
                s.len()
            )));
        }
        Ok(Self::DnsName(s))
    }

    /// Creates a validated `UniformResourceIdentifier` (rejecting control characters).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if non-ASCII or contains control characters.
    pub fn uri(uri: impl Into<String>) -> Result<Self> {
        let s = uri.into();
        assert_valid_ia5_no_control(&s, "UniformResourceIdentifier")?;
        Ok(Self::Uri(s))
    }

    /// Creates a `DirectoryName` by parsing an RFC 2253 DN string.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if DN parsing fails.
    pub fn directory_name_str(dn: &str) -> Result<Self> {
        Ok(Self::DirectoryName(Name::from_str_dn(dn)?))
    }

    /// Decodes a `GeneralName` from a context-specific tagged ASN.1 element.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] on unknown tag or invalid content.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let t = el.expect_context_tagged(None)?;
        match t.tag {
            gn_tag::OTHER_NAME => {
                let seq_el = t.as_implicit(tag::SEQUENCE)?;
                let seq = seq_el.as_sequence()?;
                if seq.len() != 2 {
                    return Err(PkiError::X509("OtherName must have 2 elements".into()));
                }
                let type_id = seq[0].as_oid()?.as_str().to_owned();
                let value = seq[1].expect_context_tagged(Some(0))?.as_explicit()?;
                Ok(Self::OtherName { type_id, value })
            }
            gn_tag::RFC822_NAME => {
                let s = t.as_implicit(tag::IA5_STRING)?.as_utf8_str()?;
                Self::rfc822(s)
            }
            gn_tag::DNS_NAME => {
                let s = t.as_implicit(tag::IA5_STRING)?.as_utf8_str()?;
                Self::dns(s)
            }
            gn_tag::X400_ADDRESS => {
                let seq = t.as_implicit(tag::SEQUENCE)?;
                Ok(Self::X400Address(seq))
            }
            gn_tag::DIRECTORY_NAME => {
                let inner = t.as_explicit()?;
                Ok(Self::DirectoryName(Name::from_asn1(&inner)?))
            }
            gn_tag::EDI_PARTY_NAME => {
                let seq = t.as_implicit(tag::SEQUENCE)?;
                Ok(Self::EdiPartyName(seq))
            }
            gn_tag::URI => {
                let s = t.as_implicit(tag::IA5_STRING)?.as_utf8_str()?;
                Self::uri(s)
            }
            gn_tag::IP_ADDRESS => {
                let octets_el = t.as_implicit(tag::OCTET_STRING)?;
                let b = octets_el.as_octet_string()?;
                match b.len() {
                    4 => Ok(Self::Ipv4 {
                        addr: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                        mask: None,
                    }),
                    8 => Ok(Self::Ipv4 {
                        addr: Ipv4Addr::new(b[0], b[1], b[2], b[3]),
                        mask: Some(Ipv4Addr::new(b[4], b[5], b[6], b[7])),
                    }),
                    16 => {
                        let arr: [u8; 16] = b
                            .try_into()
                            .map_err(|_| PkiError::X509("invalid IPv6 length".into()))?;
                        Ok(Self::Ipv6 {
                            addr: Ipv6Addr::from(arr),
                            mask: None,
                        })
                    }
                    32 => {
                        let a: [u8; 16] = b[0..16]
                            .try_into()
                            .map_err(|_| PkiError::X509("invalid IPv6 length".into()))?;
                        let m: [u8; 16] = b[16..32]
                            .try_into()
                            .map_err(|_| PkiError::X509("invalid IPv6 mask length".into()))?;
                        Ok(Self::Ipv6 {
                            addr: Ipv6Addr::from(a),
                            mask: Some(Ipv6Addr::from(m)),
                        })
                    }
                    other => Err(PkiError::X509(format!(
                        "invalid IPAddress length {other} (expected 4, 8, 16, or 32)"
                    ))),
                }
            }
            gn_tag::REGISTERED_ID => {
                let oid_el = t.as_implicit(tag::OBJECT_IDENTIFIER)?;
                Ok(Self::RegisteredId(oid_el.as_oid()?.as_str().to_owned()))
            }
            other => Err(PkiError::X509(format!("unsupported GeneralName tag [{other}]"))),
        }
    }

    /// Returns the context-specific tag number (`0..=8`).
    #[must_use]
    pub const fn tag(&self) -> u64 {
        match self {
            Self::OtherName { .. } => gn_tag::OTHER_NAME,
            Self::Rfc822Name(_) => gn_tag::RFC822_NAME,
            Self::DnsName(_) => gn_tag::DNS_NAME,
            Self::X400Address(_) => gn_tag::X400_ADDRESS,
            Self::DirectoryName(_) => gn_tag::DIRECTORY_NAME,
            Self::EdiPartyName(_) => gn_tag::EDI_PARTY_NAME,
            Self::Uri(_) => gn_tag::URI,
            Self::Ipv4 { .. } | Self::Ipv6 { .. } => gn_tag::IP_ADDRESS,
            Self::RegisteredId(_) => gn_tag::REGISTERED_ID,
        }
    }

    /// Returns the PHP class short name for conformance reporting.
    #[must_use]
    pub const fn php_class_name(&self) -> &'static str {
        match self {
            Self::OtherName { .. } => "OtherName",
            Self::Rfc822Name(_) => "RFC822Name",
            Self::DnsName(_) => "DNSName",
            Self::X400Address(_) => "X400Address",
            Self::DirectoryName(_) => "DirectoryName",
            Self::EdiPartyName(_) => "EDIPartyName",
            Self::Uri(_) => "UniformResourceIdentifier",
            Self::Ipv4 { .. } => "IPv4Address",
            Self::Ipv6 { .. } => "IPv6Address",
            Self::RegisteredId(_) => "RegisteredID",
        }
    }

    /// Returns `true` if this is an `IPAddress` without a subnet mask.
    #[must_use]
    pub const fn is_unmasked_ip(&self) -> bool {
        matches!(
            self,
            Self::Ipv4 { mask: None, .. } | Self::Ipv6 { mask: None, .. }
        )
    }

    /// Encodes as an ASN.1 context-specific tagged element.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on invalid inner values.
    pub fn to_asn1(&self) -> Result<Element> {
        let tagged = match self {
            Self::OtherName { type_id, value } => {
                let seq = Element::Sequence(vec![
                    Element::ObjectIdentifier(ObjectIdentifier::new(type_id)?),
                    Element::Tagged(TaggedElement::explicit_context(0, value)),
                ]);
                TaggedElement::implicit_context(gn_tag::OTHER_NAME, &seq)
            }
            Self::Rfc822Name(s) => {
                let el = Element::ia5_string(s)?;
                TaggedElement::implicit_context(gn_tag::RFC822_NAME, &el)
            }
            Self::DnsName(s) => {
                let el = Element::ia5_string(s)?;
                TaggedElement::implicit_context(gn_tag::DNS_NAME, &el)
            }
            Self::X400Address(seq) => TaggedElement::implicit_context(gn_tag::X400_ADDRESS, seq),
            Self::DirectoryName(name) => {
                let inner = name.to_asn1()?;
                TaggedElement::explicit_context(gn_tag::DIRECTORY_NAME, &inner)
            }
            Self::EdiPartyName(seq) => TaggedElement::implicit_context(gn_tag::EDI_PARTY_NAME, seq),
            Self::Uri(s) => {
                let el = Element::ia5_string(s)?;
                TaggedElement::implicit_context(gn_tag::URI, &el)
            }
            Self::Ipv4 { addr, mask } => {
                let mut bytes = addr.octets().to_vec();
                if let Some(m) = mask {
                    bytes.extend_from_slice(&m.octets());
                }
                let el = Element::OctetString(bytes);
                TaggedElement::implicit_context(gn_tag::IP_ADDRESS, &el)
            }
            Self::Ipv6 { addr, mask } => {
                let mut bytes = addr.octets().to_vec();
                if let Some(m) = mask {
                    bytes.extend_from_slice(&m.octets());
                }
                let el = Element::OctetString(bytes);
                TaggedElement::implicit_context(gn_tag::IP_ADDRESS, &el)
            }
            Self::RegisteredId(oid_str) => {
                let el = Element::ObjectIdentifier(ObjectIdentifier::new(oid_str)?);
                TaggedElement::implicit_context(gn_tag::REGISTERED_ID, &el)
            }
        };
        Ok(Element::Tagged(tagged))
    }

    /// Formats the string representation matching PHP's `GeneralName::string()`.
    #[must_use]
    pub fn to_string_value(&self) -> String {
        match self {
            Self::OtherName { type_id, value } => {
                format!("{type_id}/#{}", hex::encode(value.to_der()))
            }
            Self::Rfc822Name(s) | Self::DnsName(s) | Self::Uri(s) | Self::RegisteredId(s) => s.clone(),
            Self::X400Address(seq) | Self::EdiPartyName(seq) => hex::encode(seq.to_der()),
            Self::DirectoryName(name) => name.to_rfc2253_string(),
            Self::Ipv4 { addr, mask } => match mask {
                Some(m) => format!("{addr}/{m}"),
                None => addr.to_string(),
            },
            Self::Ipv6 { addr, mask } => {
                let a = format_ipv6_uncompressed(*addr);
                match mask {
                    Some(m) => format!("{a}/{}", format_ipv6_uncompressed(*m)),
                    None => a,
                }
            }
        }
    }

    /// Checks equality by tag and DER encoding (`GeneralName::equals` in PHP).
    #[must_use]
    pub fn der_equals(&self, other: &Self) -> bool {
        if self.tag() != other.tag() {
            return false;
        }
        match (self.to_asn1(), other.to_asn1()) {
            (Ok(a), Ok(b)) => a.to_der() == b.to_der(),
            _ => false,
        }
    }
}

impl fmt::Display for GeneralName {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_string_value())
    }
}

fn format_ipv6_uncompressed(addr: Ipv6Addr) -> String {
    let segs = addr.segments();
    format!(
        "{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}:{:04x}",
        segs[0], segs[1], segs[2], segs[3], segs[4], segs[5], segs[6], segs[7]
    )
}

fn assert_valid_ia5_no_control(s: &str, what: &str) -> Result<()> {
    for b in s.bytes() {
        if b > 0x7F {
            return Err(PkiError::X509(format!("{what} must be 7-bit ASCII")));
        }
        if b <= 0x1F || b == 0x7F {
            return Err(PkiError::X509(format!(
                "{what} must not contain control character 0x{b:02x}"
            )));
        }
    }
    Ok(())
}

/// Non-empty `SEQUENCE OF GeneralName` (`X509\GeneralName\GeneralNames` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct GeneralNames {
    names: Vec<GeneralName>,
}

impl GeneralNames {
    /// Creates `GeneralNames`, requiring at least one name (RFC 5280 §4.2.1.6).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X509`] if `names` is empty.
    pub fn new(names: Vec<GeneralName>) -> Result<Self> {
        if names.is_empty() {
            return Err(PkiError::X509(
                "GeneralNames must contain at least one GeneralName".into(),
            ));
        }
        Ok(Self { names })
    }

    /// Decodes `GeneralNames` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X509`] if empty or malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        let mut names = Vec::with_capacity(seq.len());
        for item in seq {
            names.push(GeneralName::from_asn1(item)?);
        }
        Self::new(names)
    }

    /// Returns all contained [`GeneralName`] values.
    #[must_use]
    pub fn all(&self) -> &[GeneralName] {
        &self.names
    }

    /// Returns the first `DirectoryName` if present (`GeneralNames::firstDN`).
    #[must_use]
    pub fn first_dn(&self) -> Option<&Name> {
        self.names.iter().find_map(|g| match g {
            GeneralName::DirectoryName(n) => Some(n),
            _ => None,
        })
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] or [`PkiError::X509`] on encoding failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut els = Vec::with_capacity(self.names.len());
        for n in &self.names {
            els.push(n.to_asn1()?);
        }
        Ok(Element::Sequence(els))
    }
}
