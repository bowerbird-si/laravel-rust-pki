//! X.501 Distinguished Names, X.520 Attributes, DN Parsing, and RFC 4518 StringPrep.
//!
//! PHP equivalent: `SpomkyLabs\Pki\X501\*`.

pub mod dn_parser;
pub mod stringprep;

use std::collections::HashMap;
use std::fmt;

use crate::asn1::{Element, ObjectIdentifier, tag};
use crate::error::{PkiError, Result};
use crate::x501::dn_parser::{ParsedDnValue, escape_dn_string, parse_dn};
use crate::x501::stringprep::{MatchingRule, StringPreparer, transcode};

/// Common X.520 / PKCS#9 / LDAP attribute OID constants (`AttributeType::OID_*` in PHP).
pub mod attr_oid {
    /// Common name (`2.5.4.3`).
    pub const COMMON_NAME: &str = "2.5.4.3";
    /// Surname (`2.5.4.4`).
    pub const SURNAME: &str = "2.5.4.4";
    /// Serial number (`2.5.4.5`).
    pub const SERIAL_NUMBER: &str = "2.5.4.5";
    /// Country name (`2.5.4.6`).
    pub const COUNTRY_NAME: &str = "2.5.4.6";
    /// Locality name (`2.5.4.7`).
    pub const LOCALITY_NAME: &str = "2.5.4.7";
    /// State or province name (`2.5.4.8`).
    pub const STATE_OR_PROVINCE_NAME: &str = "2.5.4.8";
    /// Street address (`2.5.4.9`).
    pub const STREET_ADDRESS: &str = "2.5.4.9";
    /// Organization name (`2.5.4.10`).
    pub const ORGANIZATION_NAME: &str = "2.5.4.10";
    /// Organizational unit name (`2.5.4.11`).
    pub const ORGANIZATIONAL_UNIT_NAME: &str = "2.5.4.11";
    /// Title (`2.5.4.12`).
    pub const TITLE: &str = "2.5.4.12";
    /// Description (`2.5.4.13`).
    pub const DESCRIPTION: &str = "2.5.4.13";
    /// Name (`2.5.4.41`).
    pub const NAME: &str = "2.5.4.41";
    /// Given name (`2.5.4.42`).
    pub const GIVEN_NAME: &str = "2.5.4.42";
    /// DN qualifier (`2.5.4.46`).
    pub const DN_QUALIFIER: &str = "2.5.4.46";
    /// Pseudonym (`2.5.4.65`).
    pub const PSEUDONYM: &str = "2.5.4.65";
    /// Role (`2.5.4.72`).
    pub const ROLE: &str = "2.5.4.72";
    /// Organization identifier (`2.5.4.97`).
    pub const ORGANIZATION_IDENTIFIER: &str = "2.5.4.97";
    /// PKCS#9 email address (`1.2.840.113549.1.9.1`).
    pub const EMAIL_ADDRESS: &str = "1.2.840.113549.1.9.1";
    /// Domain component (`0.9.2342.19200300.100.1.25`).
    pub const DOMAIN_COMPONENT: &str = "0.9.2342.19200300.100.1.25";
    /// User ID (`0.9.2342.19200300.100.1.1`).
    pub const UID: &str = "0.9.2342.19200300.100.1.1";
}

/// Complete OID-to-name table matching PHP's `AttributeType::MAP_OID_TO_NAME`.
const OID_TO_NAMES: &[(&str, &[&str])] = &[
    ("0.9.2342.19200300.100.1.1", &["uid", "userid"]),
    ("0.9.2342.19200300.100.1.2", &["textEncodedORAddress"]),
    ("0.9.2342.19200300.100.1.3", &["mail", "rfc822Mailbox"]),
    ("0.9.2342.19200300.100.1.4", &["info"]),
    ("0.9.2342.19200300.100.1.5", &["drink", "favouriteDrink"]),
    ("0.9.2342.19200300.100.1.6", &["roomNumber"]),
    ("0.9.2342.19200300.100.1.7", &["photo"]),
    ("0.9.2342.19200300.100.1.8", &["userClass"]),
    ("0.9.2342.19200300.100.1.9", &["host"]),
    ("0.9.2342.19200300.100.1.10", &["manager"]),
    ("0.9.2342.19200300.100.1.11", &["documentIdentifier"]),
    ("0.9.2342.19200300.100.1.12", &["documentTitle"]),
    ("0.9.2342.19200300.100.1.13", &["documentVersion"]),
    ("0.9.2342.19200300.100.1.14", &["documentAuthor"]),
    ("0.9.2342.19200300.100.1.15", &["documentLocation"]),
    (
        "0.9.2342.19200300.100.1.20",
        &["homePhone", "homeTelephoneNumber"],
    ),
    ("0.9.2342.19200300.100.1.21", &["secretary"]),
    ("0.9.2342.19200300.100.1.22", &["otherMailbox"]),
    ("0.9.2342.19200300.100.1.25", &["dc", "domainComponent"]),
    ("0.9.2342.19200300.100.1.26", &["aRecord"]),
    ("0.9.2342.19200300.100.1.27", &["mDRecord"]),
    ("0.9.2342.19200300.100.1.28", &["mXRecord"]),
    ("0.9.2342.19200300.100.1.29", &["nSRecord"]),
    ("0.9.2342.19200300.100.1.30", &["sOARecord"]),
    ("0.9.2342.19200300.100.1.31", &["cNAMERecord"]),
    ("0.9.2342.19200300.100.1.37", &["associatedDomain"]),
    ("0.9.2342.19200300.100.1.38", &["associatedName"]),
    ("0.9.2342.19200300.100.1.39", &["homePostalAddress"]),
    ("0.9.2342.19200300.100.1.40", &["personalTitle"]),
    ("0.9.2342.19200300.100.1.41", &["mobile", "mobileTelephoneNumber"]),
    ("0.9.2342.19200300.100.1.42", &["pager", "pagerTelephoneNumber"]),
    ("0.9.2342.19200300.100.1.43", &["co", "friendlyCountryName"]),
    ("0.9.2342.19200300.100.1.44", &["uniqueIdentifier"]),
    ("0.9.2342.19200300.100.1.45", &["organizationalStatus"]),
    ("0.9.2342.19200300.100.1.46", &["janetMailbox"]),
    ("0.9.2342.19200300.100.1.47", &["mailPreferenceOption"]),
    ("0.9.2342.19200300.100.1.48", &["buildingName"]),
    ("0.9.2342.19200300.100.1.49", &["dSAQuality"]),
    ("0.9.2342.19200300.100.1.50", &["singleLevelQuality"]),
    ("0.9.2342.19200300.100.1.51", &["subtreeMinimumQuality"]),
    ("0.9.2342.19200300.100.1.52", &["subtreeMaximumQuality"]),
    ("0.9.2342.19200300.100.1.53", &["personalSignature"]),
    ("0.9.2342.19200300.100.1.54", &["dITRedirect"]),
    ("0.9.2342.19200300.100.1.55", &["audio"]),
    ("0.9.2342.19200300.100.1.56", &["documentPublisher"]),
    ("0.9.2342.19200300.100.1.60", &["jpegPhoto"]),
    ("1.2.840.113549.1.9.1", &["email", "emailAddress", "pkcs9email"]),
    ("1.2.840.113556.1.2.102", &["memberOf"]),
    ("1.3.6.1.1.1.1.0", &["uidNumber"]),
    ("1.3.6.1.1.1.1.1", &["gidNumber"]),
    ("1.3.6.1.1.1.1.2", &["gecos"]),
    ("1.3.6.1.1.1.1.3", &["homeDirectory"]),
    ("1.3.6.1.1.1.1.4", &["loginShell"]),
    ("1.3.6.1.1.1.1.5", &["shadowLastChange"]),
    ("1.3.6.1.1.1.1.6", &["shadowMin"]),
    ("1.3.6.1.1.1.1.7", &["shadowMax"]),
    ("1.3.6.1.1.1.1.8", &["shadowWarning"]),
    ("1.3.6.1.1.1.1.9", &["shadowInactive"]),
    ("1.3.6.1.1.1.1.10", &["shadowExpire"]),
    ("1.3.6.1.1.1.1.11", &["shadowFlag"]),
    ("1.3.6.1.1.1.1.12", &["memberUid"]),
    ("1.3.6.1.1.1.1.13", &["memberNisNetgroup"]),
    ("1.3.6.1.1.1.1.14", &["nisNetgroupTriple"]),
    ("1.3.6.1.1.1.1.15", &["ipServicePort"]),
    ("1.3.6.1.1.1.1.16", &["ipServiceProtocol"]),
    ("1.3.6.1.1.1.1.17", &["ipProtocolNumber"]),
    ("1.3.6.1.1.1.1.18", &["oncRpcNumber"]),
    ("1.3.6.1.1.1.1.19", &["ipHostNumber"]),
    ("1.3.6.1.1.1.1.20", &["ipNetworkNumber"]),
    ("1.3.6.1.1.1.1.21", &["ipNetmaskNumber"]),
    ("1.3.6.1.1.1.1.22", &["macAddress"]),
    ("1.3.6.1.1.1.1.23", &["bootParameter"]),
    ("1.3.6.1.1.1.1.24", &["bootFile"]),
    ("1.3.6.1.1.1.1.26", &["nisMapName"]),
    ("1.3.6.1.1.1.1.27", &["nisMapEntry"]),
    ("1.3.6.1.1.4", &["vendorName"]),
    ("1.3.6.1.1.5", &["vendorVersion"]),
    ("1.3.6.1.1.16.4", &["entryUUID"]),
    ("1.3.6.1.1.20", &["entryDN"]),
    ("2.5.4.0", &["objectClass"]),
    ("2.5.4.1", &["aliasedObjectName", "aliasedEntryName"]),
    ("2.5.4.2", &["knowledgeInformation"]),
    ("2.5.4.3", &["cn", "commonName"]),
    ("2.5.4.4", &["sn", "surname"]),
    ("2.5.4.5", &["serialNumber"]),
    ("2.5.4.6", &["c", "countryName"]),
    ("2.5.4.7", &["l", "localityName"]),
    ("2.5.4.8", &["st", "stateOrProvinceName"]),
    ("2.5.4.9", &["street", "streetAddress"]),
    ("2.5.4.10", &["o", "organizationName"]),
    ("2.5.4.11", &["ou", "organizationalUnitName"]),
    ("2.5.4.12", &["title"]),
    ("2.5.4.13", &["description"]),
    ("2.5.4.14", &["searchGuide"]),
    ("2.5.4.15", &["businessCategory"]),
    ("2.5.4.16", &["postalAddress"]),
    ("2.5.4.17", &["postalCode"]),
    ("2.5.4.18", &["postOfficeBox"]),
    ("2.5.4.19", &["physicalDeliveryOfficeName"]),
    ("2.5.4.20", &["telephoneNumber"]),
    ("2.5.4.21", &["telexNumber"]),
    ("2.5.4.22", &["teletexTerminalIdentifier"]),
    ("2.5.4.23", &["facsimileTelephoneNumber", "fax"]),
    ("2.5.4.24", &["x121Address"]),
    ("2.5.4.25", &["internationaliSDNNumber"]),
    ("2.5.4.26", &["registeredAddress"]),
    ("2.5.4.27", &["destinationIndicator"]),
    ("2.5.4.28", &["preferredDeliveryMethod"]),
    ("2.5.4.29", &["presentationAddress"]),
    ("2.5.4.30", &["supportedApplicationContext"]),
    ("2.5.4.31", &["member"]),
    ("2.5.4.32", &["owner"]),
    ("2.5.4.33", &["roleOccupant"]),
    ("2.5.4.34", &["seeAlso"]),
    ("2.5.4.35", &["userPassword"]),
    ("2.5.4.36", &["userCertificate"]),
    ("2.5.4.37", &["cACertificate"]),
    ("2.5.4.38", &["authorityRevocationList"]),
    ("2.5.4.39", &["certificateRevocationList"]),
    ("2.5.4.40", &["crossCertificatePair"]),
    ("2.5.4.41", &["name"]),
    ("2.5.4.42", &["givenName", "gn"]),
    ("2.5.4.43", &["initials"]),
    ("2.5.4.44", &["generationQualifier"]),
    ("2.5.4.45", &["x500UniqueIdentifier"]),
    ("2.5.4.46", &["dnQualifier"]),
    ("2.5.4.47", &["enhancedSearchGuide"]),
    ("2.5.4.48", &["protocolInformation"]),
    ("2.5.4.49", &["distinguishedName"]),
    ("2.5.4.50", &["uniqueMember"]),
    ("2.5.4.51", &["houseIdentifier"]),
    ("2.5.4.52", &["supportedAlgorithms"]),
    ("2.5.4.53", &["deltaRevocationList"]),
    ("2.5.4.54", &["dmdName"]),
    ("2.5.4.65", &["pseudonym"]),
    ("2.5.18.1", &["createTimestamp"]),
    ("2.5.18.2", &["modifyTimestamp"]),
    ("2.5.18.3", &["creatorsName"]),
    ("2.5.18.4", &["modifiersName"]),
    ("2.5.18.5", &["administrativeRole"]),
    ("2.5.18.6", &["subtreeSpecification"]),
    ("2.5.18.9", &["hasSubordinates"]),
    ("2.5.18.10", &["subschemaSubentry"]),
    ("2.5.21.1", &["dITStructureRules"]),
    ("2.5.21.2", &["dITContentRules"]),
    ("2.5.21.4", &["matchingRules"]),
    ("2.5.21.5", &["attributeTypes"]),
    ("2.5.21.6", &["objectClasses"]),
    ("2.5.21.7", &["nameForms"]),
    ("2.5.21.8", &["matchingRuleUse"]),
    ("2.5.21.9", &["structuralObjectClass"]),
    ("2.16.840.1.113730.3.1.1", &["carLicense"]),
    ("2.16.840.1.113730.3.1.2", &["departmentNumber"]),
    ("2.16.840.1.113730.3.1.3", &["employeeNumber"]),
    ("2.16.840.1.113730.3.1.4", &["employeeType"]),
    ("2.16.840.1.113730.3.1.34", &["ref"]),
    ("2.16.840.1.113730.3.1.39", &["preferredLanguage"]),
    ("2.16.840.1.113730.3.1.40", &["userSMIMECertificate"]),
    ("2.16.840.1.113730.3.1.216", &["userPKCS12"]),
    ("2.16.840.1.113730.3.1.241", &["displayName"]),
];

/// X.501 attribute type OID (`X501\ASN1\AttributeType` in PHP).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttributeType {
    oid: String,
}

impl AttributeType {
    /// Creates an `AttributeType` from a dotted OID string.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if the OID syntax is invalid.
    pub fn new(oid: &str) -> Result<Self> {
        let _ = ObjectIdentifier::new(oid)?;
        Ok(Self { oid: oid.to_owned() })
    }

    /// Resolves an attribute short name, alias, or dotted OID string (`AttributeType::fromName`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if `name` is unknown and not a valid dotted OID.
    pub fn from_name(name: &str) -> Result<Self> {
        if name.bytes().all(|b| b.is_ascii_digit() || b == b'.')
            && name.contains('.')
            && ObjectIdentifier::new(name).is_ok()
        {
            return Ok(Self { oid: name.to_owned() });
        }
        let lower = name.to_ascii_lowercase();
        for &(oid, names) in OID_TO_NAMES {
            if names.iter().any(|n| n.eq_ignore_ascii_case(&lower)) {
                return Ok(Self { oid: oid.to_owned() });
            }
        }
        Err(PkiError::X501(format!("unknown attribute type: {name:?}")))
    }

    /// Returns the dotted OID string.
    #[must_use]
    pub fn oid(&self) -> &str {
        &self.oid
    }

    /// Returns the primary short name (or dotted OID if unmapped; `AttributeType::typeName`).
    #[must_use]
    pub fn type_name(&self) -> &str {
        for &(oid, names) in OID_TO_NAMES {
            if oid == self.oid {
                return names[0];
            }
        }
        &self.oid
    }

    /// Encodes as an ASN.1 `ObjectIdentifier`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if invalid.
    pub fn to_asn1(&self) -> Result<Element> {
        Ok(Element::ObjectIdentifier(ObjectIdentifier::new(&self.oid)?))
    }

    /// Creates the default ASN.1 string element for this attribute type (`asn1StringForType`):
    /// `PrintableString` for `countryName`, `serialNumber`, `dnQualifier`, and `UTF8String`
    /// otherwise.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if a `PrintableString` attribute receives invalid characters.
    pub fn default_string_element(&self, value: &str) -> Result<Element> {
        if matches!(
            self.oid.as_str(),
            attr_oid::COUNTRY_NAME | attr_oid::SERIAL_NUMBER | attr_oid::DN_QUALIFIER
        ) {
            Element::printable_string(value)
        } else {
            Ok(Element::utf8_string(value))
        }
    }
}

/// X.501 attribute value (`X501\ASN1\AttributeValue\*` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeValue {
    oid: String,
    element: Element,
}

impl AttributeValue {
    /// Creates an `AttributeValue` from an OID and its ASN.1 element, validating known
    /// `DirectoryString` / `PrintableStringValue` syntax rules.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if a known attribute type has an incompatible ASN.1 tag.
    pub fn from_asn1(oid: &str, element: Element) -> Result<Self> {
        let is_directory_string = matches!(
            oid,
            attr_oid::COMMON_NAME
                | attr_oid::SURNAME
                | attr_oid::LOCALITY_NAME
                | attr_oid::STATE_OR_PROVINCE_NAME
                | attr_oid::ORGANIZATION_NAME
                | attr_oid::ORGANIZATIONAL_UNIT_NAME
                | attr_oid::TITLE
                | attr_oid::DESCRIPTION
                | attr_oid::NAME
                | attr_oid::GIVEN_NAME
                | attr_oid::PSEUDONYM
        );
        let is_printable_only = matches!(oid, attr_oid::COUNTRY_NAME | attr_oid::SERIAL_NUMBER);

        if is_directory_string {
            let valid = matches!(
                element,
                Element::PrimitiveString {
                    tag: tag::UTF8_STRING
                        | tag::PRINTABLE_STRING
                        | tag::T61_STRING
                        | tag::BMP_STRING
                        | tag::UNIVERSAL_STRING,
                    ..
                }
            );
            if !valid {
                return Err(PkiError::X501(format!(
                    "attribute {oid} requires DirectoryString syntax, got tag 0x{:02x}",
                    element.tag_number()
                )));
            }
        } else if is_printable_only {
            let valid = matches!(
                element,
                Element::PrimitiveString {
                    tag: tag::PRINTABLE_STRING,
                    ..
                }
            );
            if !valid {
                return Err(PkiError::X501(format!(
                    "attribute {oid} requires PrintableString syntax, got tag 0x{:02x}",
                    element.tag_number()
                )));
            }
        }
        Ok(Self {
            oid: oid.to_owned(),
            element,
        })
    }

    /// Returns the attribute OID.
    #[must_use]
    pub fn oid(&self) -> &str {
        &self.oid
    }

    /// Returns the underlying ASN.1 element.
    #[must_use]
    pub const fn element(&self) -> &Element {
        &self.element
    }

    pub(crate) fn identity_text(&self) -> Result<String> {
        stringprep::transcode(self.element.tag_number(), &self.element.as_string_bytes()?)
    }

    /// Returns the raw string value (or `#<hex-DER>` for non-string elements, matching PHP).
    #[must_use]
    pub fn string_value(&self) -> String {
        match &self.element {
            Element::PrimitiveString { bytes, .. } | Element::OctetString(bytes) => {
                String::from_utf8_lossy(bytes).into_owned()
            }
            other => format!("#{}", hex::encode(other.to_der())),
        }
    }

    /// Returns the RFC 2253 escaped string representation (`AttributeValue::rfc2253String`).
    #[must_use]
    pub fn rfc2253_string(&self) -> String {
        match &self.element {
            Element::PrimitiveString {
                tag: tag::T61_STRING, ..
            } => {
                let hex_str = format!("#{}", hex::encode(self.element.to_der()));
                if self.is_known_directory_string() {
                    hex_str
                } else {
                    escape_dn_string(&hex_str)
                }
            }
            Element::PrimitiveString { tag: t, bytes } => {
                let text = if StringPreparer::is_type_supported(*t) {
                    transcode(*t, bytes).unwrap_or_else(|_| String::from_utf8_lossy(bytes).into_owned())
                } else {
                    String::from_utf8_lossy(bytes).into_owned()
                };
                escape_dn_string(&text)
            }
            other => format!("#{}", hex::encode(other.to_der())),
        }
    }

    /// Returns the [`MatchingRule`] used to compare values of this attribute.
    #[must_use]
    pub fn matching_rule(&self) -> MatchingRule {
        match &self.element {
            Element::PrimitiveString { tag: t, .. } if StringPreparer::is_type_supported(*t) => {
                MatchingRule::CaseIgnore { string_type: *t }
            }
            _ => MatchingRule::Binary,
        }
    }

    fn is_known_directory_string(&self) -> bool {
        matches!(
            self.oid.as_str(),
            attr_oid::COMMON_NAME
                | attr_oid::SURNAME
                | attr_oid::LOCALITY_NAME
                | attr_oid::STATE_OR_PROVINCE_NAME
                | attr_oid::ORGANIZATION_NAME
                | attr_oid::ORGANIZATIONAL_UNIT_NAME
                | attr_oid::TITLE
                | attr_oid::DESCRIPTION
                | attr_oid::NAME
                | attr_oid::GIVEN_NAME
                | attr_oid::PSEUDONYM
        )
    }

    /// Computes the canonical comparison key (`(rule_kind, prepared_bytes)`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn comparison_key(&self) -> Result<(u8, Vec<u8>)> {
        let rule = self.matching_rule();
        let raw = match rule {
            MatchingRule::Binary => self.element.to_der(),
            _ => self.element.as_string_bytes()?,
        };
        Ok((rule.rule_kind(), rule.prepare(&raw)?))
    }
}

/// X.501 `Attribute ::= SEQUENCE { type OID, values SET OF AttributeValue }` (`X501\ASN1\Attribute`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    attr_type: AttributeType,
    values: Vec<AttributeValue>,
}

impl Attribute {
    /// Creates an `Attribute` from a type and one or more values.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if any value's OID mismatches `attr_type`.
    pub fn new(attr_type: AttributeType, values: Vec<AttributeValue>) -> Result<Self> {
        for v in &values {
            if v.oid() != attr_type.oid() {
                return Err(PkiError::X501(format!(
                    "attribute value OID {} does not match type {}",
                    v.oid(),
                    attr_type.oid()
                )));
            }
        }
        Ok(Self { attr_type, values })
    }

    /// Decodes an `Attribute` from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X501`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(format!(
                "Attribute must have 2 elements, got {}",
                seq.len()
            )));
        }
        let attr_type = AttributeType::new(seq[0].as_oid()?.as_str())?;
        let set = seq[1].as_set()?;
        let mut values = Vec::with_capacity(set.len());
        for item in set {
            values.push(AttributeValue::from_asn1(attr_type.oid(), item.clone())?);
        }
        Ok(Self { attr_type, values })
    }

    /// Returns the attribute type.
    #[must_use]
    pub const fn attr_type(&self) -> &AttributeType {
        &self.attr_type
    }

    /// Returns the attribute OID.
    #[must_use]
    pub fn oid(&self) -> &str {
        self.attr_type.oid()
    }

    /// Returns all values.
    #[must_use]
    pub fn values(&self) -> &[AttributeValue] {
        &self.values
    }

    /// Encodes as an ASN.1 `Sequence(OID, Set(sorted values))`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on OID encoding error.
    pub fn to_asn1(&self) -> Result<Element> {
        let set = Element::set_of_sorted(self.values.iter().map(|v| v.element().clone()).collect());
        Ok(Element::Sequence(vec![self.attr_type.to_asn1()?, set]))
    }
}

/// X.501 `AttributeTypeAndValue ::= SEQUENCE { type OID, value ANY }` (`AttributeTypeAndValue`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct AttributeTypeAndValue {
    attr_type: AttributeType,
    value: AttributeValue,
}

impl AttributeTypeAndValue {
    /// Creates an `AttributeTypeAndValue`.
    #[must_use]
    pub const fn new(attr_type: AttributeType, value: AttributeValue) -> Self {
        Self { attr_type, value }
    }

    /// Decodes from an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X501`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(format!(
                "AttributeTypeAndValue must have 2 elements, got {}",
                seq.len()
            )));
        }
        let attr_type = AttributeType::new(seq[0].as_oid()?.as_str())?;
        let value = AttributeValue::from_asn1(attr_type.oid(), seq[1].clone())?;
        Ok(Self { attr_type, value })
    }

    /// Returns the attribute type.
    #[must_use]
    pub const fn attr_type(&self) -> &AttributeType {
        &self.attr_type
    }

    /// Returns the attribute value.
    #[must_use]
    pub const fn value(&self) -> &AttributeValue {
        &self.value
    }

    /// Encodes as an ASN.1 `Sequence(OID, value)`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on OID encoding error.
    pub fn to_asn1(&self) -> Result<Element> {
        Ok(Element::Sequence(vec![
            self.attr_type.to_asn1()?,
            self.value.element().clone(),
        ]))
    }

    /// Formats as `<typeName>=<rfc2253String>`.
    #[must_use]
    pub fn to_rfc2253_string(&self) -> String {
        format!("{}={}", self.attr_type.type_name(), self.value.rfc2253_string())
    }

    /// Computes RFC 5280 §7.1 equality with another `AttributeTypeAndValue`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails on either side (fail-closed).
    pub fn rfc5280_equals(&self, other: &Self) -> Result<bool> {
        if self.attr_type.oid() != other.attr_type.oid() {
            return Ok(false);
        }
        let k1 = self.value.comparison_key()?;
        let k2 = other.value.comparison_key()?;
        Ok(k1 == k2)
    }

    /// Returns a composite key `(oid, rule_kind, prepared_bytes)` for multiset RDN comparison.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails.
    pub fn comparison_key(&self) -> Result<(String, u8, Vec<u8>)> {
        let (rk, bytes) = self.value.comparison_key()?;
        Ok((self.attr_type.oid().to_owned(), rk, bytes))
    }
}

/// Relative Distinguished Name: non-empty `SET OF AttributeTypeAndValue` (`X501\ASN1\RDN`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rdn {
    attributes: Vec<AttributeTypeAndValue>,
}

impl Rdn {
    /// Creates an `RDN` requiring at least one `AttributeTypeAndValue`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if `attributes` is empty.
    pub fn new(attributes: Vec<AttributeTypeAndValue>) -> Result<Self> {
        if attributes.is_empty() {
            return Err(PkiError::X501("RDN must contain at least one attribute".into()));
        }
        Ok(Self { attributes })
    }

    /// Decodes an `RDN` from an ASN.1 `Set`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X501`] if empty or malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let set = el.as_set()?;
        let mut attrs = Vec::with_capacity(set.len());
        for item in set {
            attrs.push(AttributeTypeAndValue::from_asn1(item)?);
        }
        Self::new(attrs)
    }

    /// Returns all attributes in this RDN.
    #[must_use]
    pub fn all(&self) -> &[AttributeTypeAndValue] {
        &self.attributes
    }

    /// Encodes as an ASN.1 `SET OF` sorted lexicographically by DER.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut els = Vec::with_capacity(self.attributes.len());
        for a in &self.attributes {
            els.push(a.to_asn1()?);
        }
        Ok(Element::set_of_sorted(els))
    }

    /// Formats as `+`-joined RFC 2253 attributes.
    #[must_use]
    pub fn to_rfc2253_string(&self) -> String {
        self.attributes
            .iter()
            .map(AttributeTypeAndValue::to_rfc2253_string)
            .collect::<Vec<_>>()
            .join("+")
    }

    /// Multiset RFC 5280 §7.1 equality (order-independent within an RDN).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails on any attribute (fail-closed).
    pub fn rfc5280_equals(&self, other: &Self) -> Result<bool> {
        if self.attributes.len() != other.attributes.len() {
            return Ok(false);
        }
        let mut counts: HashMap<(String, u8, Vec<u8>), usize> = HashMap::with_capacity(self.attributes.len());
        for a in &self.attributes {
            *counts.entry(a.comparison_key()?).or_insert(0) += 1;
        }
        for b in &other.attributes {
            let key = b.comparison_key()?;
            match counts.get_mut(&key) {
                Some(n) if *n > 0 => *n -= 1,
                _ => return Ok(false),
            }
        }
        Ok(true)
    }
}

/// X.501 Distinguished Name (`RDNSequence ::= SEQUENCE OF RelativeDistinguishedName`; `X501\ASN1\Name`).
#[derive(Debug, Clone, PartialEq, Eq, Default)]
pub struct Name {
    rdns: Vec<Rdn>,
}

impl Name {
    /// Creates a `Name` from a list of RDNs in ASN.1 root-first order.
    #[must_use]
    pub const fn new(rdns: Vec<Rdn>) -> Self {
        Self { rdns }
    }

    /// Creates an empty `Name`.
    #[must_use]
    pub const fn empty() -> Self {
        Self { rdns: Vec::new() }
    }

    /// Parses an RFC 2253 DN string (`Name::fromString` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] or [`PkiError::Asn1Decode`] on syntax or attribute errors.
    pub fn from_str_dn(dn: &str) -> Result<Self> {
        let parsed = parse_dn(dn)?;
        let mut rdns = Vec::with_capacity(parsed.len());
        for rdn_items in parsed {
            let mut atvs = Vec::with_capacity(rdn_items.len());
            for (name_or_oid, val) in rdn_items {
                let attr_type = AttributeType::from_name(&name_or_oid)?;
                let element = match val {
                    ParsedDnValue::Text(s) => attr_type.default_string_element(&s)?,
                    ParsedDnValue::HexElement(el) => el,
                };
                let attr_val = AttributeValue::from_asn1(attr_type.oid(), element)?;
                atvs.push(AttributeTypeAndValue::new(attr_type, attr_val));
            }
            rdns.push(Rdn::new(atvs)?);
        }
        Ok(Self { rdns })
    }

    /// Decodes a `Name` from an ASN.1 `Sequence` (`Name::fromASN1`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::X501`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        let mut rdns = Vec::with_capacity(seq.len());
        for item in seq {
            rdns.push(Rdn::from_asn1(item)?);
        }
        Ok(Self { rdns })
    }

    /// Returns all RDNs in ASN.1 root-first order.
    #[must_use]
    pub fn rdns(&self) -> &[Rdn] {
        &self.rdns
    }

    /// Returns `true` if this `Name` has zero RDNs.
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.rdns.is_empty()
    }

    /// Returns the number of RDNs.
    #[must_use]
    pub fn len(&self) -> usize {
        self.rdns.len()
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut els = Vec::with_capacity(self.rdns.len());
        for rdn in &self.rdns {
            els.push(rdn.to_asn1()?);
        }
        Ok(Element::Sequence(els))
    }

    /// Encodes to DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.to_asn1()?.to_der())
    }

    /// Formats as an RFC 2253 string (reversing ASN.1 RDN order and joining with `,`; `Name::toString`).
    #[must_use]
    pub fn to_rfc2253_string(&self) -> String {
        self.rdns
            .iter()
            .rev()
            .map(Rdn::to_rfc2253_string)
            .collect::<Vec<_>>()
            .join(",")
    }

    /// Returns all attribute values matching `name_or_oid` across all RDNs (in ASN.1 order).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if `name_or_oid` cannot be resolved to an OID.
    pub fn all_values_of(&self, name_or_oid: &str) -> Result<Vec<&AttributeValue>> {
        let target = AttributeType::from_name(name_or_oid)?;
        let mut out = Vec::new();
        for rdn in &self.rdns {
            for atv in rdn.all() {
                if atv.attr_type().oid() == target.oid() {
                    out.push(atv.value());
                }
            }
        }
        Ok(out)
    }

    /// RFC 5280 §7.1 Distinguished Name equality (`Name::equals` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails on any attribute (fail-closed).
    pub fn rfc5280_equals(&self, other: &Self) -> Result<bool> {
        if self.rdns.len() != other.rdns.len() {
            return Ok(false);
        }
        for (a, b) in self.rdns.iter().zip(&other.rdns) {
            if !a.rfc5280_equals(b)? {
                return Ok(false);
            }
        }
        Ok(true)
    }

    /// Returns `true` if `self` is an RDN prefix of `other` (used by `NameConstraintsMatcher` for
    /// `DirectoryName` subtrees).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::X501`] if StringPrep fails on any attribute (fail-closed).
    pub fn is_prefix_of(&self, other: &Self) -> Result<bool> {
        if self.rdns.len() > other.rdns.len() {
            return Ok(false);
        }
        for (a, b) in self.rdns.iter().zip(&other.rdns) {
            if !a.rfc5280_equals(b)? {
                return Ok(false);
            }
        }
        Ok(true)
    }
}

impl fmt::Display for Name {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.to_rfc2253_string())
    }
}
