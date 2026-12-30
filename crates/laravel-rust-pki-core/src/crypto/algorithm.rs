//! Cryptographic algorithm identifiers (`CryptoTypes\AlgorithmIdentifier\*` in PHP).

use crate::asn1::{Asn1Integer, Element, ObjectIdentifier};
use crate::error::{PkiError, Result};

/// Well-known algorithm identifier OID constants (`AlgorithmIdentifier::OID_*` in PHP).
pub mod oid {
    /// RSA encryption (`1.2.840.113549.1.1.1`).
    pub const RSA_ENCRYPTION: &str = "1.2.840.113549.1.1.1";
    /// RSASSA-PSS (`1.2.840.113549.1.1.10`).
    pub const RSASSA_PSS_ENCRYPTION: &str = "1.2.840.113549.1.1.10";
    /// EC public key (`1.2.840.10045.2.1`).
    pub const EC_PUBLIC_KEY: &str = "1.2.840.10045.2.1";
    /// X25519 (`1.3.101.110`).
    pub const X25519: &str = "1.3.101.110";
    /// X448 (`1.3.101.111`).
    pub const X448: &str = "1.3.101.111";
    /// Ed25519 (`1.3.101.112`).
    pub const ED25519: &str = "1.3.101.112";
    /// Ed448 (`1.3.101.113`).
    pub const ED448: &str = "1.3.101.113";

    /// MD5 (`1.2.840.113549.2.5`).
    pub const MD5: &str = "1.2.840.113549.2.5";
    /// SHA-1 (`1.3.14.3.2.26`).
    pub const SHA1: &str = "1.3.14.3.2.26";
    /// SHA-224 (`2.16.840.1.101.3.4.2.4`).
    pub const SHA224: &str = "2.16.840.1.101.3.4.2.4";
    /// SHA-256 (`2.16.840.1.101.3.4.2.1`).
    pub const SHA256: &str = "2.16.840.1.101.3.4.2.1";
    /// SHA-384 (`2.16.840.1.101.3.4.2.2`).
    pub const SHA384: &str = "2.16.840.1.101.3.4.2.2";
    /// SHA-512 (`2.16.840.1.101.3.4.2.3`).
    pub const SHA512: &str = "2.16.840.1.101.3.4.2.3";
    /// HMAC with SHA-1 (`1.2.840.113549.2.7`).
    pub const HMAC_WITH_SHA1: &str = "1.2.840.113549.2.7";
    /// HMAC with SHA-224 (`1.2.840.113549.2.8`).
    pub const HMAC_WITH_SHA224: &str = "1.2.840.113549.2.8";
    /// HMAC with SHA-256 (`1.2.840.113549.2.9`).
    pub const HMAC_WITH_SHA256: &str = "1.2.840.113549.2.9";
    /// HMAC with SHA-384 (`1.2.840.113549.2.10`).
    pub const HMAC_WITH_SHA384: &str = "1.2.840.113549.2.10";
    /// HMAC with SHA-512 (`1.2.840.113549.2.11`).
    pub const HMAC_WITH_SHA512: &str = "1.2.840.113549.2.11";

    /// MD2 with RSA (`1.2.840.113549.1.1.2`).
    pub const MD2_WITH_RSA: &str = "1.2.840.113549.1.1.2";
    /// MD4 with RSA (`1.2.840.113549.1.1.3`).
    pub const MD4_WITH_RSA: &str = "1.2.840.113549.1.1.3";
    /// MD5 with RSA (`1.2.840.113549.1.1.4`).
    pub const MD5_WITH_RSA: &str = "1.2.840.113549.1.1.4";
    /// SHA-1 with RSA (`1.2.840.113549.1.1.5`).
    pub const SHA1_WITH_RSA: &str = "1.2.840.113549.1.1.5";
    /// SHA-224 with RSA (`1.2.840.113549.1.1.14`).
    pub const SHA224_WITH_RSA: &str = "1.2.840.113549.1.1.14";
    /// SHA-256 with RSA (`1.2.840.113549.1.1.11`).
    pub const SHA256_WITH_RSA: &str = "1.2.840.113549.1.1.11";
    /// SHA-384 with RSA (`1.2.840.113549.1.1.12`).
    pub const SHA384_WITH_RSA: &str = "1.2.840.113549.1.1.12";
    /// SHA-512 with RSA (`1.2.840.113549.1.1.13`).
    pub const SHA512_WITH_RSA: &str = "1.2.840.113549.1.1.13";
    /// ECDSA with SHA-1 (`1.2.840.10045.4.1`).
    pub const ECDSA_WITH_SHA1: &str = "1.2.840.10045.4.1";
    /// ECDSA with SHA-224 (`1.2.840.10045.4.3.1`).
    pub const ECDSA_WITH_SHA224: &str = "1.2.840.10045.4.3.1";
    /// ECDSA with SHA-256 (`1.2.840.10045.4.3.2`).
    pub const ECDSA_WITH_SHA256: &str = "1.2.840.10045.4.3.2";
    /// ECDSA with SHA-384 (`1.2.840.10045.4.3.3`).
    pub const ECDSA_WITH_SHA384: &str = "1.2.840.10045.4.3.3";
    /// ECDSA with SHA-512 (`1.2.840.10045.4.3.4`).
    pub const ECDSA_WITH_SHA512: &str = "1.2.840.10045.4.3.4";

    /// AES-128-CBC (`2.16.840.1.101.3.4.1.2`).
    pub const AES_128_CBC: &str = "2.16.840.1.101.3.4.1.2";
    /// AES-192-CBC (`2.16.840.1.101.3.4.1.22`).
    pub const AES_192_CBC: &str = "2.16.840.1.101.3.4.1.22";
    /// AES-256-CBC (`2.16.840.1.101.3.4.1.42`).
    pub const AES_256_CBC: &str = "2.16.840.1.101.3.4.1.42";
    /// DES-CBC (`1.3.14.3.2.7`).
    pub const DES_CBC: &str = "1.3.14.3.2.7";
    /// DES-EDE3-CBC (`1.2.840.113549.3.7`).
    pub const DES_EDE3_CBC: &str = "1.2.840.113549.3.7";
    /// RC2-CBC (`1.2.840.113549.3.2`).
    pub const RC2_CBC: &str = "1.2.840.113549.3.2";
}

/// Named elliptic curve OID constants (`ECPublicKeyAlgorithmIdentifier::CURVE_*` in PHP).
pub mod curve {
    /// prime192v1 / P-192.
    pub const PRIME192V1: &str = "1.2.840.10045.3.1.1";
    /// prime256v1 / P-256.
    pub const PRIME256V1: &str = "1.2.840.10045.3.1.7";
    /// secp224r1 / P-224.
    pub const SECP224R1: &str = "1.3.132.0.33";
    /// secp256k1.
    pub const SECP256K1: &str = "1.3.132.0.10";
    /// secp384r1 / P-384.
    pub const SECP384R1: &str = "1.3.132.0.34";
    /// secp521r1 / P-521.
    pub const SECP521R1: &str = "1.3.132.0.35";
}

/// Returns the group order bit length for every named curve recognized by `SignaturePolicy`
/// (68 curves across X9.62, SEC 2, Brainpool, WAP WTLS, and SM2).
#[must_use]
pub fn ec_curve_order_bits(curve_oid: &str) -> Option<usize> {
    match curve_oid {
        // X9.62 prime curves
        "1.2.840.10045.3.1.1" | "1.2.840.10045.3.1.2" | "1.2.840.10045.3.1.3" => Some(192),
        "1.2.840.10045.3.1.4" | "1.2.840.10045.3.1.5" | "1.2.840.10045.3.1.6" => Some(239),
        "1.2.840.10045.3.1.7" => Some(256),
        // X9.62 binary curves
        "1.2.840.10045.3.0.1" => Some(163),
        "1.2.840.10045.3.0.2" | "1.2.840.10045.3.0.3" => Some(162),
        "1.2.840.10045.3.0.4" => Some(161),
        "1.2.840.10045.3.0.5" => Some(191),
        "1.2.840.10045.3.0.6" => Some(190),
        "1.2.840.10045.3.0.7" => Some(189),
        "1.2.840.10045.3.0.10" => Some(193),
        "1.2.840.10045.3.0.11" => Some(238),
        "1.2.840.10045.3.0.12" => Some(237),
        "1.2.840.10045.3.0.13" => Some(236),
        "1.2.840.10045.3.0.16" => Some(257),
        "1.2.840.10045.3.0.17" => Some(289),
        "1.2.840.10045.3.0.18" | "1.2.840.10045.3.0.19" => Some(353),
        "1.2.840.10045.3.0.20" => Some(418),
        // SEC 2 prime curves
        "1.3.132.0.6" => Some(112),
        "1.3.132.0.7" => Some(110),
        "1.3.132.0.28" => Some(128),
        "1.3.132.0.29" => Some(126),
        "1.3.132.0.9" | "1.3.132.0.8" | "1.3.132.0.30" => Some(161),
        "1.3.132.0.31" => Some(192),
        "1.3.132.0.32" => Some(225),
        "1.3.132.0.33" => Some(224),
        "1.3.132.0.10" => Some(256),
        "1.3.132.0.34" => Some(384),
        "1.3.132.0.35" => Some(521),
        // SEC 2 binary curves
        "1.3.132.0.4" | "1.3.132.0.5" => Some(113),
        "1.3.132.0.22" | "1.3.132.0.23" => Some(131),
        "1.3.132.0.1" | "1.3.132.0.15" => Some(163),
        "1.3.132.0.2" => Some(162),
        "1.3.132.0.24" | "1.3.132.0.25" => Some(193),
        "1.3.132.0.26" => Some(232),
        "1.3.132.0.27" => Some(233),
        "1.3.132.0.3" => Some(238),
        "1.3.132.0.16" => Some(281),
        "1.3.132.0.17" => Some(282),
        "1.3.132.0.36" => Some(407),
        "1.3.132.0.37" => Some(409),
        "1.3.132.0.38" | "1.3.132.0.39" => Some(570),
        // Brainpool
        "1.3.36.3.3.2.8.1.1.1" | "1.3.36.3.3.2.8.1.1.2" => Some(160),
        "1.3.36.3.3.2.8.1.1.3" | "1.3.36.3.3.2.8.1.1.4" => Some(192),
        "1.3.36.3.3.2.8.1.1.5" | "1.3.36.3.3.2.8.1.1.6" => Some(224),
        "1.3.36.3.3.2.8.1.1.7" | "1.3.36.3.3.2.8.1.1.8" => Some(256),
        "1.3.36.3.3.2.8.1.1.9" | "1.3.36.3.3.2.8.1.1.10" => Some(320),
        "1.3.36.3.3.2.8.1.1.11" | "1.3.36.3.3.2.8.1.1.12" => Some(384),
        "1.3.36.3.3.2.8.1.1.13" | "1.3.36.3.3.2.8.1.1.14" => Some(512),
        // WAP WTLS
        "2.23.43.1.4.1" | "2.23.43.1.4.6" => Some(112),
        "2.23.43.1.4.3" | "2.23.43.1.4.5" => Some(163),
        "2.23.43.1.4.4" | "2.23.43.1.4.8" => Some(113),
        "2.23.43.1.4.7" | "2.23.43.1.4.9" => Some(161),
        "2.23.43.1.4.10" => Some(232),
        "2.23.43.1.4.11" => Some(233),
        "2.23.43.1.4.12" => Some(224),
        // SM2
        "1.2.156.10197.1.301" => Some(256),
        _ => None,
    }
}

/// RFC 2268 RC2 effective key bits -> version table (`RC2CBCAlgorithmIdentifier::EKB_TABLE`).
const RC2_EKB_TABLE: [u8; 256] = [
    0xBD, 0x56, 0xEA, 0xF2, 0xA2, 0xF1, 0xAC, 0x2A, 0xB0, 0x93, 0xD1, 0x9C, 0x1B, 0x33, 0xFD, 0xD0, 0x30,
    0x04, 0xB6, 0xDC, 0x7D, 0xDF, 0x32, 0x4B, 0xF7, 0xCB, 0x45, 0x9B, 0x31, 0xBB, 0x21, 0x5A, 0x41, 0x9F,
    0xE1, 0xD9, 0x4A, 0x4D, 0x9E, 0xDA, 0xA0, 0x68, 0x2C, 0xC3, 0x27, 0x5F, 0x80, 0x36, 0x3E, 0xEE, 0xFB,
    0x95, 0x1A, 0xFE, 0xCE, 0xA8, 0x34, 0xA9, 0x13, 0xF0, 0xA6, 0x3F, 0xD8, 0x0C, 0x78, 0x24, 0xAF, 0x23,
    0x52, 0xC1, 0x67, 0x17, 0xF5, 0x66, 0x90, 0xE7, 0xE8, 0x07, 0xB8, 0x60, 0x48, 0xE6, 0x1E, 0x53, 0xF3,
    0x92, 0xA4, 0x72, 0x8C, 0x08, 0x15, 0x6E, 0x86, 0x00, 0x84, 0xFA, 0xF4, 0x7F, 0x8A, 0x42, 0x19, 0xF6,
    0xDB, 0xCD, 0x14, 0x8D, 0x50, 0x12, 0xBA, 0x3C, 0x06, 0x4E, 0xEC, 0xB3, 0x35, 0x11, 0xA1, 0x88, 0x8E,
    0x2B, 0x94, 0x99, 0xB7, 0x71, 0x74, 0xD3, 0xE4, 0xBF, 0x3A, 0xDE, 0x96, 0x0E, 0xBC, 0x0A, 0xED, 0x77,
    0xFC, 0x37, 0x6B, 0x03, 0x79, 0x89, 0x62, 0xC6, 0xD7, 0xC0, 0xD2, 0x7C, 0x6A, 0x8B, 0x22, 0xA3, 0x5B,
    0x05, 0x5D, 0x02, 0x75, 0xD5, 0x61, 0xE3, 0x18, 0x8F, 0x55, 0x51, 0xAD, 0x1F, 0x0B, 0x5E, 0x85, 0xE5,
    0xC2, 0x57, 0x63, 0xCA, 0x3D, 0x6C, 0xB4, 0xC5, 0xCC, 0x70, 0xB2, 0x91, 0x59, 0x0D, 0x47, 0x20, 0xC8,
    0x4F, 0x58, 0xE0, 0x01, 0xE2, 0x16, 0x38, 0xC4, 0x6F, 0x3B, 0x0F, 0x65, 0x46, 0xBE, 0x7E, 0x2D, 0x7B,
    0x82, 0xF9, 0x40, 0xB5, 0x1D, 0x73, 0xF8, 0xEB, 0x26, 0xC7, 0x87, 0x97, 0x25, 0x54, 0xB1, 0x28, 0xAA,
    0x98, 0x9D, 0xA5, 0x64, 0x6D, 0x7A, 0xD4, 0x10, 0x81, 0x44, 0xEF, 0x49, 0xD6, 0xAE, 0x2E, 0xDD, 0x76,
    0x5C, 0x2F, 0xA7, 0x1C, 0xC9, 0x09, 0x69, 0x9A, 0x83, 0xCF, 0x29, 0x39, 0xB9, 0xE9, 0x4C, 0xFF, 0x43,
    0xAB,
];

/// Converts RC2 effective key bits to RFC 2268 `rc2ParameterVersion`.
#[must_use]
pub fn rc2_ekb_to_version(effective_key_bits: u32) -> u32 {
    if effective_key_bits <= 255 {
        u32::from(RC2_EKB_TABLE[effective_key_bits as usize])
    } else {
        effective_key_bits
    }
}

/// Converts RFC 2268 `rc2ParameterVersion` to effective key bits.
#[must_use]
pub fn rc2_version_to_ekb(version: u32) -> u32 {
    if version <= 255 {
        let target = version as u8;
        RC2_EKB_TABLE
            .iter()
            .position(|&v| v == target)
            .map(|idx| idx as u32)
            .unwrap_or(version)
    } else {
        version
    }
}

/// X.509 / PKCS `AlgorithmIdentifier ::= SEQUENCE { algorithm OID, parameters ANY OPTIONAL }`.
///
/// PHP equivalent: `SpomkyLabs\Pki\CryptoTypes\AlgorithmIdentifier\AlgorithmIdentifier`.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum AlgorithmIdentifier {
    /// `rsaEncryption` (NULL params).
    RsaEncryption,
    /// `ecPublicKey` with named curve OID.
    EcPublicKey {
        /// Named curve OID.
        named_curve: String,
    },
    /// `id-X25519` (no params).
    X25519,
    /// `id-X448` (no params).
    X448,
    /// `id-Ed25519` (no params).
    Ed25519,
    /// `id-Ed448` (no params).
    Ed448,

    /// `md5` (NULL params).
    Md5,
    /// `sha1` (optional NULL param preserved).
    Sha1 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha224`.
    Sha224 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha256`.
    Sha256 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha384`.
    Sha384 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha512`.
    Sha512 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `hmacWithSHA1` (no params).
    HmacWithSha1,
    /// `hmacWithSHA224`.
    HmacWithSha224 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `hmacWithSHA256`.
    HmacWithSha256 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `hmacWithSHA384`.
    HmacWithSha384 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `hmacWithSHA512`.
    HmacWithSha512 {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },

    /// `md2WithRSAEncryption` (NULL params).
    Md2WithRsa,
    /// `md4withRSAEncryption` (NULL params).
    Md4WithRsa,
    /// `md5WithRSAEncryption` (NULL params).
    Md5WithRsa,
    /// `sha1-with-rsa-signature` (NULL params).
    Sha1WithRsa,
    /// `sha224WithRSAEncryption` (optional NULL preserved).
    Sha224WithRsa {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha256WithRSAEncryption` (optional NULL preserved).
    Sha256WithRsa {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha384WithRSAEncryption` (optional NULL preserved).
    Sha384WithRsa {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `sha512WithRSAEncryption` (optional NULL preserved).
    Sha512WithRsa {
        /// Whether explicit ASN.1 `NULL` parameter is present.
        has_null_param: bool,
    },
    /// `ecdsa-with-SHA1` (no params).
    EcdsaWithSha1,
    /// `ecdsa-with-SHA224` (no params).
    EcdsaWithSha224,
    /// `ecdsa-with-SHA256` (no params).
    EcdsaWithSha256,
    /// `ecdsa-with-SHA384` (no params).
    EcdsaWithSha384,
    /// `ecdsa-with-SHA512` (no params).
    EcdsaWithSha512,

    /// `aes128-CBC` (16-byte IV).
    Aes128Cbc {
        /// 16-byte initialization vector.
        iv: [u8; 16],
    },
    /// `aes192-CBC` (16-byte IV).
    Aes192Cbc {
        /// 16-byte initialization vector.
        iv: [u8; 16],
    },
    /// `aes256-CBC` (16-byte IV).
    Aes256Cbc {
        /// 16-byte initialization vector.
        iv: [u8; 16],
    },
    /// `desCBC` (8-byte IV).
    DesCbc {
        /// 8-byte initialization vector.
        iv: [u8; 8],
    },
    /// `des-EDE3-CBC` (8-byte IV).
    DesEde3Cbc {
        /// 8-byte initialization vector.
        iv: [u8; 8],
    },
    /// `rc2-cbc` (effective key bits + 8-byte IV).
    Rc2Cbc {
        /// Effective key bits (e.g. 40, 64, 128).
        effective_key_bits: u32,
        /// 8-byte initialization vector.
        iv: [u8; 8],
    },

    /// Fallback generic algorithm identifier for unrecognized OIDs (`GenericAlgorithmIdentifier`).
    Generic {
        /// Algorithm OID.
        oid: String,
        /// Optional ASN.1 parameter element.
        parameters: Option<Element>,
    },
}

impl AlgorithmIdentifier {
    /// Parses an `AlgorithmIdentifier` from an ASN.1 `Sequence` (`AlgorithmIdentifier::fromASN1`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Decode`] if the sequence does not have 1 or
    /// 2 elements, the first element is not an OID, or algorithm parameters violate the OID's rules.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.is_empty() || seq.len() > 2 {
            return Err(PkiError::Crypto(format!(
                "AlgorithmIdentifier sequence must have 1 or 2 elements, got {}",
                seq.len()
            )));
        }
        let algo_oid = seq[0].as_oid()?.as_str();
        let param = seq.get(1);

        match algo_oid {
            oid::RSASSA_PSS_ENCRYPTION => {
                if let Some(v) = param {
                    super::pss::PssParameters::from_asn1(v)?;
                }
                Ok(Self::Generic {
                    oid: algo_oid.to_owned(),
                    parameters: param.cloned(),
                })
            }
            oid::RSA_ENCRYPTION => {
                require_null_param(param, algo_oid)?;
                Ok(Self::RsaEncryption)
            }
            oid::EC_PUBLIC_KEY => {
                let p = param.ok_or_else(|| {
                    PkiError::Crypto("ecPublicKey requires namedCurve OID parameter".into())
                })?;
                let curve = p.as_oid()?.as_str().to_owned();
                Ok(Self::EcPublicKey { named_curve: curve })
            }
            oid::X25519 => {
                require_no_param(param, algo_oid)?;
                Ok(Self::X25519)
            }
            oid::X448 => {
                require_no_param(param, algo_oid)?;
                Ok(Self::X448)
            }
            oid::ED25519 => {
                require_no_param(param, algo_oid)?;
                Ok(Self::Ed25519)
            }
            oid::ED448 => {
                require_no_param(param, algo_oid)?;
                Ok(Self::Ed448)
            }
            oid::MD5 => {
                optional_null_param(param, algo_oid)?;
                Ok(Self::Md5)
            }
            oid::SHA1 => Ok(Self::Sha1 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA224 => Ok(Self::Sha224 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA256 => Ok(Self::Sha256 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA384 => Ok(Self::Sha384 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA512 => Ok(Self::Sha512 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::HMAC_WITH_SHA1 => {
                require_no_param(param, algo_oid)?;
                Ok(Self::HmacWithSha1)
            }
            oid::HMAC_WITH_SHA224 => Ok(Self::HmacWithSha224 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::HMAC_WITH_SHA256 => Ok(Self::HmacWithSha256 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::HMAC_WITH_SHA384 => Ok(Self::HmacWithSha384 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::HMAC_WITH_SHA512 => Ok(Self::HmacWithSha512 {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::MD2_WITH_RSA => {
                require_null_param(param, algo_oid)?;
                Ok(Self::Md2WithRsa)
            }
            oid::MD4_WITH_RSA => {
                require_null_param(param, algo_oid)?;
                Ok(Self::Md4WithRsa)
            }
            oid::MD5_WITH_RSA => {
                require_null_param(param, algo_oid)?;
                Ok(Self::Md5WithRsa)
            }
            oid::SHA1_WITH_RSA => {
                require_null_param(param, algo_oid)?;
                Ok(Self::Sha1WithRsa)
            }
            oid::SHA224_WITH_RSA => Ok(Self::Sha224WithRsa {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA256_WITH_RSA => Ok(Self::Sha256WithRsa {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA384_WITH_RSA => Ok(Self::Sha384WithRsa {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::SHA512_WITH_RSA => Ok(Self::Sha512WithRsa {
                has_null_param: optional_null_param(param, algo_oid)?,
            }),
            oid::ECDSA_WITH_SHA1 => {
                require_no_param(param, algo_oid)?;
                Ok(Self::EcdsaWithSha1)
            }
            oid::ECDSA_WITH_SHA224 => {
                optional_null_param(param, algo_oid)?;
                Ok(Self::EcdsaWithSha224)
            }
            oid::ECDSA_WITH_SHA256 => {
                optional_null_param(param, algo_oid)?;
                Ok(Self::EcdsaWithSha256)
            }
            oid::ECDSA_WITH_SHA384 => {
                optional_null_param(param, algo_oid)?;
                Ok(Self::EcdsaWithSha384)
            }
            oid::ECDSA_WITH_SHA512 => {
                optional_null_param(param, algo_oid)?;
                Ok(Self::EcdsaWithSha512)
            }
            oid::AES_128_CBC => Ok(Self::Aes128Cbc {
                iv: parse_iv::<16>(param, algo_oid)?,
            }),
            oid::AES_192_CBC => Ok(Self::Aes192Cbc {
                iv: parse_iv::<16>(param, algo_oid)?,
            }),
            oid::AES_256_CBC => Ok(Self::Aes256Cbc {
                iv: parse_iv::<16>(param, algo_oid)?,
            }),
            oid::DES_CBC => Ok(Self::DesCbc {
                iv: parse_iv::<8>(param, algo_oid)?,
            }),
            oid::DES_EDE3_CBC => Ok(Self::DesEde3Cbc {
                iv: parse_iv::<8>(param, algo_oid)?,
            }),
            oid::RC2_CBC => parse_rc2_params(param),
            other if super::mldsa::supported(other) => {
                require_no_param(param, other)?;
                Ok(Self::Generic {
                    oid: other.to_owned(),
                    parameters: None,
                })
            }
            other => Ok(Self::Generic {
                oid: other.to_owned(),
                parameters: param.cloned(),
            }),
        }
    }

    /// Creates a signature `AlgorithmIdentifier` from an OID using PHP's default parameters.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if `oid_str` is not a recognized signature algorithm OID.
    pub fn signature_from_oid(oid_str: &str) -> Result<Self> {
        match oid_str {
            oid::MD2_WITH_RSA => Ok(Self::Md2WithRsa),
            oid::MD4_WITH_RSA => Ok(Self::Md4WithRsa),
            oid::MD5_WITH_RSA => Ok(Self::Md5WithRsa),
            oid::SHA1_WITH_RSA => Ok(Self::Sha1WithRsa),
            oid::SHA224_WITH_RSA => Ok(Self::Sha224WithRsa { has_null_param: true }),
            oid::SHA256_WITH_RSA => Ok(Self::Sha256WithRsa { has_null_param: true }),
            oid::SHA384_WITH_RSA => Ok(Self::Sha384WithRsa { has_null_param: true }),
            oid::SHA512_WITH_RSA => Ok(Self::Sha512WithRsa { has_null_param: true }),
            oid::ECDSA_WITH_SHA1 => Ok(Self::EcdsaWithSha1),
            oid::ECDSA_WITH_SHA224 => Ok(Self::EcdsaWithSha224),
            oid::ECDSA_WITH_SHA256 => Ok(Self::EcdsaWithSha256),
            oid::ECDSA_WITH_SHA384 => Ok(Self::EcdsaWithSha384),
            oid::ECDSA_WITH_SHA512 => Ok(Self::EcdsaWithSha512),
            oid::ED25519 => Ok(Self::Ed25519),
            oid::ED448 => Ok(Self::Ed448),
            id if super::mldsa::supported(id) => Ok(Self::Generic {
                oid: id.to_owned(),
                parameters: None,
            }),
            other => Err(PkiError::Crypto(format!(
                "unsupported signature algorithm OID: {other}"
            ))),
        }
    }

    /// Returns the OID string of this algorithm identifier.
    #[must_use]
    pub fn oid(&self) -> &str {
        match self {
            Self::RsaEncryption => oid::RSA_ENCRYPTION,
            Self::EcPublicKey { .. } => oid::EC_PUBLIC_KEY,
            Self::X25519 => oid::X25519,
            Self::X448 => oid::X448,
            Self::Ed25519 => oid::ED25519,
            Self::Ed448 => oid::ED448,
            Self::Md5 => oid::MD5,
            Self::Sha1 { .. } => oid::SHA1,
            Self::Sha224 { .. } => oid::SHA224,
            Self::Sha256 { .. } => oid::SHA256,
            Self::Sha384 { .. } => oid::SHA384,
            Self::Sha512 { .. } => oid::SHA512,
            Self::HmacWithSha1 => oid::HMAC_WITH_SHA1,
            Self::HmacWithSha224 { .. } => oid::HMAC_WITH_SHA224,
            Self::HmacWithSha256 { .. } => oid::HMAC_WITH_SHA256,
            Self::HmacWithSha384 { .. } => oid::HMAC_WITH_SHA384,
            Self::HmacWithSha512 { .. } => oid::HMAC_WITH_SHA512,
            Self::Md2WithRsa => oid::MD2_WITH_RSA,
            Self::Md4WithRsa => oid::MD4_WITH_RSA,
            Self::Md5WithRsa => oid::MD5_WITH_RSA,
            Self::Sha1WithRsa => oid::SHA1_WITH_RSA,
            Self::Sha224WithRsa { .. } => oid::SHA224_WITH_RSA,
            Self::Sha256WithRsa { .. } => oid::SHA256_WITH_RSA,
            Self::Sha384WithRsa { .. } => oid::SHA384_WITH_RSA,
            Self::Sha512WithRsa { .. } => oid::SHA512_WITH_RSA,
            Self::EcdsaWithSha1 => oid::ECDSA_WITH_SHA1,
            Self::EcdsaWithSha224 => oid::ECDSA_WITH_SHA224,
            Self::EcdsaWithSha256 => oid::ECDSA_WITH_SHA256,
            Self::EcdsaWithSha384 => oid::ECDSA_WITH_SHA384,
            Self::EcdsaWithSha512 => oid::ECDSA_WITH_SHA512,
            Self::Aes128Cbc { .. } => oid::AES_128_CBC,
            Self::Aes192Cbc { .. } => oid::AES_192_CBC,
            Self::Aes256Cbc { .. } => oid::AES_256_CBC,
            Self::DesCbc { .. } => oid::DES_CBC,
            Self::DesEde3Cbc { .. } => oid::DES_EDE3_CBC,
            Self::Rc2Cbc { .. } => oid::RC2_CBC,
            Self::Generic { oid, .. } => oid,
        }
    }

    /// Returns the human-readable algorithm name matching PHP's `AlgorithmIdentifier::name()`.
    #[must_use]
    pub fn name(&self) -> &str {
        match self {
            Self::RsaEncryption => "rsaEncryption",
            Self::EcPublicKey { .. } => "ecPublicKey",
            Self::X25519 => "id-X25519",
            Self::X448 => "id-X448",
            Self::Ed25519 => "id-Ed25519",
            Self::Ed448 => "id-Ed448",
            Self::Md5 => "md5",
            Self::Sha1 { .. } => "sha1",
            Self::Sha224 { .. } => "sha224",
            Self::Sha256 { .. } => "sha256",
            Self::Sha384 { .. } => "sha384",
            Self::Sha512 { .. } => "sha512",
            Self::HmacWithSha1 => "hmacWithSHA1",
            Self::HmacWithSha224 { .. } => "hmacWithSHA224",
            Self::HmacWithSha256 { .. } => "hmacWithSHA256",
            Self::HmacWithSha384 { .. } => "hmacWithSHA384",
            Self::HmacWithSha512 { .. } => "hmacWithSHA512",
            Self::Md2WithRsa => "md2WithRSAEncryption",
            Self::Md4WithRsa => "md4withRSAEncryption",
            Self::Md5WithRsa => "md5WithRSAEncryption",
            Self::Sha1WithRsa => "sha1-with-rsa-signature",
            Self::Sha224WithRsa { .. } => "sha224WithRSAEncryption",
            Self::Sha256WithRsa { .. } => "sha256WithRSAEncryption",
            Self::Sha384WithRsa { .. } => "sha384WithRSAEncryption",
            Self::Sha512WithRsa { .. } => "sha512WithRSAEncryption",
            Self::EcdsaWithSha1 => "ecdsa-with-SHA1",
            Self::EcdsaWithSha224 => "ecdsa-with-SHA224",
            Self::EcdsaWithSha256 => "ecdsa-with-SHA256",
            Self::EcdsaWithSha384 => "ecdsa-with-SHA384",
            Self::EcdsaWithSha512 => "ecdsa-with-SHA512",
            Self::Aes128Cbc { .. } => "aes128-CBC",
            Self::Aes192Cbc { .. } => "aes192-CBC",
            Self::Aes256Cbc { .. } => "aes256-CBC",
            Self::DesCbc { .. } => "desCBC",
            Self::DesEde3Cbc { .. } => "des-EDE3-CBC",
            Self::Rc2Cbc { .. } => "rc2-cbc",
            Self::Generic { oid, .. } => match oid.as_str() {
                super::mldsa::ML_DSA_44 => "id-ml-dsa-44",
                super::mldsa::ML_DSA_65 => "id-ml-dsa-65",
                super::mldsa::ML_DSA_87 => "id-ml-dsa-87",
                oid::RSASSA_PSS_ENCRYPTION => "rsassaPss",
                other => other,
            },
        }
    }

    /// Returns `true` if this algorithm is a signature algorithm (`SignatureAlgorithmIdentifier`).
    #[must_use]
    pub fn is_signature_algorithm(&self) -> bool {
        if self.oid() == oid::RSASSA_PSS_ENCRYPTION {
            return true;
        }
        if super::mldsa::supported(self.oid()) {
            return true;
        }
        matches!(
            self,
            Self::Md2WithRsa
                | Self::Md4WithRsa
                | Self::Md5WithRsa
                | Self::Sha1WithRsa
                | Self::Sha224WithRsa { .. }
                | Self::Sha256WithRsa { .. }
                | Self::Sha384WithRsa { .. }
                | Self::Sha512WithRsa { .. }
                | Self::EcdsaWithSha1
                | Self::EcdsaWithSha224
                | Self::EcdsaWithSha256
                | Self::EcdsaWithSha384
                | Self::EcdsaWithSha512
                | Self::Ed25519
                | Self::Ed448
        )
    }

    /// Returns `true` if this signature algorithm can be used with `key_algo`
    /// (`SignatureAlgorithmIdentifier::supportsKeyAlgorithm` in PHP).
    #[must_use]
    pub fn supports_key_algorithm(&self, key_algo: &Self) -> bool {
        if self.oid() == oid::RSASSA_PSS_ENCRYPTION {
            return matches!(key_algo.oid(), oid::RSA_ENCRYPTION | oid::RSASSA_PSS_ENCRYPTION);
        }
        if super::mldsa::supported(self.oid()) {
            return self == key_algo;
        }
        match self {
            Self::Md2WithRsa
            | Self::Md4WithRsa
            | Self::Md5WithRsa
            | Self::Sha1WithRsa
            | Self::Sha224WithRsa { .. }
            | Self::Sha256WithRsa { .. }
            | Self::Sha384WithRsa { .. }
            | Self::Sha512WithRsa { .. } => key_algo.oid() == oid::RSA_ENCRYPTION,
            Self::EcdsaWithSha1
            | Self::EcdsaWithSha224
            | Self::EcdsaWithSha256
            | Self::EcdsaWithSha384
            | Self::EcdsaWithSha512 => key_algo.oid() == oid::EC_PUBLIC_KEY,
            Self::Ed25519 => key_algo.oid() == oid::ED25519,
            Self::Ed448 => key_algo.oid() == oid::ED448,
            _ => false,
        }
    }

    /// Returns the cipher key size in bytes for symmetric block ciphers.
    #[must_use]
    pub fn cipher_key_size(&self) -> Option<usize> {
        match self {
            Self::Aes128Cbc { .. } => Some(16),
            Self::Aes192Cbc { .. } => Some(24),
            Self::Aes256Cbc { .. } => Some(32),
            Self::DesCbc { .. } => Some(8),
            Self::DesEde3Cbc { .. } => Some(24),
            Self::Rc2Cbc {
                effective_key_bits, ..
            } => Some((f64::from(*effective_key_bits) / 8.0).round() as usize),
            _ => None,
        }
    }

    /// Returns the cipher block size in bytes for symmetric block ciphers.
    #[must_use]
    pub const fn cipher_block_size(&self) -> Option<usize> {
        match self {
            Self::Aes128Cbc { .. } | Self::Aes192Cbc { .. } | Self::Aes256Cbc { .. } => Some(16),
            Self::DesCbc { .. } | Self::DesEde3Cbc { .. } | Self::Rc2Cbc { .. } => Some(8),
            _ => None,
        }
    }

    /// Returns the initialization vector slice for cipher algorithms.
    #[must_use]
    pub fn initialization_vector(&self) -> Option<&[u8]> {
        match self {
            Self::Aes128Cbc { iv } | Self::Aes192Cbc { iv } | Self::Aes256Cbc { iv } => Some(iv),
            Self::DesCbc { iv } | Self::DesEde3Cbc { iv } | Self::Rc2Cbc { iv, .. } => Some(iv),
            _ => None,
        }
    }

    /// Returns the optional ASN.1 parameters element (`paramsASN1` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if an internal OID is invalid.
    pub fn parameters_asn1(&self) -> Result<Option<Element>> {
        match self {
            Self::RsaEncryption
            | Self::Md5
            | Self::Md2WithRsa
            | Self::Md4WithRsa
            | Self::Md5WithRsa
            | Self::Sha1WithRsa => Ok(Some(Element::Null)),
            Self::EcPublicKey { named_curve } => Ok(Some(Element::ObjectIdentifier(ObjectIdentifier::new(
                named_curve,
            )?))),
            Self::Sha1 { has_null_param }
            | Self::Sha224 { has_null_param }
            | Self::Sha256 { has_null_param }
            | Self::Sha384 { has_null_param }
            | Self::Sha512 { has_null_param }
            | Self::HmacWithSha224 { has_null_param }
            | Self::HmacWithSha256 { has_null_param }
            | Self::HmacWithSha384 { has_null_param }
            | Self::HmacWithSha512 { has_null_param }
            | Self::Sha224WithRsa { has_null_param }
            | Self::Sha256WithRsa { has_null_param }
            | Self::Sha384WithRsa { has_null_param }
            | Self::Sha512WithRsa { has_null_param } => Ok(has_null_param.then_some(Element::Null)),
            Self::X25519
            | Self::X448
            | Self::Ed25519
            | Self::Ed448
            | Self::HmacWithSha1
            | Self::EcdsaWithSha1
            | Self::EcdsaWithSha224
            | Self::EcdsaWithSha256
            | Self::EcdsaWithSha384
            | Self::EcdsaWithSha512 => Ok(None),
            Self::Aes128Cbc { iv } | Self::Aes192Cbc { iv } | Self::Aes256Cbc { iv } => {
                Ok(Some(Element::OctetString(iv.to_vec())))
            }
            Self::DesCbc { iv } | Self::DesEde3Cbc { iv } => Ok(Some(Element::OctetString(iv.to_vec()))),
            Self::Rc2Cbc {
                effective_key_bits,
                iv,
            } => {
                let version = rc2_ekb_to_version(*effective_key_bits);
                Ok(Some(Element::Sequence(vec![
                    Element::Integer(Asn1Integer::from_i64(i64::from(version))),
                    Element::OctetString(iv.to_vec()),
                ])))
            }
            Self::Generic { parameters, .. } => Ok(parameters.clone()),
        }
    }

    /// Encodes this `AlgorithmIdentifier` as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if the OID is invalid.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = vec![Element::ObjectIdentifier(ObjectIdentifier::new(self.oid())?)];
        if let Some(params) = self.parameters_asn1()? {
            items.push(params);
        }
        Ok(Element::Sequence(items))
    }

    /// Encodes this `AlgorithmIdentifier` to DER octets.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if the OID is invalid.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.to_asn1()?.to_der())
    }
}

fn require_null_param(param: Option<&Element>, oid_str: &str) -> Result<()> {
    match param {
        Some(Element::Null) => Ok(()),
        _ => Err(PkiError::Crypto(format!(
            "algorithm {oid_str} requires NULL parameter"
        ))),
    }
}

fn require_no_param(param: Option<&Element>, oid_str: &str) -> Result<()> {
    if param.is_some() {
        return Err(PkiError::Crypto(format!(
            "algorithm {oid_str} must not have parameters"
        )));
    }
    Ok(())
}

fn optional_null_param(param: Option<&Element>, oid_str: &str) -> Result<bool> {
    match param {
        None => Ok(false),
        Some(Element::Null) => Ok(true),
        Some(_) => Err(PkiError::Crypto(format!(
            "algorithm {oid_str} only accepts NULL or absent parameters"
        ))),
    }
}

fn parse_iv<const N: usize>(param: Option<&Element>, oid_str: &str) -> Result<[u8; N]> {
    let p = param.ok_or_else(|| PkiError::Crypto(format!("cipher {oid_str} requires IV")))?;
    let bytes = p.as_octet_string()?;
    bytes.try_into().map_err(|_| {
        PkiError::Crypto(format!(
            "cipher {oid_str} expects {N}-byte IV, got {}",
            bytes.len()
        ))
    })
}

fn parse_rc2_params(param: Option<&Element>) -> Result<AlgorithmIdentifier> {
    let p = param.ok_or_else(|| PkiError::Crypto("rc2-cbc requires parameters".into()))?;
    if let Ok(iv_bytes) = p.as_octet_string() {
        let iv: [u8; 8] = iv_bytes
            .try_into()
            .map_err(|_| PkiError::Crypto("rc2-cbc IV must be 8 bytes".into()))?;
        return Ok(AlgorithmIdentifier::Rc2Cbc {
            effective_key_bits: 32,
            iv,
        });
    }
    let seq = p.as_sequence()?;
    let (ekb, iv_el) = match seq {
        [iv_el] => (32u32, iv_el),
        [ver_el, iv_el] => {
            let ver = ver_el.as_integer()?.to_i64()?;
            if ver < 0 {
                return Err(PkiError::Crypto("rc2ParameterVersion cannot be negative".into()));
            }
            let ver_u32 = u32::try_from(ver)
                .map_err(|_| PkiError::Crypto("rc2ParameterVersion out of range".into()))?;
            (rc2_version_to_ekb(ver_u32), iv_el)
        }
        _ => {
            return Err(PkiError::Crypto("invalid rc2-cbc parameter sequence".into()));
        }
    };
    let iv_bytes = iv_el.as_octet_string()?;
    let iv: [u8; 8] = iv_bytes
        .try_into()
        .map_err(|_| PkiError::Crypto("rc2-cbc IV must be 8 bytes".into()))?;
    Ok(AlgorithmIdentifier::Rc2Cbc {
        effective_key_bits: ekb,
        iv,
    })
}
