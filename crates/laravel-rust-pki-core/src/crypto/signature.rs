//! Cryptographic signature value types (`CryptoTypes\Signature\*` in PHP).

use crate::asn1::{Asn1Integer, BitString, Element};
use crate::crypto::algorithm::AlgorithmIdentifier;
use crate::error::{PkiError, Result};

/// Maximum DER byte length of an `ECDSA-Sig-Value` (`ECSignature::MAX_DER_LENGTH` in PHP).
pub const MAX_EC_SIGNATURE_DER_LEN: usize = 173;

/// Exact byte length of an Ed25519 signature (RFC 8032).
pub const ED25519_SIGNATURE_LEN: usize = 64;

/// Exact byte length of an Ed448 signature (RFC 8032).
pub const ED448_SIGNATURE_LEN: usize = 114;

/// Decoded ECDSA signature `(r, s)` (`CryptoTypes\Signature\ECSignature` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcSignature {
    r: Asn1Integer,
    s: Asn1Integer,
}

impl EcSignature {
    /// Creates an ECDSA signature from integers `r` and `s`.
    #[must_use]
    pub const fn new(r: Asn1Integer, s: Asn1Integer) -> Self {
        Self { r, s }
    }

    /// Decodes an ECDSA signature from DER enforcing strict anti-malleability checks
    /// (`ECSignature::fromDER` in PHP: max 173 bytes, no trailing bytes, exact 2 integers, and
    /// canonical DER round-trip equality).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] on non-canonical or oversized DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        if data.len() > MAX_EC_SIGNATURE_DER_LEN {
            return Err(PkiError::Asn1Decode(format!(
                "ECSignature DER length {} exceeds maximum {MAX_EC_SIGNATURE_DER_LEN}",
                data.len()
            )));
        }
        let el = Element::from_der_exact(data)?;
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(format!(
                "ECSignature must have 2 elements, got {}",
                seq.len()
            )));
        }
        let r = seq[0].as_integer()?.clone();
        let s = seq[1].as_integer()?.clone();
        let sig = Self { r, s };
        if sig.to_der() != data {
            return Err(PkiError::Asn1Decode(
                "ECSignature is not canonically DER encoded".into(),
            ));
        }
        Ok(sig)
    }

    /// Returns the `r` integer component.
    #[must_use]
    pub const fn r(&self) -> &Asn1Integer {
        &self.r
    }

    /// Returns the `s` integer component.
    #[must_use]
    pub const fn s(&self) -> &Asn1Integer {
        &self.s
    }

    /// Encodes as an ASN.1 `Sequence(r, s)`.
    #[must_use]
    pub fn to_asn1(&self) -> Element {
        Element::Sequence(vec![
            Element::Integer(self.r.clone()),
            Element::Integer(self.s.clone()),
        ])
    }

    /// Encodes to DER bytes.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        self.to_asn1().to_der()
    }
}

/// Cryptographic signature wrapper (`CryptoTypes\Signature\Signature` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum Signature {
    /// Raw RSA signature bytes (`RSASignature`).
    Rsa(Vec<u8>),
    /// Canonical DER-encoded ECDSA `(r, s)` signature (`ECSignature`).
    Ec(EcSignature),
    /// Fixed 64-byte Ed25519 signature (`Ed25519Signature`).
    Ed25519([u8; ED25519_SIGNATURE_LEN]),
    /// Fixed 114-byte Ed448 signature (`Ed448Signature`).
    Ed448([u8; ED448_SIGNATURE_LEN]),
    /// Generic fallback signature (`GenericSignature`).
    Generic {
        /// Raw bit string.
        bit_string: BitString,
        /// Associated signature algorithm.
        algorithm: AlgorithmIdentifier,
    },
}

impl Signature {
    /// Parses raw signature bytes according to `algo` (`Signature::fromSignatureData` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] if the signature format or length
    /// does not match `algo`.
    pub fn from_signature_data(data: &[u8], algo: &AlgorithmIdentifier) -> Result<Self> {
        match algo {
            AlgorithmIdentifier::Md2WithRsa
            | AlgorithmIdentifier::Md4WithRsa
            | AlgorithmIdentifier::Md5WithRsa
            | AlgorithmIdentifier::Sha1WithRsa
            | AlgorithmIdentifier::Sha224WithRsa { .. }
            | AlgorithmIdentifier::Sha256WithRsa { .. }
            | AlgorithmIdentifier::Sha384WithRsa { .. }
            | AlgorithmIdentifier::Sha512WithRsa { .. } => Ok(Self::Rsa(data.to_vec())),
            AlgorithmIdentifier::EcdsaWithSha1
            | AlgorithmIdentifier::EcdsaWithSha224
            | AlgorithmIdentifier::EcdsaWithSha256
            | AlgorithmIdentifier::EcdsaWithSha384
            | AlgorithmIdentifier::EcdsaWithSha512 => Ok(Self::Ec(EcSignature::from_der(data)?)),
            AlgorithmIdentifier::Ed25519 => {
                let bytes: [u8; ED25519_SIGNATURE_LEN] = data.try_into().map_err(|_| {
                    PkiError::Asn1Decode(format!(
                        "Ed25519 signature must be {ED25519_SIGNATURE_LEN} bytes, got {}",
                        data.len()
                    ))
                })?;
                Ok(Self::Ed25519(bytes))
            }
            AlgorithmIdentifier::Ed448 => {
                let bytes: [u8; ED448_SIGNATURE_LEN] = data.try_into().map_err(|_| {
                    PkiError::Asn1Decode(format!(
                        "Ed448 signature must be {ED448_SIGNATURE_LEN} bytes, got {}",
                        data.len()
                    ))
                })?;
                Ok(Self::Ed448(bytes))
            }
            other => Ok(Self::Generic {
                bit_string: BitString::from_bytes(data.to_vec()),
                algorithm: other.clone(),
            }),
        }
    }

    /// Returns the signature encoded as an ASN.1 [`BitString`].
    #[must_use]
    pub fn bit_string(&self) -> BitString {
        match self {
            Self::Rsa(bytes) => BitString::from_bytes(bytes.clone()),
            Self::Ec(ec) => BitString::from_bytes(ec.to_der()),
            Self::Ed25519(bytes) => BitString::from_bytes(bytes.to_vec()),
            Self::Ed448(bytes) => BitString::from_bytes(bytes.to_vec()),
            Self::Generic { bit_string, .. } => bit_string.clone(),
        }
    }

    /// Returns the raw signature octets.
    #[must_use]
    pub fn bytes(&self) -> Vec<u8> {
        self.bit_string().bytes().to_vec()
    }
}
