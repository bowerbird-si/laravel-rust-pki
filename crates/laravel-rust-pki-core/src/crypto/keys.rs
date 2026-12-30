//! Asymmetric public/private keys, SPKI (`PublicKeyInfo`), and PKCS#8 (`OneAsymmetricKey` / `PrivateKeyInfo`).
//!
//! PHP equivalent: `SpomkyLabs\Pki\CryptoTypes\Asymmetric\*`.

use sha1::{Digest, Sha1};
use zeroize::{Zeroize, ZeroizeOnDrop};

use crate::asn1::{
    Asn1Integer, BitString, Element, ObjectIdentifier, TaggedElement, assert_tagged_fields, tag,
};
use crate::crypto::algorithm::{AlgorithmIdentifier, oid};
use crate::error::{PkiError, Result};
use crate::pem::{Pem, pem_type};

/// PKCS#1 RSA public key (`CryptoTypes\Asymmetric\RSA\RSAPublicKey` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct RsaPublicKey {
    modulus: Asn1Integer,
    public_exponent: Asn1Integer,
}

impl RsaPublicKey {
    /// Creates an RSA public key from modulus `n` and public exponent `e`.
    #[must_use]
    pub const fn new(modulus: Asn1Integer, public_exponent: Asn1Integer) -> Self {
        Self {
            modulus,
            public_exponent,
        }
    }

    /// Parses a PKCS#1 `RSAPublicKey` ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if the sequence does not contain two integers.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(format!(
                "RSAPublicKey must have 2 elements, got {}",
                seq.len()
            )));
        }
        Ok(Self {
            modulus: seq[0].as_integer()?.clone(),
            public_exponent: seq[1].as_integer()?.clone(),
        })
    }

    /// Decodes a PKCS#1 DER `RSAPublicKey`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] on invalid DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        Self::from_asn1(&Element::from_der_exact(data)?)
    }

    /// Decodes from `RSA PUBLIC KEY` or `PUBLIC KEY` PEM.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Decode`] if PEM type or key type mismatches.
    pub fn from_pem(pem: &Pem) -> Result<Self> {
        match pem.pem_type() {
            pem_type::RSA_PUBLIC_KEY => Self::from_der(pem.data()),
            pem_type::PUBLIC_KEY => {
                let spki = PublicKeyInfo::from_der(pem.data())?;
                match spki.public_key()? {
                    PublicKey::Rsa(pk) => Ok(pk),
                    _ => Err(PkiError::Crypto("PUBLIC KEY is not RSA".into())),
                }
            }
            other => Err(PkiError::Crypto(format!(
                "unexpected PEM type for RSAPublicKey: {other}"
            ))),
        }
    }

    /// Returns the modulus `n`.
    #[must_use]
    pub const fn modulus(&self) -> &Asn1Integer {
        &self.modulus
    }

    /// Returns the public exponent `e`.
    #[must_use]
    pub const fn public_exponent(&self) -> &Asn1Integer {
        &self.public_exponent
    }

    /// Returns the bit length of the modulus `n`.
    #[must_use]
    pub fn modulus_bits(&self) -> usize {
        self.modulus.to_bigint().bits() as usize
    }

    /// Encodes as an ASN.1 `Sequence(n, e)`.
    #[must_use]
    pub fn to_asn1(&self) -> Element {
        Element::Sequence(vec![
            Element::Integer(self.modulus.clone()),
            Element::Integer(self.public_exponent.clone()),
        ])
    }

    /// Encodes to PKCS#1 DER bytes.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        self.to_asn1().to_der()
    }

    /// Encodes as `RSA PUBLIC KEY` PEM.
    #[must_use]
    pub fn to_pem(&self) -> Pem {
        Pem::new(pem_type::RSA_PUBLIC_KEY, self.to_der())
    }
}

/// PKCS#1 RSA private key (`CryptoTypes\Asymmetric\RSA\RSAPrivateKey` in PHP).
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct RsaPrivateKey {
    #[zeroize(skip)]
    modulus: Vec<u8>,
    #[zeroize(skip)]
    public_exponent: Vec<u8>,
    private_exponent: Vec<u8>,
    prime1: Vec<u8>,
    prime2: Vec<u8>,
    exponent1: Vec<u8>,
    exponent2: Vec<u8>,
    coefficient: Vec<u8>,
    #[zeroize(skip)]
    pss: bool,
}

impl RsaPrivateKey {
    /// Parses a PKCS#1 `RSAPrivateKey` ASN.1 `Sequence` (version 0, two-prime).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] on invalid structure or version.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 9 {
            return Err(PkiError::Asn1Decode(format!(
                "RSAPrivateKey must have 9 elements, got {}",
                seq.len()
            )));
        }
        let version = seq[0].as_integer()?.to_i64()?;
        if version != 0 {
            return Err(PkiError::Crypto(format!(
                "unsupported RSAPrivateKey version {version} (multi-prime not supported)"
            )));
        }
        Ok(Self {
            modulus: seq[1].as_integer()?.content_der().to_vec(),
            public_exponent: seq[2].as_integer()?.content_der().to_vec(),
            private_exponent: seq[3].as_integer()?.content_der().to_vec(),
            prime1: seq[4].as_integer()?.content_der().to_vec(),
            prime2: seq[5].as_integer()?.content_der().to_vec(),
            exponent1: seq[6].as_integer()?.content_der().to_vec(),
            exponent2: seq[7].as_integer()?.content_der().to_vec(),
            coefficient: seq[8].as_integer()?.content_der().to_vec(),
            pss: false,
        })
    }

    /// Decodes a PKCS#1 DER `RSAPrivateKey`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] on invalid DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        Self::from_asn1(&Element::from_der_exact(data)?)
    }

    /// Marks this RSA private key as RSASSA-PSS (`RSASSAPSSPrivateKey` in PHP).
    #[must_use]
    pub fn into_pss(mut self) -> Self {
        self.pss = true;
        self
    }

    /// Returns `true` if this is an `RSASSAPSSPrivateKey`.
    #[must_use]
    pub const fn is_pss(&self) -> bool {
        self.pss
    }

    /// Returns the modulus `n` as an [`Asn1Integer`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if stored octets are invalid.
    pub fn modulus(&self) -> Result<Asn1Integer> {
        Asn1Integer::from_content_der(&self.modulus)
    }

    /// Returns the public exponent `e` as an [`Asn1Integer`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if stored octets are invalid.
    pub fn public_exponent(&self) -> Result<Asn1Integer> {
        Asn1Integer::from_content_der(&self.public_exponent)
    }

    /// Returns the private exponent `d` as an [`Asn1Integer`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if stored octets are invalid.
    pub fn private_exponent(&self) -> Result<Asn1Integer> {
        Asn1Integer::from_content_der(&self.private_exponent)
    }

    /// Returns `prime1` (`p`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if stored octets are invalid.
    pub fn prime1(&self) -> Result<Asn1Integer> {
        Asn1Integer::from_content_der(&self.prime1)
    }

    /// Returns `prime2` (`q`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if stored octets are invalid.
    pub fn prime2(&self) -> Result<Asn1Integer> {
        Asn1Integer::from_content_der(&self.prime2)
    }

    /// Derives the corresponding [`RsaPublicKey`].
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if internal octets are invalid.
    pub fn public_key(&self) -> Result<RsaPublicKey> {
        Ok(RsaPublicKey::new(self.modulus()?, self.public_exponent()?))
    }

    /// Encodes as PKCS#1 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] if internal octets are invalid.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(Element::Sequence(vec![
            Element::Integer(Asn1Integer::from_i64(0)),
            Element::Integer(Asn1Integer::from_content_der(&self.modulus)?),
            Element::Integer(Asn1Integer::from_content_der(&self.public_exponent)?),
            Element::Integer(Asn1Integer::from_content_der(&self.private_exponent)?),
            Element::Integer(Asn1Integer::from_content_der(&self.prime1)?),
            Element::Integer(Asn1Integer::from_content_der(&self.prime2)?),
            Element::Integer(Asn1Integer::from_content_der(&self.exponent1)?),
            Element::Integer(Asn1Integer::from_content_der(&self.exponent2)?),
            Element::Integer(Asn1Integer::from_content_der(&self.coefficient)?),
        ])
        .to_der())
    }
}

/// Elliptic curve public key (`CryptoTypes\Asymmetric\EC\ECPublicKey` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct EcPublicKey {
    ec_point: Vec<u8>,
    named_curve: Option<String>,
}

impl EcPublicKey {
    /// Creates an EC public key from an SEC 1 encoded point (`0x02`, `0x03`, or `0x04` prefix).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if the point is empty or has an invalid prefix byte.
    pub fn new(ec_point: Vec<u8>, named_curve: Option<String>) -> Result<Self> {
        match ec_point.first() {
            Some(0x02..=0x04) => Ok(Self {
                ec_point,
                named_curve,
            }),
            _ => Err(PkiError::Crypto(
                "invalid ECPublicKey point encoding (expected 0x02, 0x03, or 0x04 prefix)".into(),
            )),
        }
    }

    /// Returns the raw SEC 1 EC point octets.
    #[must_use]
    pub fn ec_point(&self) -> &[u8] {
        &self.ec_point
    }

    /// Returns `true` if the point uses compressed encoding (`0x02` or `0x03`).
    #[must_use]
    pub fn is_compressed(&self) -> bool {
        matches!(self.ec_point.first(), Some(0x02 | 0x03))
    }

    /// Returns the optional named curve OID.
    #[must_use]
    pub fn named_curve(&self) -> Option<&str> {
        self.named_curve.as_deref()
    }

    /// Returns the `(x, y)` coordinate octets for an uncompressed point (`curvePointOctets`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if compressed or odd length.
    pub fn curve_point_octets(&self) -> Result<(&[u8], &[u8])> {
        if self.is_compressed() {
            return Err(PkiError::Crypto(
                "cannot extract (x, y) octets from compressed EC point".into(),
            ));
        }
        let body = &self.ec_point[1..];
        if body.is_empty() || !body.len().is_multiple_of(2) {
            return Err(PkiError::Crypto("invalid uncompressed EC point length".into()));
        }
        let half = body.len() / 2;
        Ok((&body[..half], &body[half..]))
    }

    /// Returns the `subjectPublicKey` bit string (`BitString` directly over EC point bytes).
    #[must_use]
    pub fn subject_public_key(&self) -> BitString {
        BitString::from_bytes(self.ec_point.clone())
    }
}

/// SEC 1 / RFC 5915 EC private key (`CryptoTypes\Asymmetric\EC\ECPrivateKey` in PHP).
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct EcPrivateKey {
    private_key: Vec<u8>,
    #[zeroize(skip)]
    named_curve: Option<String>,
    #[zeroize(skip)]
    public_key: Option<Vec<u8>>,
}

impl EcPrivateKey {
    /// Creates an EC private key.
    #[must_use]
    pub fn new(private_key: Vec<u8>, named_curve: Option<String>, public_key: Option<Vec<u8>>) -> Self {
        Self {
            private_key,
            named_curve,
            public_key,
        }
    }

    /// Parses an RFC 5915 `ECPrivateKey` ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] if malformed or version != 1.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() < 2 {
            return Err(PkiError::Asn1Decode("ECPrivateKey too short".into()));
        }
        let version = seq[0].as_integer()?.to_i64()?;
        if version != 1 {
            return Err(PkiError::Crypto(format!(
                "unsupported ECPrivateKey version {version}"
            )));
        }
        let private_key = seq[1].as_octet_string()?.to_vec();
        assert_tagged_fields(seq, "ECPrivateKey", 2, &[0, 1])?;

        let mut named_curve = None;
        let mut public_key = None;
        for item in &seq[2..] {
            let t = item.expect_context_tagged(None)?;
            match t.tag {
                0 => {
                    named_curve = Some(t.as_explicit()?.as_oid()?.as_str().to_owned());
                }
                1 => {
                    let bs = t.as_explicit()?.as_bit_string()?.clone();
                    public_key = Some(bs.bytes().to_vec());
                }
                _ => {}
            }
        }
        Ok(Self {
            private_key,
            named_curve,
            public_key,
        })
    }

    /// Decodes a DER `ECPrivateKey`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] on invalid DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        Self::from_asn1(&Element::from_der_exact(data)?)
    }

    /// Returns a copy with `named_curve` set (`ECPrivateKey::withNamedCurve`).
    #[must_use]
    pub fn with_named_curve(&self, curve: Option<String>) -> Self {
        Self {
            private_key: self.private_key.clone(),
            named_curve: curve,
            public_key: self.public_key.clone(),
        }
    }

    /// Returns the raw private scalar octets.
    #[must_use]
    pub fn private_key_octets(&self) -> &[u8] {
        &self.private_key
    }

    /// Returns the optional named curve OID.
    #[must_use]
    pub fn named_curve(&self) -> Option<&str> {
        self.named_curve.as_deref()
    }

    /// Returns the embedded public key if present.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if no public key is embedded or the point is invalid.
    pub fn public_key(&self) -> Result<EcPublicKey> {
        let point = self
            .public_key
            .as_ref()
            .ok_or_else(|| PkiError::Crypto("ECPrivateKey has no embedded public key".into()))?;
        EcPublicKey::new(point.clone(), self.named_curve.clone())
    }

    /// Encodes as an RFC 5915 DER `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if `named_curve` is an invalid OID.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        let mut items = vec![
            Element::Integer(Asn1Integer::from_i64(1)),
            Element::OctetString(self.private_key.clone()),
        ];
        if let Some(curve) = &self.named_curve {
            let oid_el = Element::ObjectIdentifier(ObjectIdentifier::new(curve)?);
            items.push(Element::Tagged(TaggedElement::explicit_context(0, &oid_el)));
        }
        if let Some(pub_bytes) = &self.public_key {
            let bs = Element::BitString(BitString::from_bytes(pub_bytes.clone()));
            items.push(Element::Tagged(TaggedElement::explicit_context(1, &bs)));
        }
        Ok(Element::Sequence(items).to_der())
    }
}

/// RFC 8410 public key kind (`Ed25519`, `Ed448`, `X25519`, `X448`).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum Rfc8410Kind {
    /// Ed25519 (32 bytes).
    Ed25519,
    /// Ed448 (57 bytes).
    Ed448,
    /// X25519 (32 bytes).
    X25519,
    /// X448 (56 bytes).
    X448,
}

impl Rfc8410Kind {
    /// Required exact raw key length in bytes.
    #[must_use]
    pub const fn key_len(self) -> usize {
        match self {
            Self::Ed25519 | Self::X25519 => 32,
            Self::Ed448 => 57,
            Self::X448 => 56,
        }
    }

    /// Corresponding [`AlgorithmIdentifier`].
    #[must_use]
    pub const fn algorithm_identifier(self) -> AlgorithmIdentifier {
        match self {
            Self::Ed25519 => AlgorithmIdentifier::Ed25519,
            Self::Ed448 => AlgorithmIdentifier::Ed448,
            Self::X25519 => AlgorithmIdentifier::X25519,
            Self::X448 => AlgorithmIdentifier::X448,
        }
    }
}

/// RFC 8410 raw public key (`Ed25519PublicKey`, `Ed448PublicKey`, `X25519PublicKey`, `X448PublicKey`).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Rfc8410PublicKey {
    kind: Rfc8410Kind,
    bytes: Vec<u8>,
}

impl Rfc8410PublicKey {
    /// Creates an RFC 8410 public key enforcing exact key byte length.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if `bytes.len() != kind.key_len()`.
    pub fn new(kind: Rfc8410Kind, bytes: Vec<u8>) -> Result<Self> {
        if bytes.len() != kind.key_len() {
            return Err(PkiError::Crypto(format!(
                "{kind:?} public key must be {} bytes, got {}",
                kind.key_len(),
                bytes.len()
            )));
        }
        Ok(Self { kind, bytes })
    }

    /// Returns the RFC 8410 algorithm kind.
    #[must_use]
    pub const fn kind(&self) -> Rfc8410Kind {
        self.kind
    }

    /// Returns the raw public key bytes.
    #[must_use]
    pub fn bytes(&self) -> &[u8] {
        &self.bytes
    }
}

/// RFC 8410 raw private key (`Ed25519PrivateKey`, `Ed448PrivateKey`, `X25519PrivateKey`, `X448PrivateKey`).
#[derive(Clone, PartialEq, Eq, ZeroizeOnDrop)]
pub struct Rfc8410PrivateKey {
    #[zeroize(skip)]
    kind: Rfc8410Kind,
    private_bytes: Vec<u8>,
    #[zeroize(skip)]
    public_bytes: Option<Vec<u8>>,
}

impl Rfc8410PrivateKey {
    /// Creates an RFC 8410 private key enforcing exact key byte lengths.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if either private or optional public key length mismatches.
    pub fn new(kind: Rfc8410Kind, private_bytes: Vec<u8>, public_bytes: Option<Vec<u8>>) -> Result<Self> {
        if private_bytes.len() != kind.key_len() {
            return Err(PkiError::Crypto(format!(
                "{kind:?} private key must be {} bytes, got {}",
                kind.key_len(),
                private_bytes.len()
            )));
        }
        if let Some(ref pub_b) = public_bytes
            && pub_b.len() != kind.key_len()
        {
            return Err(PkiError::Crypto(format!(
                "{kind:?} public key must be {} bytes, got {}",
                kind.key_len(),
                pub_b.len()
            )));
        }
        Ok(Self {
            kind,
            private_bytes,
            public_bytes,
        })
    }

    /// Returns the RFC 8410 algorithm kind.
    #[must_use]
    pub const fn kind(&self) -> Rfc8410Kind {
        self.kind
    }

    /// Returns the raw private key bytes.
    #[must_use]
    pub fn private_bytes(&self) -> &[u8] {
        &self.private_bytes
    }

    /// Returns the optional raw public key bytes.
    #[must_use]
    pub fn public_bytes(&self) -> Option<&[u8]> {
        self.public_bytes.as_deref()
    }

    /// Returns the stored public key or derives it from the RFC 8410 private key.
    pub fn public_key(&self) -> Result<Rfc8410PublicKey> {
        let bytes = match (&self.public_bytes, self.kind) {
            (Some(b), _) => b.clone(),
            (None, Rfc8410Kind::Ed25519) => {
                let seed = self
                    .private_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| PkiError::Crypto("invalid Ed25519 seed".into()))?;
                ed25519_dalek::SigningKey::from_bytes(seed)
                    .verifying_key()
                    .to_bytes()
                    .to_vec()
            }
            (None, Rfc8410Kind::Ed448) => {
                ed448_goldilocks_plus::SigningKey::try_from(self.private_bytes.as_slice())
                    .map_err(|_| PkiError::Crypto("invalid Ed448 seed".into()))?
                    .verifying_key()
                    .to_bytes()
                    .to_vec()
            }
            (None, Rfc8410Kind::X25519) => {
                let seed = self
                    .private_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| PkiError::Crypto("invalid X25519 seed".into()))?;
                curve25519_dalek::montgomery::MontgomeryPoint::mul_base_clamped(seed)
                    .to_bytes()
                    .to_vec()
            }
            (None, Rfc8410Kind::X448) => {
                let seed = self
                    .private_bytes
                    .as_slice()
                    .try_into()
                    .map_err(|_| PkiError::Crypto("invalid X448 seed".into()))?;
                x448::x448(seed, x448::X448_BASEPOINT_BYTES)
                    .ok_or_else(|| PkiError::Crypto("invalid X448 key".into()))?
                    .to_vec()
            }
        };
        Rfc8410PublicKey::new(self.kind, bytes)
    }
}

/// Typed asymmetric public key (`CryptoTypes\Asymmetric\PublicKey` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PublicKey {
    /// RSA public key.
    Rsa(RsaPublicKey),
    /// EC public key.
    Ec(EcPublicKey),
    /// RFC 8410 public key (`Ed25519`, `Ed448`, `X25519`, `X448`).
    Rfc8410(Rfc8410PublicKey),
}

impl PublicKey {
    /// Returns the PHP class short name for conformance reporting.
    #[must_use]
    pub fn php_class_name(&self) -> &'static str {
        match self {
            Self::Rsa(_) => "RSAPublicKey",
            Self::Ec(_) => "ECPublicKey",
            Self::Rfc8410(k) => match k.kind() {
                Rfc8410Kind::Ed25519 => "Ed25519PublicKey",
                Rfc8410Kind::Ed448 => "Ed448PublicKey",
                Rfc8410Kind::X25519 => "X25519PublicKey",
                Rfc8410Kind::X448 => "X448PublicKey",
            },
        }
    }
}

/// Typed asymmetric private key (`CryptoTypes\Asymmetric\PrivateKey` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub enum PrivateKey {
    /// RSA private key (standard or RSASSA-PSS).
    Rsa(RsaPrivateKey),
    /// EC private key.
    Ec(EcPrivateKey),
    /// RFC 8410 private key (`Ed25519`, `Ed448`, `X25519`, `X448`).
    Rfc8410(Rfc8410PrivateKey),
}

impl PrivateKey {
    /// Returns the PHP class short name for conformance reporting.
    #[must_use]
    pub fn php_class_name(&self) -> &'static str {
        match self {
            Self::Rsa(k) => {
                if k.is_pss() {
                    "RSASSAPSSPrivateKey"
                } else {
                    "RSAPrivateKey"
                }
            }
            Self::Ec(_) => "ECPrivateKey",
            Self::Rfc8410(k) => match k.kind() {
                Rfc8410Kind::Ed25519 => "Ed25519PrivateKey",
                Rfc8410Kind::Ed448 => "Ed448PrivateKey",
                Rfc8410Kind::X25519 => "X25519PrivateKey",
                Rfc8410Kind::X448 => "X448PrivateKey",
            },
        }
    }
}

/// X.509 `SubjectPublicKeyInfo` (`CryptoTypes\Asymmetric\PublicKeyInfo` in PHP).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PublicKeyInfo {
    algorithm: AlgorithmIdentifier,
    public_key_data: BitString,
}

impl PublicKeyInfo {
    /// Creates a `PublicKeyInfo` from its algorithm identifier and `subjectPublicKey` bit string.
    #[must_use]
    pub const fn new(algorithm: AlgorithmIdentifier, public_key_data: BitString) -> Self {
        Self {
            algorithm,
            public_key_data,
        }
    }

    /// Parses a `SubjectPublicKeyInfo` ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] if malformed.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() != 2 {
            return Err(PkiError::Asn1Decode(format!(
                "SubjectPublicKeyInfo must have 2 elements, got {}",
                seq.len()
            )));
        }
        let algorithm = AlgorithmIdentifier::from_asn1(&seq[0])?;
        let public_key_data = seq[1].as_bit_string()?.clone();
        Ok(Self {
            algorithm,
            public_key_data,
        })
    }

    /// Decodes a DER `SubjectPublicKeyInfo`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] on invalid DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        Self::from_asn1(&Element::from_der_exact(data)?)
    }

    /// Decodes from `PUBLIC KEY` or `RSA PUBLIC KEY` PEM (`PublicKeyInfo::fromPEM`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Decode`] if invalid.
    pub fn from_pem(pem: &Pem) -> Result<Self> {
        match pem.pem_type() {
            pem_type::PUBLIC_KEY => Self::from_der(pem.data()),
            pem_type::RSA_PUBLIC_KEY => {
                let rsa = RsaPublicKey::from_der(pem.data())?;
                Ok(Self::new(
                    AlgorithmIdentifier::RsaEncryption,
                    BitString::from_bytes(rsa.to_der()),
                ))
            }
            other => Err(PkiError::Crypto(format!(
                "unexpected PEM type for PublicKeyInfo: {other}"
            ))),
        }
    }

    /// Returns the algorithm identifier.
    #[must_use]
    pub const fn algorithm_identifier(&self) -> &AlgorithmIdentifier {
        &self.algorithm
    }

    /// Returns the `subjectPublicKey` bit string.
    #[must_use]
    pub const fn public_key_data(&self) -> &BitString {
        &self.public_key_data
    }

    /// Decodes the inner typed [`PublicKey`] (`PublicKeyInfo::publicKey` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Decode`] if unsupported or malformed.
    pub fn public_key(&self) -> Result<PublicKey> {
        match &self.algorithm {
            algo if matches!(algo.oid(), oid::RSA_ENCRYPTION | oid::RSASSA_PSS_ENCRYPTION) => {
                if self.public_key_data.unused_bits() != 0 {
                    return Err(PkiError::Crypto("RSA key has unused bits".into()));
                }
                Ok(PublicKey::Rsa(RsaPublicKey::from_der(
                    self.public_key_data.bytes(),
                )?))
            }
            AlgorithmIdentifier::EcPublicKey { named_curve } => Ok(PublicKey::Ec(EcPublicKey::new(
                self.public_key_data.bytes().to_vec(),
                Some(named_curve.clone()),
            )?)),
            AlgorithmIdentifier::Ed25519 => Ok(PublicKey::Rfc8410(Rfc8410PublicKey::new(
                Rfc8410Kind::Ed25519,
                self.public_key_data.bytes().to_vec(),
            )?)),
            AlgorithmIdentifier::Ed448 => Ok(PublicKey::Rfc8410(Rfc8410PublicKey::new(
                Rfc8410Kind::Ed448,
                self.public_key_data.bytes().to_vec(),
            )?)),
            AlgorithmIdentifier::X25519 => Ok(PublicKey::Rfc8410(Rfc8410PublicKey::new(
                Rfc8410Kind::X25519,
                self.public_key_data.bytes().to_vec(),
            )?)),
            AlgorithmIdentifier::X448 => Ok(PublicKey::Rfc8410(Rfc8410PublicKey::new(
                Rfc8410Kind::X448,
                self.public_key_data.bytes().to_vec(),
            )?)),
            other => Err(PkiError::Crypto(format!(
                "unsupported public key algorithm: {}",
                other.oid()
            ))),
        }
    }

    /// Computes RFC 5280 §4.2.1.2 method 1 key identifier (20-byte SHA-1 of `subjectPublicKey`
    /// octets, `PublicKeyInfo::keyIdentifier` in PHP).
    #[must_use]
    pub fn key_identifier(&self) -> [u8; 20] {
        let digest = Sha1::digest(self.public_key_data.bytes());
        let mut out = [0u8; 20];
        out.copy_from_slice(&digest);
        out
    }

    /// Computes RFC 5280 §4.2.1.2 method 2 64-bit key identifier (`0x40 | (low4)` + last 7 bytes
    /// of SHA-1, `PublicKeyInfo::keyIdentifier64` in PHP).
    #[must_use]
    pub fn key_identifier64(&self) -> [u8; 8] {
        let sha = self.key_identifier();
        let mut out = [0u8; 8];
        out[0] = 0x40 | (sha[12] & 0x0F);
        out[1..8].copy_from_slice(&sha[13..20]);
        out
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] if algorithm encoding fails.
    pub fn to_asn1(&self) -> Result<Element> {
        Ok(Element::Sequence(vec![
            self.algorithm.to_asn1()?,
            Element::BitString(self.public_key_data.clone()),
        ]))
    }

    /// Encodes to DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.to_asn1()?.to_der())
    }

    /// Encodes as `PUBLIC KEY` PEM.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_pem(&self) -> Result<Pem> {
        Ok(Pem::new(pem_type::PUBLIC_KEY, self.to_der()?))
    }
}

/// PKCS#8 / RFC 5958 `OneAsymmetricKey` / `PrivateKeyInfo` (`OneAsymmetricKey` and `PrivateKeyInfo` in PHP).
#[derive(Clone, PartialEq, Eq)]
pub struct OneAsymmetricKey {
    version: u8,
    algorithm: AlgorithmIdentifier,
    private_key_data: Vec<u8>,
    attributes: Option<Vec<Element>>,
    public_key_data: Option<BitString>,
}

impl Drop for OneAsymmetricKey {
    fn drop(&mut self) {
        self.private_key_data.zeroize();
    }
}

/// Alias matching PHP's `PrivateKeyInfo` (PKCS#8 v1 wrapper over `OneAsymmetricKey`).
pub type PrivateKeyInfo = OneAsymmetricKey;

impl OneAsymmetricKey {
    /// PKCS#8 version 1 (`0`).
    pub const VERSION_1: u8 = 0;
    /// RFC 5958 version 2 (`1`).
    pub const VERSION_2: u8 = 1;

    /// Creates a new `OneAsymmetricKey` (`VERSION_1` if `public_key_data` is `None`, else `VERSION_2`).
    #[must_use]
    pub fn new(
        algorithm: AlgorithmIdentifier,
        private_key_data: Vec<u8>,
        attributes: Option<Vec<Element>>,
        public_key_data: Option<BitString>,
    ) -> Self {
        let version = if public_key_data.is_some() {
            Self::VERSION_2
        } else {
            Self::VERSION_1
        };
        Self {
            version,
            algorithm,
            private_key_data,
            attributes,
            public_key_data,
        }
    }

    /// Parses an ASN.1 `Sequence` (`OneAsymmetricKey::fromASN1` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] on malformed input.
    pub fn from_asn1(el: &Element) -> Result<Self> {
        let seq = el.as_sequence()?;
        if seq.len() < 3 {
            return Err(PkiError::Asn1Decode("OneAsymmetricKey too short".into()));
        }
        let ver_i = seq[0].as_integer()?.to_i64()?;
        let version = match ver_i {
            0 => Self::VERSION_1,
            1 => Self::VERSION_2,
            _ => {
                return Err(PkiError::Crypto(format!(
                    "unsupported OneAsymmetricKey version {ver_i}"
                )));
            }
        };
        let algorithm = AlgorithmIdentifier::from_asn1(&seq[1])?;
        let private_key_data = seq[2].as_octet_string()?.to_vec();
        assert_tagged_fields(seq, "OneAsymmetricKey", 3, &[0, 1])?;

        let mut attributes = None;
        let mut public_key_data = None;
        for item in &seq[3..] {
            let t = item.expect_context_tagged(None)?;
            match t.tag {
                0 => {
                    let set = t.as_implicit(tag::SET)?.as_set()?.to_vec();
                    attributes = Some(set);
                }
                1 => {
                    let bs = t.as_implicit(tag::BIT_STRING)?.as_bit_string()?.clone();
                    public_key_data = Some(bs);
                }
                _ => {}
            }
        }
        Ok(Self {
            version,
            algorithm,
            private_key_data,
            attributes,
            public_key_data,
        })
    }

    /// Decodes a DER `OneAsymmetricKey`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Decode`] or [`PkiError::Crypto`] on invalid DER.
    pub fn from_der(data: &[u8]) -> Result<Self> {
        Self::from_asn1(&Element::from_der_exact(data)?)
    }

    /// Decodes from `PRIVATE KEY`, `RSA PRIVATE KEY`, or `EC PRIVATE KEY` PEM.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Decode`] if invalid.
    pub fn from_pem(pem: &Pem) -> Result<Self> {
        match pem.pem_type() {
            pem_type::PRIVATE_KEY => Self::from_der(pem.data()),
            pem_type::RSA_PRIVATE_KEY => {
                let rsa = RsaPrivateKey::from_der(pem.data())?;
                Ok(Self::new(
                    AlgorithmIdentifier::RsaEncryption,
                    rsa.to_der()?,
                    None,
                    None,
                ))
            }
            pem_type::EC_PRIVATE_KEY => {
                let ec = EcPrivateKey::from_der(pem.data())?;
                let curve = ec
                    .named_curve()
                    .ok_or_else(|| PkiError::Crypto("EC PRIVATE KEY missing namedCurve".into()))?
                    .to_owned();
                Ok(Self::new(
                    AlgorithmIdentifier::EcPublicKey { named_curve: curve },
                    ec.to_der()?,
                    None,
                    None,
                ))
            }
            other => Err(PkiError::Crypto(format!(
                "unexpected PEM type for OneAsymmetricKey: {other}"
            ))),
        }
    }

    /// Returns the PKCS#8 version (`0` or `1`).
    #[must_use]
    pub const fn version(&self) -> u8 {
        self.version
    }

    /// Returns the algorithm identifier.
    #[must_use]
    pub const fn algorithm_identifier(&self) -> &AlgorithmIdentifier {
        &self.algorithm
    }

    /// Returns the raw inner `privateKey` octet string bytes.
    #[must_use]
    pub fn private_key_data(&self) -> &[u8] {
        &self.private_key_data
    }

    /// Returns `true` if optional `[1] publicKey` is present.
    #[must_use]
    pub const fn has_public_key_data(&self) -> bool {
        self.public_key_data.is_some()
    }

    /// Returns optional `[1] publicKey` bit string.
    #[must_use]
    pub const fn public_key_data(&self) -> Option<&BitString> {
        self.public_key_data.as_ref()
    }

    /// Decodes the typed inner [`PrivateKey`] (`OneAsymmetricKey::privateKey` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] or [`PkiError::Asn1Decode`] if unsupported or malformed.
    pub fn private_key(&self) -> Result<PrivateKey> {
        match &self.algorithm {
            AlgorithmIdentifier::RsaEncryption => {
                Ok(PrivateKey::Rsa(RsaPrivateKey::from_der(&self.private_key_data)?))
            }
            AlgorithmIdentifier::Generic { oid: o, .. } if o == oid::RSASSA_PSS_ENCRYPTION => Ok(
                PrivateKey::Rsa(RsaPrivateKey::from_der(&self.private_key_data)?.into_pss()),
            ),
            AlgorithmIdentifier::EcPublicKey { named_curve } => {
                let mut ec = EcPrivateKey::from_der(&self.private_key_data)?;
                if ec.named_curve().is_none() {
                    ec = ec.with_named_curve(Some(named_curve.clone()));
                }
                Ok(PrivateKey::Ec(ec))
            }
            AlgorithmIdentifier::Ed25519
            | AlgorithmIdentifier::Ed448
            | AlgorithmIdentifier::X25519
            | AlgorithmIdentifier::X448 => {
                let kind = match self.algorithm {
                    AlgorithmIdentifier::Ed25519 => Rfc8410Kind::Ed25519,
                    AlgorithmIdentifier::Ed448 => Rfc8410Kind::Ed448,
                    AlgorithmIdentifier::X25519 => Rfc8410Kind::X25519,
                    _ => Rfc8410Kind::X448,
                };
                // RFC 8410 CurvePrivateKey ::= OCTET STRING
                let raw = Element::from_der_exact(&self.private_key_data)?
                    .as_octet_string()?
                    .to_vec();
                let pub_b = self.public_key_data.as_ref().map(|bs| bs.bytes().to_vec());
                Ok(PrivateKey::Rfc8410(Rfc8410PrivateKey::new(kind, raw, pub_b)?))
            }
            other => Err(PkiError::Crypto(format!(
                "unsupported private key algorithm: {}",
                other.oid()
            ))),
        }
    }

    /// Derives the corresponding [`PublicKeyInfo`] (`OneAsymmetricKey::publicKeyInfo` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if public key material is not embedded (e.g. RFC 8410 v1 key
    /// without `[1] publicKey`).
    pub fn public_key_info(&self) -> Result<PublicKeyInfo> {
        if super::mldsa::supported(self.algorithm.oid()) {
            return super::mldsa::public(self);
        }
        if let Some(bs) = &self.public_key_data {
            return Ok(PublicKeyInfo::new(self.algorithm.clone(), bs.clone()));
        }
        match self.private_key()? {
            PrivateKey::Rsa(rsa) => {
                let pub_k = rsa.public_key()?;
                Ok(PublicKeyInfo::new(
                    self.algorithm.clone(),
                    BitString::from_bytes(pub_k.to_der()),
                ))
            }
            PrivateKey::Ec(ec) => {
                let pub_k = ec.public_key()?;
                let curve = pub_k
                    .named_curve()
                    .ok_or_else(|| PkiError::Crypto("EC key missing namedCurve".into()))?
                    .to_owned();
                Ok(PublicKeyInfo::new(
                    AlgorithmIdentifier::EcPublicKey { named_curve: curve },
                    pub_k.subject_public_key(),
                ))
            }
            PrivateKey::Rfc8410(k) => {
                let pub_k = k.public_key()?;
                Ok(PublicKeyInfo::new(
                    k.kind().algorithm_identifier(),
                    BitString::from_bytes(pub_k.bytes().to_vec()),
                ))
            }
        }
    }

    /// Encodes as an ASN.1 `Sequence`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_asn1(&self) -> Result<Element> {
        let mut items = vec![
            Element::Integer(Asn1Integer::from_i64(i64::from(self.version))),
            self.algorithm.to_asn1()?,
            Element::OctetString(self.private_key_data.clone()),
        ];
        if let Some(attrs) = &self.attributes {
            let set = Element::set_of_sorted(attrs.clone());
            items.push(Element::Tagged(TaggedElement::implicit_context(0, &set)));
        }
        if let Some(pub_bs) = &self.public_key_data {
            let bs = Element::BitString(pub_bs.clone());
            items.push(Element::Tagged(TaggedElement::implicit_context(1, &bs)));
        }
        Ok(Element::Sequence(items))
    }

    /// Encodes to PKCS#8 DER bytes.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_der(&self) -> Result<Vec<u8>> {
        Ok(self.to_asn1()?.to_der())
    }

    /// Encodes as `PRIVATE KEY` PEM.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Asn1Encode`] on encoding failure.
    pub fn to_pem(&self) -> Result<Pem> {
        Ok(Pem::new(pem_type::PRIVATE_KEY, self.to_der()?))
    }

    /// Constructs a PKCS#8 v2 [`OneAsymmetricKey`] for Ed25519 from a 32-byte private seed,
    /// deriving the matching public key automatically.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if constructing the key representation fails.
    pub fn from_ed25519_seed(seed: [u8; 32]) -> Result<Self> {
        let signing = ed25519_dalek::SigningKey::from_bytes(&seed);
        let pub_bytes = signing.verifying_key().to_bytes().to_vec();
        let priv_der = Element::OctetString(seed.to_vec()).to_der();
        let pub_bits = BitString::new(pub_bytes, 0)?;
        Ok(Self::new(
            AlgorithmIdentifier::Ed25519,
            priv_der,
            None,
            Some(pub_bits),
        ))
    }

    /// Generates a fresh ephemeral Ed25519 [`OneAsymmetricKey`] using the OS CSPRNG.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if key construction fails.
    pub fn generate_ed25519() -> Result<Self> {
        use rand::RngExt;
        let mut seed = [0u8; 32];
        rand::rng().fill(&mut seed);
        let key = Self::from_ed25519_seed(seed);
        seed.zeroize();
        key
    }
}
impl std::fmt::Debug for RsaPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("RsaPrivateKey([redacted])")
    }
}
impl std::fmt::Debug for EcPrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EcPrivateKey([redacted])")
    }
}
impl std::fmt::Debug for Rfc8410PrivateKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("Rfc8410PrivateKey([redacted])")
    }
}
impl std::fmt::Debug for OneAsymmetricKey {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("OneAsymmetricKey([redacted])")
    }
}
