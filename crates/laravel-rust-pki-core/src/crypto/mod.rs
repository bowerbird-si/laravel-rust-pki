//! Cryptographic algorithm identifiers, asymmetric keys, signatures, and verification bridge.
//!
//! PHP equivalents: `SpomkyLabs\Pki\CryptoTypes\*` and `SpomkyLabs\Pki\CryptoBridge\*`.

pub mod algorithm;
pub mod bridge;
pub mod encrypted;
pub use encrypted::EncryptedPrivateKeyInfo;
pub mod keys;
pub mod mldsa;
pub mod pss;
pub mod signature;

pub use algorithm::{AlgorithmIdentifier, curve, ec_curve_order_bits, oid};
pub use bridge::{Crypto, RustCrypto};
pub use keys::{
    EcPrivateKey, EcPublicKey, OneAsymmetricKey, PrivateKey, PrivateKeyInfo, PublicKey, PublicKeyInfo,
    Rfc8410Kind, Rfc8410PrivateKey, Rfc8410PublicKey, RsaPrivateKey, RsaPublicKey,
};
pub use signature::{
    ED448_SIGNATURE_LEN, ED25519_SIGNATURE_LEN, EcSignature, MAX_EC_SIGNATURE_DER_LEN, Signature,
};
