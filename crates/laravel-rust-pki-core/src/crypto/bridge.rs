//! Cryptographic signing, verification, and symmetric cipher bridge (`CryptoBridge\Crypto` in PHP).
//!
//! Backed by well-reviewed RustCrypto crates (`rsa`, `p256`, `p384`, `p521`, `k256`, `ecdsa`,
//! `ed25519-dalek`, `ed448-goldilocks`, `sha1`, `sha2`, `md-5`, `aes`, `cbc`, `des`, `rc2`).

use aes::{Aes128, Aes192, Aes256};
use cipher::block_padding::NoPadding;
use cipher::{BlockModeDecrypt, BlockModeEncrypt, InnerIvInit, KeyIvInit};
use des::{Des, TdesEde3};
use ed25519_dalek::{SigningKey as Ed25519SigningKey, VerifyingKey as Ed25519VerifyingKey};
use md5::Md5;
use rc2::Rc2;
use rsa::pkcs1v15;
use rsa::pkcs8::{DecodePrivateKey, DecodePublicKey};
use rsa::{PrivateKey as RustRsaPrivateKey, PublicKey as RustRsaPublicKey};
use sha1::Sha1;
use sha2::{Digest, Sha224, Sha256, Sha384, Sha512};
use signature::{SignatureEncoding, Signer, Verifier};

use crate::crypto::algorithm::{AlgorithmIdentifier, curve};
use crate::crypto::keys::{OneAsymmetricKey, PrivateKey, PublicKey, PublicKeyInfo, Rfc8410Kind};
use crate::crypto::signature::{EcSignature, Signature};
use crate::error::{PkiError, Result};

/// Cryptographic backend trait (`CryptoBridge\Crypto` in PHP).
pub trait Crypto {
    /// Returns `true` if this backend supports verifying signatures made with `algo`.
    fn supports_signature_algorithm(&self, algo: &AlgorithmIdentifier) -> bool;

    /// Signs `data` with `private_key` using `algo`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if the algorithm is unsupported, incompatible with the key,
    /// or signing fails.
    fn sign(
        &self,
        data: &[u8],
        private_key: &OneAsymmetricKey,
        algo: &AlgorithmIdentifier,
    ) -> Result<Signature>;

    /// Verifies `signature` over `data` using `public_key` and `algo`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] if the algorithm is unsupported or incompatible with the key.
    fn verify(
        &self,
        data: &[u8],
        signature: &Signature,
        public_key: &PublicKeyInfo,
        algo: &AlgorithmIdentifier,
    ) -> Result<bool>;

    /// Encrypts block-aligned `data` with zero/no padding (`Crypto::encrypt` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] on unsupported cipher, wrong key size, or unaligned data.
    fn encrypt(&self, data: &[u8], key: &[u8], algo: &AlgorithmIdentifier) -> Result<Vec<u8>>;

    /// Decrypts block-aligned `data` with zero/no padding (`Crypto::decrypt` in PHP).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::Crypto`] on unsupported cipher, wrong key size, or unaligned data.
    fn decrypt(&self, data: &[u8], key: &[u8], algo: &AlgorithmIdentifier) -> Result<Vec<u8>>;
}

/// Default pure-Rust cryptographic backend (`Crypto::getDefault()` / `OpenSSLCrypto` equivalent).
#[derive(Debug, Clone, Copy, Default)]
pub struct RustCrypto;

impl RustCrypto {
    /// Creates a new [`RustCrypto`] backend.
    #[must_use]
    pub const fn new() -> Self {
        Self
    }
}

impl Crypto for RustCrypto {
    fn supports_signature_algorithm(&self, algo: &AlgorithmIdentifier) -> bool {
        if algo.oid() == super::oid::RSASSA_PSS_ENCRYPTION {
            return algo
                .parameters_asn1()
                .ok()
                .flatten()
                .is_some_and(|p| super::pss::PssParameters::from_asn1(&p).is_ok());
        }
        if super::mldsa::supported(algo.oid()) {
            return true;
        }
        matches!(
            algo,
            AlgorithmIdentifier::Md5WithRsa
                | AlgorithmIdentifier::Sha1WithRsa
                | AlgorithmIdentifier::Sha224WithRsa { .. }
                | AlgorithmIdentifier::Sha256WithRsa { .. }
                | AlgorithmIdentifier::Sha384WithRsa { .. }
                | AlgorithmIdentifier::Sha512WithRsa { .. }
                | AlgorithmIdentifier::EcdsaWithSha1
                | AlgorithmIdentifier::EcdsaWithSha224
                | AlgorithmIdentifier::EcdsaWithSha256
                | AlgorithmIdentifier::EcdsaWithSha384
                | AlgorithmIdentifier::EcdsaWithSha512
                | AlgorithmIdentifier::Ed25519
                | AlgorithmIdentifier::Ed448
        )
    }

    fn sign(
        &self,
        data: &[u8],
        private_key: &OneAsymmetricKey,
        algo: &AlgorithmIdentifier,
    ) -> Result<Signature> {
        if !algo.supports_key_algorithm(private_key.algorithm_identifier()) {
            return Err(PkiError::Crypto(format!(
                "signature algorithm {} does not support key algorithm {}",
                algo.name(),
                private_key.algorithm_identifier().name()
            )));
        }

        if super::mldsa::supported(algo.oid()) {
            return super::mldsa::sign(private_key, data);
        }
        match algo {
            AlgorithmIdentifier::Md5WithRsa
            | AlgorithmIdentifier::Sha1WithRsa
            | AlgorithmIdentifier::Sha224WithRsa { .. }
            | AlgorithmIdentifier::Sha256WithRsa { .. }
            | AlgorithmIdentifier::Sha384WithRsa { .. }
            | AlgorithmIdentifier::Sha512WithRsa { .. } => {
                let der = private_key.to_der()?;
                let key = RustRsaPrivateKey::from_pkcs8_der(&der)
                    .map_err(|e| PkiError::Crypto(format!("RSA private key parse failed: {e}")))?;
                let sig_bytes: Vec<u8> = match algo {
                    AlgorithmIdentifier::Md5WithRsa => {
                        pkcs1v15::SigningKey::<Md5>::new(key).sign(data).to_vec()
                    }
                    AlgorithmIdentifier::Sha1WithRsa => {
                        pkcs1v15::SigningKey::<Sha1>::new(key).sign(data).to_vec()
                    }
                    AlgorithmIdentifier::Sha224WithRsa { .. } => {
                        pkcs1v15::SigningKey::<Sha224>::new(key).sign(data).to_vec()
                    }
                    AlgorithmIdentifier::Sha256WithRsa { .. } => {
                        pkcs1v15::SigningKey::<Sha256>::new(key).sign(data).to_vec()
                    }
                    AlgorithmIdentifier::Sha384WithRsa { .. } => {
                        pkcs1v15::SigningKey::<Sha384>::new(key).sign(data).to_vec()
                    }
                    AlgorithmIdentifier::Sha512WithRsa { .. } => {
                        pkcs1v15::SigningKey::<Sha512>::new(key).sign(data).to_vec()
                    }
                    _ => unreachable!(),
                };
                Ok(Signature::Rsa(sig_bytes))
            }
            AlgorithmIdentifier::EcdsaWithSha1
            | AlgorithmIdentifier::EcdsaWithSha224
            | AlgorithmIdentifier::EcdsaWithSha256
            | AlgorithmIdentifier::EcdsaWithSha384
            | AlgorithmIdentifier::EcdsaWithSha512 => sign_ecdsa(data, private_key, algo),
            AlgorithmIdentifier::Ed25519 => {
                let PrivateKey::Rfc8410(k) = private_key.private_key()? else {
                    return Err(PkiError::Crypto("expected Ed25519 private key".into()));
                };
                if k.kind() != Rfc8410Kind::Ed25519 {
                    return Err(PkiError::Crypto("expected Ed25519 private key".into()));
                }
                let seed: [u8; 32] = k
                    .private_bytes()
                    .try_into()
                    .map_err(|_| PkiError::Crypto("invalid Ed25519 key length".into()))?;
                let signing = Ed25519SigningKey::from_bytes(&seed);
                let sig = signing.sign(data);
                Ok(Signature::Ed25519(sig.to_bytes()))
            }
            AlgorithmIdentifier::Ed448 => {
                let PrivateKey::Rfc8410(k) = private_key.private_key()? else {
                    return Err(PkiError::Crypto("expected Ed448 private key".into()));
                };
                if k.kind() != Rfc8410Kind::Ed448 {
                    return Err(PkiError::Crypto("expected Ed448 private key".into()));
                }
                let signing = ed448_goldilocks_plus::SigningKey::try_from(k.private_bytes())
                    .map_err(|e| PkiError::Crypto(format!("invalid Ed448 private key: {e}")))?;
                let sig = signing.sign_raw(data);
                let bytes: [u8; 114] = sig
                    .to_bytes()
                    .as_slice()
                    .try_into()
                    .map_err(|_| PkiError::Crypto("unexpected Ed448 signature length".into()))?;
                Ok(Signature::Ed448(bytes))
            }
            other => Err(PkiError::Crypto(format!(
                "unsupported signing algorithm: {}",
                other.name()
            ))),
        }
    }

    fn verify(
        &self,
        data: &[u8],
        signature: &Signature,
        public_key: &PublicKeyInfo,
        algo: &AlgorithmIdentifier,
    ) -> Result<bool> {
        if matches!(
            public_key.algorithm_identifier().oid(),
            super::oid::RSA_ENCRYPTION | super::oid::RSASSA_PSS_ENCRYPTION
        ) {
            let super::PublicKey::Rsa(key) = public_key.public_key()? else {
                return Err(PkiError::Crypto("expected RSA key".into()));
            };
            let exponent = key.public_exponent().to_u64()?;
            if key.modulus_bits() > 8192 || !(3..=0x7fffffff).contains(&exponent) || exponent % 2 == 0 {
                return Err(PkiError::Crypto("unsupported RSA key size or exponent".into()));
            }
        }
        if algo.oid() == super::oid::RSASSA_PSS_ENCRYPTION
            && algo.supports_key_algorithm(public_key.algorithm_identifier())
        {
            return super::pss::verify(data, signature, public_key, algo);
        }
        if !algo.supports_key_algorithm(public_key.algorithm_identifier()) {
            return Err(PkiError::Crypto(format!(
                "signature algorithm {} does not support key algorithm {}",
                algo.name(),
                public_key.algorithm_identifier().name()
            )));
        }

        if super::mldsa::supported(algo.oid()) {
            return super::mldsa::verify(public_key, data, signature);
        }
        match algo {
            AlgorithmIdentifier::Md5WithRsa
            | AlgorithmIdentifier::Sha1WithRsa
            | AlgorithmIdentifier::Sha224WithRsa { .. }
            | AlgorithmIdentifier::Sha256WithRsa { .. }
            | AlgorithmIdentifier::Sha384WithRsa { .. }
            | AlgorithmIdentifier::Sha512WithRsa { .. } => {
                let der = public_key.to_der()?;
                let key = RustRsaPublicKey::from_public_key_der(&der)
                    .map_err(|e| PkiError::Crypto(format!("RSA public key parse failed: {e}")))?;
                let Ok(sig) = pkcs1v15::Signature::try_from(signature.bytes().as_slice()) else {
                    return Ok(false);
                };
                let ok = match algo {
                    AlgorithmIdentifier::Md5WithRsa => {
                        pkcs1v15::VerifyingKey::<Md5>::new(key).verify(data, &sig).is_ok()
                    }
                    AlgorithmIdentifier::Sha1WithRsa => pkcs1v15::VerifyingKey::<Sha1>::new(key)
                        .verify(data, &sig)
                        .is_ok(),
                    AlgorithmIdentifier::Sha224WithRsa { .. } => pkcs1v15::VerifyingKey::<Sha224>::new(key)
                        .verify(data, &sig)
                        .is_ok(),
                    AlgorithmIdentifier::Sha256WithRsa { .. } => pkcs1v15::VerifyingKey::<Sha256>::new(key)
                        .verify(data, &sig)
                        .is_ok(),
                    AlgorithmIdentifier::Sha384WithRsa { .. } => pkcs1v15::VerifyingKey::<Sha384>::new(key)
                        .verify(data, &sig)
                        .is_ok(),
                    AlgorithmIdentifier::Sha512WithRsa { .. } => pkcs1v15::VerifyingKey::<Sha512>::new(key)
                        .verify(data, &sig)
                        .is_ok(),
                    _ => false,
                };
                Ok(ok)
            }
            AlgorithmIdentifier::EcdsaWithSha1
            | AlgorithmIdentifier::EcdsaWithSha224
            | AlgorithmIdentifier::EcdsaWithSha256
            | AlgorithmIdentifier::EcdsaWithSha384
            | AlgorithmIdentifier::EcdsaWithSha512 => verify_ecdsa(data, signature, public_key, algo),
            AlgorithmIdentifier::Ed25519 => {
                let PublicKey::Rfc8410(k) = public_key.public_key()? else {
                    return Ok(false);
                };
                if k.kind() != Rfc8410Kind::Ed25519 {
                    return Ok(false);
                }
                let Ok(pk_bytes): std::result::Result<[u8; 32], _> = k.bytes().try_into() else {
                    return Ok(false);
                };
                let Ok(vk) = Ed25519VerifyingKey::from_bytes(&pk_bytes) else {
                    return Ok(false);
                };
                let Ok(sig_bytes): std::result::Result<[u8; 64], _> = signature.bytes().as_slice().try_into()
                else {
                    return Ok(false);
                };
                let sig = ed25519_dalek::Signature::from_bytes(&sig_bytes);
                Ok(vk.verify(data, &sig).is_ok())
            }
            AlgorithmIdentifier::Ed448 => {
                let PublicKey::Rfc8410(k) = public_key.public_key()? else {
                    return Ok(false);
                };
                if k.kind() != Rfc8410Kind::Ed448 {
                    return Ok(false);
                }
                let Ok(pk_arr): std::result::Result<&[u8; 57], _> = k.bytes().try_into() else {
                    return Ok(false);
                };
                let Ok(vk) = ed448_goldilocks_plus::VerifyingKey::from_bytes(pk_arr) else {
                    return Ok(false);
                };
                let sig_vec = signature.bytes();
                let Ok(sig_arr): std::result::Result<&[u8; 114], _> = sig_vec.as_slice().try_into() else {
                    return Ok(false);
                };
                let Ok(sig) = ed448_goldilocks_plus::Signature::from_bytes(sig_arr) else {
                    return Ok(false);
                };
                Ok(vk.verify_raw(&sig, data).is_ok())
            }
            other => Err(PkiError::Crypto(format!(
                "unsupported verification algorithm: {}",
                other.name()
            ))),
        }
    }

    fn encrypt(&self, data: &[u8], key: &[u8], algo: &AlgorithmIdentifier) -> Result<Vec<u8>> {
        let Some(expected_key) = algo.cipher_key_size() else {
            return Err(PkiError::Crypto(format!(
                "{} is not a cipher algorithm",
                algo.name()
            )));
        };
        if key.len() != expected_key {
            return Err(PkiError::Crypto(format!(
                "cipher {} expects {expected_key}-byte key, got {}",
                algo.name(),
                key.len()
            )));
        }
        let block_size = algo.cipher_block_size().unwrap_or(16);
        if !data.len().is_multiple_of(block_size) {
            return Err(PkiError::Crypto(format!(
                "plaintext length {} is not a multiple of block size {block_size}",
                data.len()
            )));
        }
        let mut buf = data.to_vec();
        match algo {
            AlgorithmIdentifier::Aes128Cbc { iv } => {
                let enc = cbc::Encryptor::<Aes128>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("AES-128-CBC init failed: {e}")))?;
                let out = enc
                    .encrypt_padded::<NoPadding>(&mut buf, data.len())
                    .map_err(|e| PkiError::Crypto(format!("AES-128-CBC encrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::Aes192Cbc { iv } => {
                let enc = cbc::Encryptor::<Aes192>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("AES-192-CBC init failed: {e}")))?;
                let out = enc
                    .encrypt_padded::<NoPadding>(&mut buf, data.len())
                    .map_err(|e| PkiError::Crypto(format!("AES-192-CBC encrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::Aes256Cbc { iv } => {
                let enc = cbc::Encryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("AES-256-CBC init failed: {e}")))?;
                let out = enc
                    .encrypt_padded::<NoPadding>(&mut buf, data.len())
                    .map_err(|e| PkiError::Crypto(format!("AES-256-CBC encrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::DesCbc { iv } => {
                let enc = cbc::Encryptor::<Des>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("DES-CBC init failed: {e}")))?;
                let out = enc
                    .encrypt_padded::<NoPadding>(&mut buf, data.len())
                    .map_err(|e| PkiError::Crypto(format!("DES-CBC encrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::DesEde3Cbc { iv } => {
                let enc = cbc::Encryptor::<TdesEde3>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("DES-EDE3-CBC init failed: {e}")))?;
                let out = enc
                    .encrypt_padded::<NoPadding>(&mut buf, data.len())
                    .map_err(|e| PkiError::Crypto(format!("DES-EDE3-CBC encrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::Rc2Cbc {
                effective_key_bits,
                iv,
            } => {
                if !matches!(effective_key_bits, 40 | 64 | 128) {
                    return Err(PkiError::Crypto(format!(
                        "unsupported RC2 effective key bits: {effective_key_bits}"
                    )));
                }
                let rc2 = Rc2::new_with_eff_key_len(key, *effective_key_bits as usize);
                let enc = cbc::Encryptor::<Rc2>::inner_iv_init(rc2, iv.into());
                let out = enc
                    .encrypt_padded::<NoPadding>(&mut buf, data.len())
                    .map_err(|e| PkiError::Crypto(format!("RC2-CBC encrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            other => Err(PkiError::Crypto(format!(
                "unsupported cipher algorithm: {}",
                other.name()
            ))),
        }
    }

    fn decrypt(&self, data: &[u8], key: &[u8], algo: &AlgorithmIdentifier) -> Result<Vec<u8>> {
        let Some(expected_key) = algo.cipher_key_size() else {
            return Err(PkiError::Crypto(format!(
                "{} is not a cipher algorithm",
                algo.name()
            )));
        };
        if key.len() != expected_key {
            return Err(PkiError::Crypto(format!(
                "cipher {} expects {expected_key}-byte key, got {}",
                algo.name(),
                key.len()
            )));
        }
        let block_size = algo.cipher_block_size().unwrap_or(16);
        if !data.len().is_multiple_of(block_size) {
            return Err(PkiError::Crypto(format!(
                "ciphertext length {} is not a multiple of block size {block_size}",
                data.len()
            )));
        }
        let mut buf = data.to_vec();
        match algo {
            AlgorithmIdentifier::Aes128Cbc { iv } => {
                let dec = cbc::Decryptor::<Aes128>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("AES-128-CBC init failed: {e}")))?;
                let out = dec
                    .decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|e| PkiError::Crypto(format!("AES-128-CBC decrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::Aes192Cbc { iv } => {
                let dec = cbc::Decryptor::<Aes192>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("AES-192-CBC init failed: {e}")))?;
                let out = dec
                    .decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|e| PkiError::Crypto(format!("AES-192-CBC decrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::Aes256Cbc { iv } => {
                let dec = cbc::Decryptor::<Aes256>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("AES-256-CBC init failed: {e}")))?;
                let out = dec
                    .decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|e| PkiError::Crypto(format!("AES-256-CBC decrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::DesCbc { iv } => {
                let dec = cbc::Decryptor::<Des>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("DES-CBC init failed: {e}")))?;
                let out = dec
                    .decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|e| PkiError::Crypto(format!("DES-CBC decrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::DesEde3Cbc { iv } => {
                let dec = cbc::Decryptor::<TdesEde3>::new_from_slices(key, iv)
                    .map_err(|e| PkiError::Crypto(format!("DES-EDE3-CBC init failed: {e}")))?;
                let out = dec
                    .decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|e| PkiError::Crypto(format!("DES-EDE3-CBC decrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            AlgorithmIdentifier::Rc2Cbc {
                effective_key_bits,
                iv,
            } => {
                if !matches!(effective_key_bits, 40 | 64 | 128) {
                    return Err(PkiError::Crypto(format!(
                        "unsupported RC2 effective key bits: {effective_key_bits}"
                    )));
                }
                let rc2 = Rc2::new_with_eff_key_len(key, *effective_key_bits as usize);
                let dec = cbc::Decryptor::<Rc2>::inner_iv_init(rc2, iv.into());
                let out = dec
                    .decrypt_padded::<NoPadding>(&mut buf)
                    .map_err(|e| PkiError::Crypto(format!("RC2-CBC decrypt failed: {e}")))?;
                Ok(out.to_vec())
            }
            other => Err(PkiError::Crypto(format!(
                "unsupported cipher algorithm: {}",
                other.name()
            ))),
        }
    }
}

fn hash_for_ecdsa(algo: &AlgorithmIdentifier, data: &[u8]) -> Result<Vec<u8>> {
    match algo {
        AlgorithmIdentifier::EcdsaWithSha1 => Ok(Sha1::digest(data).to_vec()),
        AlgorithmIdentifier::EcdsaWithSha224 => Ok(Sha224::digest(data).to_vec()),
        AlgorithmIdentifier::EcdsaWithSha256 => Ok(Sha256::digest(data).to_vec()),
        AlgorithmIdentifier::EcdsaWithSha384 => Ok(Sha384::digest(data).to_vec()),
        AlgorithmIdentifier::EcdsaWithSha512 => Ok(Sha512::digest(data).to_vec()),
        other => Err(PkiError::Crypto(format!(
            "unsupported ECDSA digest algorithm: {}",
            other.name()
        ))),
    }
}

fn sign_ecdsa(data: &[u8], private_key: &OneAsymmetricKey, algo: &AlgorithmIdentifier) -> Result<Signature> {
    use ecdsa::signature::hazmat::PrehashSigner;

    let AlgorithmIdentifier::EcPublicKey { named_curve } = private_key.algorithm_identifier() else {
        return Err(PkiError::Crypto("expected EC private key".into()));
    };
    let PrivateKey::Ec(ec) = private_key.private_key()? else {
        return Err(PkiError::Crypto("expected EC private key".into()));
    };
    let digest = hash_for_ecdsa(algo, data)?;
    let der_sig: Vec<u8> = match named_curve.as_str() {
        curve::PRIME256V1 => {
            let sk = p256::ecdsa::SigningKey::from_slice(ec.private_key_octets())
                .map_err(|e| PkiError::Crypto(format!("P-256 signing key error: {e}")))?;
            let sig: p256::ecdsa::DerSignature = sk
                .sign_prehash(&digest)
                .map_err(|e| PkiError::Crypto(format!("P-256 sign error: {e}")))?;
            sig.as_bytes().to_vec()
        }
        curve::SECP384R1 => {
            let sk = p384::ecdsa::SigningKey::from_slice(ec.private_key_octets())
                .map_err(|e| PkiError::Crypto(format!("P-384 signing key error: {e}")))?;
            let sig: p384::ecdsa::DerSignature = sk
                .sign_prehash(&digest)
                .map_err(|e| PkiError::Crypto(format!("P-384 sign error: {e}")))?;
            sig.as_bytes().to_vec()
        }
        curve::SECP521R1 => {
            let sk = p521::ecdsa::SigningKey::from_slice(ec.private_key_octets())
                .map_err(|e| PkiError::Crypto(format!("P-521 signing key error: {e}")))?;
            let sig: p521::ecdsa::DerSignature = sk
                .sign_prehash(&digest)
                .map_err(|e| PkiError::Crypto(format!("P-521 sign error: {e}")))?;
            sig.as_bytes().to_vec()
        }
        curve::SECP256K1 => {
            let sk = k256::ecdsa::SigningKey::from_slice(ec.private_key_octets())
                .map_err(|e| PkiError::Crypto(format!("secp256k1 signing key error: {e}")))?;
            let sig: k256::ecdsa::DerSignature = sk
                .sign_prehash(&digest)
                .map_err(|e| PkiError::Crypto(format!("secp256k1 sign error: {e}")))?;
            sig.as_bytes().to_vec()
        }
        other => {
            return Err(PkiError::Crypto(format!(
                "unsupported EC signing curve OID: {other}"
            )));
        }
    };
    Ok(Signature::Ec(EcSignature::from_der(&der_sig)?))
}

fn verify_ecdsa(
    data: &[u8],
    signature: &Signature,
    public_key: &PublicKeyInfo,
    algo: &AlgorithmIdentifier,
) -> Result<bool> {
    use ecdsa::signature::hazmat::PrehashVerifier;

    let AlgorithmIdentifier::EcPublicKey { named_curve } = public_key.algorithm_identifier() else {
        return Ok(false);
    };
    let digest = hash_for_ecdsa(algo, data)?;
    let sig_der = signature.bytes();
    let point = public_key.public_key_data().bytes();

    let ok = match named_curve.as_str() {
        curve::PRIME256V1 => {
            let Ok(vk) = p256::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return Ok(false);
            };
            let Ok(sig) = p256::ecdsa::DerSignature::from_bytes(&sig_der) else {
                return Ok(false);
            };
            vk.verify_prehash(&digest, &sig).is_ok()
        }
        curve::SECP384R1 => {
            let Ok(vk) = p384::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return Ok(false);
            };
            let Ok(sig) = p384::ecdsa::DerSignature::from_bytes(&sig_der) else {
                return Ok(false);
            };
            vk.verify_prehash(&digest, &sig).is_ok()
        }
        curve::SECP521R1 => {
            let Ok(vk) = p521::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return Ok(false);
            };
            let Ok(sig) = p521::ecdsa::DerSignature::from_bytes(&sig_der) else {
                return Ok(false);
            };
            vk.verify_prehash(&digest, &sig).is_ok()
        }
        curve::SECP256K1 => {
            let Ok(vk) = k256::ecdsa::VerifyingKey::from_sec1_bytes(point) else {
                return Ok(false);
            };
            let Ok(sig) = k256::ecdsa::Signature::from_der(&sig_der) else {
                return Ok(false);
            };
            vk.verify_prehash(&digest, &sig.normalize_s()).is_ok()
        }
        other => {
            return Err(PkiError::Crypto(format!(
                "unsupported EC verification curve OID: {other}"
            )));
        }
    };
    Ok(ok)
}
