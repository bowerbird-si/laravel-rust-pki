//! ML-DSA (RFC 9881), corresponding to PHP's MLDSA key classes.
use super::{AlgorithmIdentifier, OneAsymmetricKey, PublicKeyInfo, Signature};
use crate::{PkiError, Result, asn1::BitString};
use ml_dsa::{
    KeyExport, KeyInit, Keypair, MlDsa44, MlDsa65, MlDsa87, Signer, SigningKey, Verifier, VerifyingKey,
};

/// ML-DSA-44 algorithm identifier.
pub const ML_DSA_44: &str = "2.16.840.1.101.3.4.3.17";
/// ML-DSA-65 algorithm identifier.
pub const ML_DSA_65: &str = "2.16.840.1.101.3.4.3.18";
/// ML-DSA-87 algorithm identifier.
pub const ML_DSA_87: &str = "2.16.840.1.101.3.4.3.19";

pub(crate) fn supported(oid: &str) -> bool {
    matches!(oid, ML_DSA_44 | ML_DSA_65 | ML_DSA_87)
}
fn invalid() -> PkiError {
    PkiError::Crypto("invalid ML-DSA parameters or key".into())
}

impl OneAsymmetricKey {
    /// Builds a seed-form MLDSAPrivateKey from a 32-byte seed and an RFC 9881 OID.
    pub fn from_ml_dsa_seed(oid: &str, seed: &[u8]) -> Result<Self> {
        if !supported(oid) || seed.len() != 32 {
            return Err(invalid());
        }
        let mut der = vec![0x80, 32];
        der.extend_from_slice(seed);
        Ok(Self::new(
            AlgorithmIdentifier::Generic {
                oid: oid.into(),
                parameters: None,
            },
            der,
            None,
            None,
        ))
    }
}

macro_rules! dispatch {
    ($oid:expr,$p:ident,$expr:expr) => {
        match $oid {
            ML_DSA_44 => {
                type $p = MlDsa44;
                $expr
            }
            ML_DSA_65 => {
                type $p = MlDsa65;
                $expr
            }
            ML_DSA_87 => {
                type $p = MlDsa87;
                $expr
            }
            _ => Err(invalid()),
        }
    };
}

fn seed(key: &OneAsymmetricKey) -> Result<&[u8]> {
    match key.private_key_data() {
        [0x80, 32, seed @ ..] if seed.len() == 32 => Ok(seed),
        _ => Err(PkiError::Crypto(
            "ML-DSA requires a 32-byte RFC 9881 seed key".into(),
        )),
    }
}
pub(crate) fn public(key: &OneAsymmetricKey) -> Result<PublicKeyInfo> {
    let algo = key.algorithm_identifier();
    dispatch!(algo.oid(), P, {
        let sk = SigningKey::<P>::new_from_slice(seed(key)?).map_err(|_| invalid())?;
        Ok(PublicKeyInfo::new(
            algo.clone(),
            BitString::from_bytes(sk.verifying_key().to_bytes().to_vec()),
        ))
    })
}
pub(crate) fn sign(key: &OneAsymmetricKey, data: &[u8]) -> Result<Signature> {
    let algo = key.algorithm_identifier();
    dispatch!(algo.oid(), P, {
        let sk = SigningKey::<P>::new_from_slice(seed(key)?).map_err(|_| invalid())?;
        let sig = sk.try_sign(data).map_err(|_| invalid())?;
        Signature::from_signature_data(&sig.encode(), algo)
    })
}
pub(crate) fn verify(key: &PublicKeyInfo, data: &[u8], sig: &Signature) -> Result<bool> {
    dispatch!(key.algorithm_identifier().oid(), P, {
        let vk = VerifyingKey::<P>::new_from_slice(key.public_key_data().bytes()).map_err(|_| invalid())?;
        let Ok(signature) = ml_dsa::Signature::<P>::try_from(sig.bytes().as_slice()) else {
            return Ok(false);
        };
        Ok(vk.verify(data, &signature).is_ok())
    })
}
