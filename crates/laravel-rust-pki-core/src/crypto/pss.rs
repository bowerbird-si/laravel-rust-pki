//! RSASSA-PSS signature parameters and verification, matching RSASSAPSSVerifier.
use super::{AlgorithmIdentifier as Alg, PublicKeyInfo, Signature, oid};
use crate::{PkiError, Result, asn1::Element};
use rsa::{PublicKey, pkcs1::DecodeRsaPublicKey, pss};
use signature::Verifier;
fn invalid() -> PkiError {
    PkiError::Crypto("invalid or unsupported RSASSA-PSS parameters".into())
}

/// RSASSAPSSAlgorithmIdentifier parameters supported by the native verifier.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PssParameters {
    /// Message and MGF1 digest OID. Distinct digests are unsupported.
    pub hash: String,
    /// Exact signature salt length in octets.
    pub salt_length: usize,
}
fn hash(e: &Element) -> Result<String> {
    let fields = e.as_sequence()?;
    if !matches!(fields, [_] | [_, Element::Null]) {
        return Err(invalid());
    }
    let h = fields[0].as_oid()?.as_str();
    if !matches!(
        h,
        oid::SHA1 | oid::SHA224 | oid::SHA256 | oid::SHA384 | oid::SHA512
    ) {
        return Err(invalid());
    }
    Ok(h.to_owned())
}
impl PssParameters {
    /// Reads the explicit context fields, applying RFC defaults only to absent fields.
    pub fn from_asn1(params: &Element) -> Result<Self> {
        let mut digest = oid::SHA1.to_owned();
        let mut mgf = digest.clone();
        let mut salt_length = 20;
        let mut next = 0;
        for f in params.as_sequence()? {
            let tag = f.tag_number();
            if tag < next || tag > 3 {
                return Err(invalid());
            }
            next = tag + 1;
            let v = f.expect_context_tagged(Some(tag))?.as_explicit()?;
            match tag {
                0 => digest = hash(&v)?,
                1 => {
                    let [id, inner] = v.as_sequence()? else {
                        return Err(invalid());
                    };
                    if id.as_oid()?.as_str() != "1.2.840.113549.1.1.8" {
                        return Err(invalid());
                    }
                    mgf = hash(inner)?;
                }
                2 => {
                    salt_length = v
                        .as_integer()?
                        .to_u64()
                        .ok()
                        .filter(|v| (1..=16384).contains(v))
                        .ok_or_else(invalid)? as usize
                }
                3 if v.as_integer()?.to_u64()? == 1 => (),
                _ => return Err(invalid()),
            }
        }
        if digest != mgf {
            return Err(invalid());
        }
        Ok(Self {
            hash: digest,
            salt_length,
        })
    }
}
pub(crate) fn verify(data: &[u8], sig: &Signature, key: &PublicKeyInfo, algo: &Alg) -> Result<bool> {
    let p = PssParameters::from_asn1(&algo.parameters_asn1()?.ok_or_else(invalid)?)?;
    let ka = key.algorithm_identifier();
    if ka.oid() == oid::RSASSA_PSS_ENCRYPTION
        && let Some(params) = ka.parameters_asn1()?
    {
        let r = PssParameters::from_asn1(&params)?;
        if p.hash != r.hash || p.salt_length < r.salt_length {
            return Ok(false);
        }
    }
    let pk = PublicKey::from_pkcs1_der(key.public_key_data().bytes()).map_err(|_| invalid())?;
    let Ok(signature) = pss::Signature::try_from(sig.bytes().as_slice()) else {
        return Ok(false);
    };
    macro_rules! check {
        ($h:ty) => {
            pss::VerifyingKey::<$h>::new_with_salt_len(pk, p.salt_length)
                .verify(data, &signature)
                .is_ok()
        };
    }
    Ok(match p.hash.as_str() {
        oid::SHA1 => check!(sha1::Sha1),
        oid::SHA224 => check!(sha2::Sha224),
        oid::SHA256 => check!(sha2::Sha256),
        oid::SHA384 => check!(sha2::Sha384),
        oid::SHA512 => check!(sha2::Sha512),
        _ => return Err(invalid()),
    })
}
