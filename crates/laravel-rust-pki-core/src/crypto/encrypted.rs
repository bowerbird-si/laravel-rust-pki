//! PHP EncryptedPrivateKeyInfo, PBES2 and PBKDF2 for AES-CBC encrypted PKCS#8.
use super::{AlgorithmIdentifier as Alg, Crypto, OneAsymmetricKey, RustCrypto};
use crate::{
    PkiError, Result,
    asn1::{Asn1Integer, Element as E, ObjectIdentifier},
    pem::Pem,
};
use subtle::{ConstantTimeEq, ConstantTimeGreater};
use zeroize::Zeroizing;

const PBES2: &str = "1.2.840.113549.1.5.13";
const PBKDF2: &str = "1.2.840.113549.1.5.12";
fn invalid() -> PkiError {
    PkiError::Crypto("cannot decrypt private key".into())
}
fn oid(id: &str) -> Result<E> {
    Ok(E::ObjectIdentifier(ObjectIdentifier::new(id)?))
}
fn integer(e: &E) -> Result<u64> {
    e.as_integer()?.to_u64()
}
fn pair(e: &E) -> Result<(&E, &E)> {
    match e.as_sequence()? {
        [a, b] => Ok((a, b)),
        _ => Err(invalid()),
    }
}

/// Password-protected PKCS#8 envelope (EncryptedPrivateKeyInfo).
pub struct EncryptedPrivateKeyInfo {
    der: Vec<u8>,
    salt: Vec<u8>,
    iterations: u32,
    prf: Alg,
    cipher: Alg,
    data: Vec<u8>,
}
impl std::fmt::Debug for EncryptedPrivateKeyInfo {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.write_str("EncryptedPrivateKeyInfo([redacted])")
    }
}
impl EncryptedPrivateKeyInfo {
    /// Parses an AES-CBC or 3DES-CBC PBES2 envelope, bounding work before derivation.
    pub fn from_der(input: &[u8]) -> Result<Self> {
        Self::parse(input).map_err(|_| invalid())
    }
    fn parse(input: &[u8]) -> Result<Self> {
        let doc = E::from_der_exact(input)?;
        let (algo, data) = pair(&doc)?;
        let data = data.as_octet_string()?;
        let (scheme, params) = pair(algo)?;
        let (kdf, cipher) = pair(params)?;
        let (kind, options) = pair(kdf)?;
        if scheme.as_oid()?.as_str() != PBES2 || kind.as_oid()?.as_str() != PBKDF2 || data.is_empty() {
            return Err(invalid());
        }
        let cipher = Alg::from_asn1(cipher)?;
        if !data
            .len()
            .is_multiple_of(cipher.cipher_block_size().ok_or_else(invalid)?)
        {
            return Err(invalid());
        }
        if !matches!(
            cipher,
            Alg::Aes128Cbc { .. } | Alg::Aes192Cbc { .. } | Alg::Aes256Cbc { .. } | Alg::DesEde3Cbc { .. }
        ) {
            return Err(invalid());
        }
        let [salt, count, tail @ ..] = options.as_sequence()? else {
            return Err(invalid());
        };
        let salt = salt.as_octet_string()?;
        let iterations = integer(count)?;
        if !(1..=1024).contains(&salt.len()) || !(1..=1_000_000).contains(&iterations) {
            return Err(invalid());
        }
        let tail = if let [n @ E::Integer(_), rest @ ..] = tail {
            if integer(n)? != cipher.cipher_key_size().ok_or_else(invalid)? as u64 {
                return Err(invalid());
            }
            rest
        } else {
            tail
        };
        let prf = match tail {
            [] => Alg::HmacWithSha1,
            [p] => Alg::from_asn1(p)?,
            _ => return Err(invalid()),
        };
        if !matches!(
            prf,
            Alg::HmacWithSha1
                | Alg::HmacWithSha224 { .. }
                | Alg::HmacWithSha256 { .. }
                | Alg::HmacWithSha384 { .. }
                | Alg::HmacWithSha512 { .. }
        ) {
            return Err(invalid());
        }
        Ok(Self {
            der: input.to_vec(),
            salt: salt.to_vec(),
            iterations: iterations as u32,
            prf,
            cipher,
            data: data.to_vec(),
        })
    }
    fn derive(&self, password: &[u8]) -> Result<Zeroizing<Vec<u8>>> {
        let mut key = Zeroizing::new(vec![0; self.cipher.cipher_key_size().ok_or_else(invalid)?]);
        macro_rules! derive {
            ($h:ty) => {
                pbkdf2::pbkdf2_hmac::<$h>(password, &self.salt, self.iterations, &mut key)
            };
        }
        match self.prf {
            Alg::HmacWithSha1 => derive!(sha1::Sha1),
            Alg::HmacWithSha224 { .. } => derive!(sha2::Sha224),
            Alg::HmacWithSha256 { .. } => derive!(sha2::Sha256),
            Alg::HmacWithSha384 { .. } => derive!(sha2::Sha384),
            Alg::HmacWithSha512 { .. } => derive!(sha2::Sha512),
            _ => return Err(invalid()),
        };
        Ok(key)
    }
    /// Encrypts with PHP's default profile, 100000 iterations of PBKDF2-HMAC-SHA256 and AES-256-CBC.
    pub fn encrypt(key: &OneAsymmetricKey, password: &[u8]) -> Result<Self> {
        let mut e = Self {
            salt: rand::random::<[u8; 16]>().to_vec(),
            iterations: 100_000,
            prf: Alg::HmacWithSha256 { has_null_param: true },
            cipher: Alg::Aes256Cbc { iv: rand::random() },
            data: vec![],
            der: vec![],
        };
        let mut raw = Zeroizing::new(key.to_der()?);
        let pad = 16 - raw.len() % 16;
        raw.extend(std::iter::repeat_n(pad as u8, pad));
        e.data = RustCrypto.encrypt(&raw, &e.derive(password)?, &e.cipher)?;
        let params = E::Sequence(vec![
            E::OctetString(e.salt.clone()),
            E::Integer(Asn1Integer::from_i64(e.iterations.into())),
            e.prf.to_asn1()?,
        ]);
        let kdf = E::Sequence(vec![oid(PBKDF2)?, params]);
        let scheme = E::Sequence(vec![oid(PBES2)?, E::Sequence(vec![kdf, e.cipher.to_asn1()?])]);
        e.der = E::Sequence(vec![scheme, E::OctetString(e.data.clone())]).to_der();
        Ok(e)
    }
    /// Decrypts without distinguishing malformed plaintext from incorrect passwords.
    pub fn decrypt(&self, password: &[u8]) -> Result<OneAsymmetricKey> {
        let raw = Zeroizing::new(
            RustCrypto
                .decrypt(&self.data, &self.derive(password)?, &self.cipher)
                .map_err(|_| invalid())?,
        );
        let size = self.cipher.cipher_block_size().ok_or_else(invalid)?;
        let n = *raw.last().ok_or_else(invalid)?;
        let mut ok = n.ct_gt(&0) & !n.ct_gt(&(size as u8));
        for (i, b) in raw.iter().rev().take(size).enumerate() {
            ok &= !n.ct_gt(&(i as u8)) | b.ct_eq(&n);
        }
        if !bool::from(ok) {
            return Err(invalid());
        }
        OneAsymmetricKey::from_der(&raw[..raw.len() - usize::from(n)]).map_err(|_| invalid())
    }
    /// Returns the encrypted DER bytes.
    #[must_use]
    pub fn to_der(&self) -> Vec<u8> {
        self.der.clone()
    }
    /// Exports an ENCRYPTED PRIVATE KEY block.
    #[must_use]
    pub fn to_pem(&self) -> Pem {
        Pem::new("ENCRYPTED PRIVATE KEY", self.to_der())
    }
}
impl OneAsymmetricKey {
    /// Reads a password-protected PKCS#8 block (PrivateKeyInfo::fromEncryptedPEM).
    pub fn from_encrypted_pem(pem: &Pem, password: &[u8]) -> Result<Self> {
        if pem.is_encrypted() {
            return legacy(pem, password).map_err(|_| invalid());
        }
        if pem.pem_type() != "ENCRYPTED PRIVATE KEY" {
            return Err(invalid());
        }
        EncryptedPrivateKeyInfo::from_der(pem.data())?.decrypt(password)
    }
}

// Import only. Traditional OpenSSL PEM uses EVP_BytesToKey with MD5.
fn legacy(pem: &Pem, password: &[u8]) -> Result<OneAsymmetricKey> {
    use md5::{Digest, Md5};
    let (name, encoded) = pem
        .header("DEK-Info")
        .and_then(|v| v.split_once(','))
        .ok_or_else(invalid)?;
    let iv = hex::decode(encoded).map_err(|_| invalid())?;
    macro_rules! cipher {
        ($c:ident) => {
            Alg::$c {
                iv: iv.as_slice().try_into().map_err(|_| invalid())?,
            }
        };
    }
    let alg = match name {
        "AES-128-CBC" => cipher!(Aes128Cbc),
        "AES-192-CBC" => cipher!(Aes192Cbc),
        "AES-256-CBC" => cipher!(Aes256Cbc),
        "DES-EDE3-CBC" => cipher!(DesEde3Cbc),
        _ => return Err(invalid()),
    };
    let size = alg.cipher_key_size().ok_or_else(invalid)?;
    let mut key = Zeroizing::new(Vec::with_capacity(32));
    while key.len() < size {
        let mut h = Md5::new();
        if !key.is_empty() {
            h.update(&key[key.len() - 16..]);
        }
        h.update(password);
        h.update(&iv[..8]);
        key.extend_from_slice(&h.finalize());
    }
    let raw = Zeroizing::new(RustCrypto.decrypt(pem.data(), &key[..size], &alg)?);
    let n = usize::from(*raw.last().ok_or_else(invalid)?);
    if n == 0 || n > iv.len() || n > raw.len() || !bool::from(raw[raw.len() - n..].ct_eq(&[n as u8; 16][..n]))
    {
        return Err(invalid());
    }
    OneAsymmetricKey::from_pem(&Pem::new(pem.pem_type(), raw[..raw.len() - n].to_vec()))
}
