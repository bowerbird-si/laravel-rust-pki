//! PHP 1.7 key and envelope compatibility using synthetic test keys.
use laravel_rust_pki_core::Result;
use laravel_rust_pki_core::crypto::{
    Crypto, EncryptedPrivateKeyInfo, OneAsymmetricKey, RustCrypto, mldsa::*,
};

#[test]
fn ml_dsa_seed_keys() -> Result<()> {
    for oid in [ML_DSA_44, ML_DSA_65, ML_DSA_87] {
        let k = OneAsymmetricKey::from_ml_dsa_seed(oid, &[7; 32])?;
        let pubkey = k.public_key_info()?;
        let a = k.algorithm_identifier();
        assert_eq!(
            a,
            &laravel_rust_pki_core::crypto::AlgorithmIdentifier::signature_from_oid(oid)?
        );
        let sig = RustCrypto.sign(b"test", &k, a)?;
        assert!(RustCrypto.verify(b"test", &sig, &pubkey, a)?);
        assert!(!RustCrypto.verify(b"other", &sig, &pubkey, a)?);
    }
    Ok(())
}

#[test]
fn encrypted_key_round_trip() -> Result<()> {
    let k = OneAsymmetricKey::from_ed25519_seed([42; 32])?;
    let pass = b"synthetic-test-password";
    let enc = EncryptedPrivateKeyInfo::encrypt(&k, pass)?;
    let block = enc.to_pem();
    assert_eq!(
        OneAsymmetricKey::from_encrypted_pem(&block, pass)?.to_der()?,
        k.to_der()?
    );
    assert!(enc.decrypt(b"other").is_err());
    let plain = k.to_pem()?;
    let inner = k.private_key()?;
    let formatted = format!("{k:?} {inner:?} {plain:?} {plain} {enc:?} {block}");
    for pattern in ["42, 42, 42", "Kioq", "BEGIN", "synthetic-test-password"] {
        assert!(!formatted.contains(pattern));
    }
    Ok(())
}

#[test]
fn rejects_invalid_pss_parameters() -> Result<()> {
    use laravel_rust_pki_core::{asn1::Element, crypto::pss::PssParameters};
    // Zero salt, trailer 2, duplicate salt, SHA-256 with default SHA-1 MGF.
    for raw in [
        &[48, 5, 162, 3, 2, 1, 0][..],
        &[48, 5, 163, 3, 2, 1, 2],
        &[48, 10, 162, 3, 2, 1, 1, 162, 3, 2, 1, 1],
        &[48, 15, 160, 13, 48, 11, 6, 9, 96, 134, 72, 1, 101, 3, 4, 2, 1],
    ] {
        assert!(PssParameters::from_asn1(&Element::from_der_exact(raw)?).is_err());
    }
    Ok(())
}

#[test]
fn rejects_invalid_derivation_parameters() -> Result<()> {
    use laravel_rust_pki_core::asn1::{Asn1Integer, Element as E};
    let key = OneAsymmetricKey::from_ed25519_seed([42; 32])?;
    let encrypted = EncryptedPrivateKeyInfo::encrypt(&key, b"test only")?;
    for (length, count, size) in [(16, 1000001, 32), (1025, 1, 32), (16, 1, 33)] {
        let mut doc = E::from_der_exact(&encrypted.to_der())?;
        let mut field = &mut doc;
        for i in [0, 1, 0, 1] {
            let E::Sequence(seq) = field else { unreachable!() };
            field = &mut seq[i];
        }
        *field = E::Sequence(vec![
            E::OctetString(vec![7; length]),
            E::Integer(Asn1Integer::from_i64(count)),
            E::Integer(Asn1Integer::from_i64(size)),
        ]);
        assert!(EncryptedPrivateKeyInfo::from_der(&doc.to_der()).is_err());
    }
    Ok(())
}
