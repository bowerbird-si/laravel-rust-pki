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

#[test]
fn openssl_secp256k1() -> Result<()> {
    use laravel_rust_pki_core::crypto::{AlgorithmIdentifier, PublicKeyInfo, Signature};
    // OpenSSL test key and signature for the message "test".
    let key = PublicKeyInfo::from_der(&[
        48, 86, 48, 16, 6, 7, 42, 134, 72, 206, 61, 2, 1, 6, 5, 43, 129, 4, 0, 10, 3, 66, 0, 4, 99, 133, 196,
        219, 154, 215, 148, 68, 119, 45, 231, 126, 52, 79, 169, 34, 104, 223, 121, 94, 57, 62, 182, 175, 86,
        54, 216, 17, 48, 103, 183, 86, 127, 138, 195, 150, 236, 191, 187, 130, 206, 247, 154, 152, 234, 4,
        150, 136, 57, 123, 17, 1, 92, 149, 228, 136, 193, 154, 82, 106, 147, 33, 20, 67,
    ])?;
    let algo = AlgorithmIdentifier::EcdsaWithSha256;
    let sig = Signature::from_signature_data(
        &[
            48, 70, 2, 33, 0, 181, 15, 195, 248, 103, 184, 137, 214, 246, 181, 107, 88, 55, 227, 22, 231, 90,
            200, 102, 6, 2, 157, 90, 139, 58, 24, 208, 145, 223, 132, 223, 34, 2, 33, 0, 177, 7, 178, 219,
            215, 56, 179, 104, 244, 108, 95, 141, 174, 35, 219, 23, 220, 46, 165, 246, 25, 116, 28, 45, 208,
            141, 114, 183, 72, 212, 43, 78,
        ],
        &algo,
    )?;
    assert!(RustCrypto.verify(b"test", &sig, &key, &algo)?);
    Ok(())
}

#[test]
fn scalar_boundaries() -> Result<()> {
    use laravel_rust_pki_core::{
        UtcDateTime,
        asn1::{Asn1Real, ObjectIdentifier, RelativeOid},
    };
    assert!(UtcDateTime::parse_der_utc_time("0é260101000Z").is_err());
    assert!(UtcDateTime::parse_der_generalized_time("202é101000000Z").is_err());
    assert!(Asn1Real::from_decimal_str(&"1".repeat(257)).is_err());
    assert_eq!(
        Asn1Real::from_decimal_str("12000")?,
        Asn1Real::from_decimal_str("12E3")?
    );
    for size in [1024, 1025] {
        let data = vec![1; size];
        assert_eq!(ObjectIdentifier::from_content_der(&data).is_ok(), size == 1024);
        assert_eq!(RelativeOid::from_content_der(&data).is_ok(), size == 1024);
    }
    Ok(())
}

#[test]
fn request_attributes() -> Result<()> {
    use laravel_rust_pki_core::{
        x501::Name,
        x509::{CertificationRequestInfo, Extensions, FORBIDDEN_CSR_EXTENSIONS},
    };
    let key = OneAsymmetricKey::from_ed25519_seed([42; 32])?;
    let info = CertificationRequestInfo::new(Name::from_str_dn("CN=Test")?, key.public_key_info()?);
    assert!(
        info.with_extension_request(&Extensions::new(vec![]))
            .and_then(|i| i.extension_request())
            .is_err()
    );
    assert_eq!(FORBIDDEN_CSR_EXTENSIONS.len(), 12);
    Ok(())
}

#[test]
fn rsa_key_dimensions() {
    use laravel_rust_pki_core::{
        asn1::{Asn1Integer, BitString},
        crypto::{AlgorithmIdentifier, PublicKeyInfo, RsaPublicKey, Signature},
    };
    for (size, e) in [(1025, 65537), (256, 4294967297)] {
        let rsa = RsaPublicKey::new(
            Asn1Integer::from_unsigned_bytes_be(&vec![1; size]),
            Asn1Integer::from_i64(e),
        );
        let key = PublicKeyInfo::new(
            AlgorithmIdentifier::RsaEncryption,
            BitString::from_bytes(rsa.to_der()),
        );
        let sig = Signature::Rsa(vec![1; size]);
        assert!(
            RustCrypto
                .verify(
                    b"test",
                    &sig,
                    &key,
                    &AlgorithmIdentifier::Sha256WithRsa { has_null_param: true }
                )
                .is_err()
        );
    }
}

#[test]
fn general_subtree_and_target_values() -> Result<()> {
    use laravel_rust_pki_core::{
        asn1::{Asn1Integer, Element},
        x509::{GeneralName, GeneralSubtree, Target},
    };
    let other = |i| GeneralName::OtherName {
        type_id: "1.2.3".into(),
        value: Element::Integer(Asn1Integer::from_i64(i)),
    };
    for base in [GeneralName::Rfc822Name("example.test".into()), other(1)] {
        let st = GeneralSubtree {
            base,
            min: 0,
            max: None,
        };
        assert_eq!(GeneralSubtree::from_asn1(&st.to_asn1()?)?, st);
    }
    assert!(!Target::TargetName(other(1)).der_equals(&Target::TargetName(other(2))));
    Ok(())
}
