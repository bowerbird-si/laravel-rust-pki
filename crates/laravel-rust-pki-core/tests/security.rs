//! Security invariant and edge-case tests for `laravel-rust-pki-core`.

#![allow(clippy::unwrap_used, clippy::expect_used)]

use std::net::Ipv4Addr;

use laravel_rust_pki_core::UtcDateTime;
use laravel_rust_pki_core::asn1::{
    Asn1Integer, BitString, DecodeLimits, Element, ObjectIdentifier, TaggedElement,
};
use laravel_rust_pki_core::crypto::{
    AlgorithmIdentifier, Crypto, EcSignature, OneAsymmetricKey, PublicKeyInfo, RsaPublicKey, RustCrypto,
    Signature,
};
use laravel_rust_pki_core::pem::Pem;
use laravel_rust_pki_core::x501::Name;
use laravel_rust_pki_core::x509::{
    Certificate, CertificateBundle, CertificationPath, Extension, ExtensionValue, Extensions, GeneralName,
    GeneralNames, GeneralSubtree, PathValidationConfig, TbsCertificate, Validity, ext_oid, key_refusal,
};

#[test]
fn asn1_rejects_oversized_input_element_count_and_base128() {
    // Input length limit
    let der = Element::OctetString(vec![0x41; 64]).to_der();
    let limits = DecodeLimits::default().with_max_der_len(32);
    assert!(Element::from_der_exact_with_limits(&der, limits).is_err());

    // Element count limit
    let seq = Element::Sequence(vec![Element::Null; 20]).to_der();
    let limits = DecodeLimits::default().with_max_elements(10);
    assert!(Element::from_der_exact_with_limits(&seq, limits).is_err());

    // Base-128 tag exceeding 9 octets (10 continuation octets + final)
    let bad_tag = vec![
        0x9F, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x81, 0x01, 0x00,
    ];
    assert!(Element::from_der(&bad_tag).is_err());

    // Indefinite length rejected in SEQUENCE, SET, tagged, and constructed string
    for raw in [
        vec![0x30, 0x80, 0x05, 0x00, 0x00, 0x00],
        vec![0x31, 0x80, 0x05, 0x00, 0x00, 0x00],
        vec![0xA0, 0x80, 0x05, 0x00, 0x00, 0x00],
        vec![0x24, 0x80, 0x04, 0x01, 0x41, 0x00, 0x00],
    ] {
        assert!(
            Element::from_der(&raw).is_err(),
            "must reject indefinite DER: {raw:02x?}"
        );
    }
}

#[test]
fn ecdsa_signature_rejects_malleable_der() {
    // Non-minimal integer (leading 0x00 before 0x01)
    let non_minimal = vec![0x30, 0x07, 0x02, 0x02, 0x00, 0x01, 0x02, 0x01, 0x02];
    assert!(EcSignature::from_der(&non_minimal).is_err());

    // Oversized > 173 bytes
    let huge_int = Element::Integer(Asn1Integer::from_unsigned_bytes_be(&[0x7F; 100]));
    let oversized = Element::Sequence(vec![huge_int.clone(), huge_int]).to_der();
    assert!(oversized.len() > 173);
    assert!(EcSignature::from_der(&oversized).is_err());
}

#[test]
fn signature_policy_refuses_weak_rsa_exponent_and_unknown_ec_curve() {
    // RSA public exponent e = 1 (even when minimum_rsa = 0)
    let bad_e1 = RsaPublicKey::new(
        Asn1Integer::from_unsigned_bytes_be(&[0x80; 256]),
        Asn1Integer::from_i64(1),
    );
    let spki_e1 = PublicKeyInfo::new(
        AlgorithmIdentifier::RsaEncryption,
        BitString::from_bytes(bad_e1.to_der()),
    );
    assert!(key_refusal(&spki_e1, 0, 0).is_some());

    // RSA even exponent e = 2
    let bad_e2 = RsaPublicKey::new(
        Asn1Integer::from_unsigned_bytes_be(&[0x80; 256]),
        Asn1Integer::from_i64(2),
    );
    let spki_e2 = PublicKeyInfo::new(
        AlgorithmIdentifier::RsaEncryption,
        BitString::from_bytes(bad_e2.to_der()),
    );
    assert!(key_refusal(&spki_e2, 0, 0).is_some());

    // Unknown EC curve refused when minimum_ec > 0, allowed when minimum_ec == 0
    let unknown_ec = PublicKeyInfo::new(
        AlgorithmIdentifier::EcPublicKey {
            named_curve: "1.2.3.4.5.6.7".into(),
        },
        BitString::from_bytes(vec![0x04, 0x01, 0x02]),
    );
    assert!(key_refusal(&unknown_ec, 1024, 160).is_some());
    assert!(key_refusal(&unknown_ec, 1024, 0).is_none());
}

#[test]
fn symmetric_ciphers_des_and_rc2_roundtrip() {
    let crypto = RustCrypto::new();
    let iv8 = [0x12u8; 8];
    let pt = b"0123456789abcdef";

    // DES-CBC
    let des = AlgorithmIdentifier::DesCbc { iv: iv8 };
    let des_key = [0x01u8; 8];
    let ct = crypto.encrypt(pt, &des_key, &des).unwrap();
    assert_eq!(crypto.decrypt(&ct, &des_key, &des).unwrap(), pt);

    // RC2-CBC 128-bit, 64-bit, 40-bit
    for (bits, key_len) in [(128u32, 16usize), (64, 8), (40, 5)] {
        let rc2 = AlgorithmIdentifier::Rc2Cbc {
            effective_key_bits: bits,
            iv: iv8,
        };
        let key = vec![0x33u8; key_len];
        let ct = crypto.encrypt(pt, &key, &rc2).unwrap();
        assert_eq!(crypto.decrypt(&ct, &key, &rc2).unwrap(), pt);
    }
    // Unsupported RC2 effective key bits rejected
    let bad_rc2 = AlgorithmIdentifier::Rc2Cbc {
        effective_key_bits: 56,
        iv: iv8,
    };
    assert!(crypto.encrypt(pt, &[0x33u8; 7], &bad_rc2).is_err());
}

#[test]
fn certificate_rejects_mismatched_outer_signature_algorithm_der() {
    // Load synthetic Ed25519 cert from conformance fixture and tamper outer algo DER
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/fixtures/x509_cert_ext.json");
    let data: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixture_path).unwrap()).unwrap();
    let cert_case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "cert-decode-root-rsa")
        .unwrap();
    let cert = Certificate::from_pem_str(cert_case["pem"].as_str().unwrap()).unwrap();
    let orig_der = cert.to_der().unwrap();
    let mut seq = match Element::from_der_exact(&orig_der).unwrap() {
        Element::Sequence(s) => s,
        _ => panic!("expected sequence"),
    };
    // Replace outer SHA256WithRSA (with NULL) with SHA256WithRSA (without NULL) — same OID, different DER!
    seq[1] = AlgorithmIdentifier::Sha256WithRsa {
        has_null_param: false,
    }
    .to_asn1()
    .unwrap();
    let tampered_der = Element::Sequence(seq).to_der();
    assert!(
        Certificate::from_der(&tampered_der).is_err(),
        "outer/inner algorithm DER mismatch must fail decode"
    );
}

#[test]
fn bundle_prioritizes_computed_spki_over_spoofed_ski_extension() {
    // Load synthetic RSA keys from conformance fixtures
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/fixtures/crypto_bridge.json");
    let data: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixture_path).unwrap()).unwrap();
    let sign_case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "sign-rsa-sha256")
        .unwrap();
    let ed_case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "sign-ed25519")
        .unwrap();

    let rsa_priv = OneAsymmetricKey::from_pem(
        &Pem::from_str_pem(sign_case["private_key_pem"].as_str().unwrap()).unwrap(),
    )
    .unwrap();
    let rsa_pub =
        PublicKeyInfo::from_pem(&Pem::from_str_pem(sign_case["public_key_pem"].as_str().unwrap()).unwrap())
            .unwrap();
    let ed_priv =
        OneAsymmetricKey::from_pem(&Pem::from_str_pem(ed_case["private_key_pem"].as_str().unwrap()).unwrap())
            .unwrap();
    let ed_pub =
        PublicKeyInfo::from_pem(&Pem::from_str_pem(ed_case["public_key_pem"].as_str().unwrap()).unwrap())
            .unwrap();

    let validity = Validity::new(
        UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        UtcDateTime::from_ymd_hms(2027, 1, 1, 0, 0, 0).unwrap(),
    );
    let target_kid = rsa_pub.key_identifier();

    // Cert 1 (placed FIRST in bundle): Ed25519 key, but spoofs SKI = rsa_pub's key_identifier
    let spoof_cert = TbsCertificate::new(
        Name::from_str_dn("CN=Spoof CA, O=Example Org").unwrap(),
        ed_pub,
        Name::from_str_dn("CN=Spoof CA, O=Example Org").unwrap(),
        validity,
    )
    .with_serial_number(Asn1Integer::from_i64(111))
    .with_extensions(Extensions::new(vec![Extension::subject_key_identifier(
        false,
        target_kid.to_vec(),
    )]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ed_priv)
    .unwrap();

    // Cert 2 (placed SECOND): real RSA key whose computed SPKI key_identifier == target_kid
    let real_cert = TbsCertificate::new(
        Name::from_str_dn("CN=Real CA, O=Example Org").unwrap(),
        rsa_pub,
        Name::from_str_dn("CN=Real CA, O=Example Org").unwrap(),
        validity,
    )
    .with_serial_number(Asn1Integer::from_i64(222))
    .sign_default(
        &AlgorithmIdentifier::Sha256WithRsa { has_null_param: true },
        &rsa_priv,
    )
    .unwrap();

    let bundle = CertificateBundle::new(vec![spoof_cert, real_cert]);
    let matches = bundle.all_by_subject_key_identifier(&target_kid);
    assert_eq!(matches.len(), 2);
    assert_eq!(
        matches[0]
            .tbs_certificate()
            .serial_number()
            .unwrap()
            .to_decimal_string(),
        "222",
        "computed SPKI match must precede spoofed SKI extension"
    );
}

#[test]
fn name_constraints_strict_uri_and_subject_email_fallback() {
    let fixture_path = std::path::Path::new(env!("CARGO_MANIFEST_DIR"))
        .join("../../conformance/fixtures/crypto_bridge.json");
    let data: serde_json::Value =
        serde_json::from_str(&std::fs::read_to_string(fixture_path).unwrap()).unwrap();
    let ed_case = data["cases"]
        .as_array()
        .unwrap()
        .iter()
        .find(|c| c["id"] == "sign-ed25519")
        .unwrap();
    let ed_priv =
        OneAsymmetricKey::from_pem(&Pem::from_str_pem(ed_case["private_key_pem"].as_str().unwrap()).unwrap())
            .unwrap();
    let ed_pub =
        PublicKeyInfo::from_pem(&Pem::from_str_pem(ed_case["public_key_pem"].as_str().unwrap()).unwrap())
            .unwrap();

    let validity = Validity::new(
        UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0).unwrap(),
        UtcDateTime::from_ymd_hms(2027, 1, 1, 0, 0, 0).unwrap(),
    );
    let eval = UtcDateTime::from_ymd_hms(2026, 6, 15, 12, 0, 0).unwrap();
    let ca_dn = Name::from_str_dn("CN=URI NC CA, O=Example Org").unwrap();

    // CA permitting URI .example.test and RFC822 .example.test
    let ca = TbsCertificate::new(ca_dn.clone(), ed_pub.clone(), ca_dn.clone(), validity)
        .with_serial_number(Asn1Integer::from_i64(1))
        .with_extensions(Extensions::new(vec![
            Extension::basic_constraints(true, true, Some(1)),
            Extension::new(
                ext_oid::NAME_CONSTRAINTS,
                true,
                ExtensionValue::NameConstraints {
                    permitted: Some(vec![
                        GeneralSubtree {
                            base: GeneralName::uri(".example.test").unwrap(),
                            min: 0,
                            max: None,
                        },
                        GeneralSubtree {
                            base: GeneralName::rfc822(".example.test").unwrap(),
                            min: 0,
                            max: None,
                        },
                    ]),
                    excluded: None,
                },
            ),
        ]))
        .sign_default(&AlgorithmIdentifier::Ed25519, &ed_priv)
        .unwrap();

    // 1. Leaf with backslash-smuggled URI must fail
    let bad_uri_leaf = TbsCertificate::new(
        Name::from_str_dn("CN=Bad URI, O=Example Org").unwrap(),
        ed_pub.clone(),
        ca_dn.clone(),
        validity,
    )
    .with_serial_number(Asn1Integer::from_i64(2))
    .with_extensions(Extensions::new(vec![Extension::new(
        ext_oid::SUBJECT_ALT_NAME,
        false,
        ExtensionValue::SubjectAltName(
            GeneralNames::new(vec![
                GeneralName::uri("https://evil.com\\.sub.example.test/").unwrap(),
            ])
            .unwrap(),
        ),
    )]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ed_priv)
    .unwrap();

    let cfg = PathValidationConfig::default_config()
        .with_date_time(eval)
        .with_trust_anchor(ca.clone());
    assert!(
        CertificationPath::new(vec![ca.clone(), bad_uri_leaf])
            .validate_default(&cfg)
            .is_err()
    );

    // 2. Leaf with no SAN and disallowed subject emailAddress must fail
    let bad_email_leaf = TbsCertificate::new(
        Name::from_str_dn("CN=User, emailAddress=alice@evil.com").unwrap(),
        ed_pub.clone(),
        ca_dn.clone(),
        validity,
    )
    .with_serial_number(Asn1Integer::from_i64(3))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ed_priv)
    .unwrap();
    assert!(
        CertificationPath::new(vec![ca.clone(), bad_email_leaf])
            .validate_default(&cfg)
            .is_err()
    );

    // 3. Leaf with permitted subdomain URI & subject email passes
    let ok_leaf = TbsCertificate::new(
        Name::from_str_dn("CN=User, emailAddress=alice@mail.example.test").unwrap(),
        ed_pub,
        ca_dn,
        validity,
    )
    .with_serial_number(Asn1Integer::from_i64(4))
    .with_extensions(Extensions::new(vec![Extension::new(
        ext_oid::SUBJECT_ALT_NAME,
        false,
        ExtensionValue::SubjectAltName(
            GeneralNames::new(vec![
                GeneralName::uri("https://api.example.test/v1").unwrap(),
                GeneralName::Ipv4 {
                    addr: Ipv4Addr::new(192, 0, 2, 1),
                    mask: None,
                },
            ])
            .unwrap(),
        ),
    )]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ed_priv)
    .unwrap();
    assert!(
        CertificationPath::new(vec![ca, ok_leaf])
            .validate_default(&cfg)
            .is_ok()
    );
}

#[test]
fn signature_bitstring_nonzero_unused_bits_and_explicit_tag_checks() {
    let bogus_cert = Element::Sequence(vec![
        Element::Sequence(vec![]),
        AlgorithmIdentifier::Ed25519.to_asn1().unwrap(),
        Element::BitString(BitString::new(vec![0x80; 64], 1).unwrap()),
    ])
    .to_der();
    assert!(Certificate::from_der(&bogus_cert).is_err());

    // Explicit tag wrapping trailing bytes must fail
    let bad_explicit = TaggedElement {
        class: laravel_rust_pki_core::asn1::TagClass::ContextSpecific,
        constructed: true,
        tag: 0,
        content: vec![0x05, 0x00, 0x05, 0x00],
    };
    assert!(bad_explicit.as_explicit().is_err());

    // Signature::from_signature_data generic fallback preserves OID
    let generic_algo = AlgorithmIdentifier::Generic {
        oid: ObjectIdentifier::new("1.2.3.4.99").unwrap().as_str().to_owned(),
        parameters: None,
    };
    let sig = Signature::from_signature_data(&[1, 2, 3], &generic_algo).unwrap();
    assert_eq!(sig.bytes(), vec![1, 2, 3]);
}

#[test]
fn decode_limits_apply_independently() {
    // SEQUENCE { SEQUENCE { NULL } }
    let der = [0x30, 4, 0x30, 2, 5, 0];
    let exact = DecodeLimits::default()
        .with_max_nesting_depth(3)
        .with_max_elements(3)
        .with_max_der_len(der.len());
    for limits in [
        exact.with_max_nesting_depth(2),
        exact.with_max_elements(2),
        exact.with_max_der_len(5),
    ] {
        assert!(matches!(
            Element::from_der_exact_with_limits(&der, limits),
            Err(laravel_rust_pki_core::PkiError::Asn1Limit(_))
        ));
    }
    let maximum = DecodeLimits::default()
        .with_max_nesting_depth(usize::MAX)
        .with_max_elements(usize::MAX)
        .with_max_der_len(usize::MAX);
    for limits in [exact, maximum] {
        assert_eq!(
            Element::from_der_exact_with_limits(&der, limits)
                .unwrap()
                .to_der(),
            der
        );
    }
}
