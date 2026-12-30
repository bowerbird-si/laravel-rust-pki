//! Compiled verification of the recipes in `docs/cookbook.md` and `docs/asn1-and-pem.md`.

use laravel_rust_pki::UtcDateTime;
use laravel_rust_pki::asn1::{Asn1Integer, DecodeLimits, Element, ObjectIdentifier};
use laravel_rust_pki::crypto::{AlgorithmIdentifier, OneAsymmetricKey};
use laravel_rust_pki::pem::{Pem, PemBundle, pem_type};
use laravel_rust_pki::x501::Name;
use laravel_rust_pki::x509::{
    CertificateBundle, CertificateChain, CertificationPath, CertificationPathBuilder,
    CertificationRequestInfo, Extension, ExtensionValue, Extensions, GeneralName, GeneralNames,
    KeyUsageFlags, PathValidationConfig, TbsCertificate, Validity, ext_oid,
};

#[test]
fn cookbook_asn1_and_pem_recipes() {
    let seq = Element::Sequence(vec![
        Element::ObjectIdentifier(
            ObjectIdentifier::new("1.2.840.113549.1.1.11").unwrap_or_else(|e| panic!("{e}")),
        ),
        Element::Integer(Asn1Integer::from_i64(2048)),
        Element::utf8_string("app.example.test"),
    ]);
    let der = seq.to_der();
    let limits = DecodeLimits::new()
        .with_max_der_len(64 * 1024)
        .with_max_nesting_depth(16)
        .with_max_elements(2_000);
    let decoded = Element::from_der_exact_with_limits(&der, limits).unwrap_or_else(|e| panic!("decode: {e}"));
    assert_eq!(decoded.to_der(), der);

    let pem = Pem::new(pem_type::PUBLIC_KEY, vec![0x30, 0x00]);
    let text = pem.to_pem_string();
    let parsed = Pem::from_str_pem(&text).unwrap_or_else(|e| panic!("pem: {e}"));
    assert_eq!(parsed.pem_type(), pem_type::PUBLIC_KEY);
    let bundle =
        PemBundle::from_str_pem(&format!("{text}\n{text}")).unwrap_or_else(|e| panic!("bundle: {e}"));
    assert_eq!(bundle.len(), 2);
}

#[test]
fn cookbook_csr_issue_and_peer_chain_validation() {
    let ca_key = OneAsymmetricKey::generate_ed25519().unwrap_or_else(|e| panic!("{e}"));
    let leaf_key = OneAsymmetricKey::generate_ed25519().unwrap_or_else(|e| panic!("{e}"));
    let not_before = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));
    let not_after = UtcDateTime::from_ymd_hms(2028, 1, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));
    let eval_time = UtcDateTime::from_ymd_hms(2026, 6, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));

    let ca_name =
        Name::from_str_dn("CN=Example Root CA,O=Example Org,C=NL").unwrap_or_else(|e| panic!("{e}"));
    let ca_cert = TbsCertificate::new(
        ca_name.clone(),
        ca_key.public_key_info().unwrap_or_else(|e| panic!("{e}")),
        ca_name,
        Validity::new(not_before, not_after),
    )
    .with_serial_number(Asn1Integer::from_i64(1))
    .with_extensions(Extensions::new(vec![
        Extension::basic_constraints(true, true, Some(0)),
        Extension::key_usage(true, KeyUsageFlags::KEY_CERT_SIGN),
    ]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)
    .unwrap_or_else(|e| panic!("{e}"));

    let san = Extension::new(
        ext_oid::SUBJECT_ALT_NAME,
        false,
        ExtensionValue::SubjectAltName(
            GeneralNames::new(vec![GeneralName::DnsName("api.example.test".to_owned())])
                .unwrap_or_else(|e| panic!("{e}")),
        ),
    );
    let csr = CertificationRequestInfo::new(
        Name::from_str_dn("CN=api.example.test,O=Example Org,C=NL").unwrap_or_else(|e| panic!("{e}")),
        leaf_key.public_key_info().unwrap_or_else(|e| panic!("{e}")),
    )
    .with_extension_request(&Extensions::new(vec![san]))
    .unwrap_or_else(|e| panic!("{e}"))
    .sign_default(&AlgorithmIdentifier::Ed25519, &leaf_key)
    .unwrap_or_else(|e| panic!("{e}"));
    assert!(csr.verify_default());

    for allowed in [None, Some(&[][..])] {
        let tbs = TbsCertificate::from_csr(&csr, allowed).unwrap_or_else(|e| panic!("{e}"));
        assert!(!tbs.extensions().has(ext_oid::SUBJECT_ALT_NAME));
        assert!(tbs.extensions().has(ext_oid::SUBJECT_KEY_IDENTIFIER));
    }

    let tbs = TbsCertificate::from_csr(&csr, Some(&[ext_oid::SUBJECT_ALT_NAME]))
        .unwrap_or_else(|e| panic!("{e}"))
        .with_serial_number(Asn1Integer::from_i64(42))
        .with_issuer_certificate(&ca_cert)
        .with_validity(Validity::new(not_before, not_after))
        .with_additional_extensions([
            Extension::basic_constraints(true, false, None),
            Extension::key_usage(true, KeyUsageFlags::DIGITAL_SIGNATURE),
        ]);
    let issued = tbs
        .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)
        .unwrap_or_else(|e| panic!("{e}"));
    assert!(issued.verify_default(ca_cert.tbs_certificate().subject_public_key_info()));

    let builder = CertificationPathBuilder::new(CertificateBundle::new(vec![issued.clone()]));
    let candidates = CertificateBundle::new(vec![ca_cert.clone()]);
    assert!(
        builder
            .shortest_path_to_target(&ca_cert, Some(&candidates))
            .is_err()
    );

    let peer_chain_pem = CertificateChain::new(vec![issued, ca_cert.clone()])
        .to_pem_string()
        .unwrap_or_else(|e| panic!("{e}"));
    let chain = CertificateChain::from_pem_str(&peer_chain_pem).unwrap_or_else(|e| panic!("{e}"));
    let path = CertificationPath::from_certificate_chain(&chain);
    let config = PathValidationConfig::hardened()
        .with_trust_anchor(ca_cert)
        .with_date_time(eval_time);
    let res = path.validate_default(&config).unwrap_or_else(|e| panic!("{e}"));
    assert!(
        res.certificate()
            .tbs_certificate()
            .subject()
            .to_string()
            .contains("api.example.test")
    );

    let left = Name::from_str_dn("CN=App Example, O=Example Org, C=NL").unwrap_or_else(|e| panic!("{e}"));
    let right =
        Name::from_str_dn("cn=  app   example , o=example org, c=nl").unwrap_or_else(|e| panic!("{e}"));
    assert!(left.rfc5280_equals(&right).unwrap_or_else(|e| panic!("{e}")));
}
