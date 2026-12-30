//! Integration tests for `laravel-rust-pki` config, service, and Laravel service provider.

use std::io::Write;

use laravel::Application;
use laravel::config::Env;
use laravel_rust_pki::asn1::{Asn1Integer, Element};
use laravel_rust_pki::crypto::{AlgorithmIdentifier, OneAsymmetricKey};
use laravel_rust_pki::x501::Name;
use laravel_rust_pki::x509::{
    Certificate, CertificateBundle, Extension, Extensions, KeyUsageFlags, TbsCertificate, Validity,
};
use laravel_rust_pki::{PkiConfig, PkiError, PkiService, PkiServiceProvider, UtcDateTime};
use tempfile::NamedTempFile;

fn synthetic_chain() -> (Certificate, Certificate, UtcDateTime) {
    let ca_key = OneAsymmetricKey::generate_ed25519().unwrap_or_else(|e| panic!("ca key: {e}"));
    let leaf_key = OneAsymmetricKey::generate_ed25519().unwrap_or_else(|e| panic!("leaf key: {e}"));
    let not_before = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));
    let not_after = UtcDateTime::from_ymd_hms(2028, 1, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));
    let eval_time = UtcDateTime::from_ymd_hms(2026, 6, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));

    let ca_name =
        Name::from_str_dn("CN=Example Root CA,O=Example Org,C=NL").unwrap_or_else(|e| panic!("ca dn: {e}"));
    let ca_exts = Extensions::new(vec![
        Extension::basic_constraints(true, true, Some(1)),
        Extension::key_usage(true, KeyUsageFlags::KEY_CERT_SIGN | KeyUsageFlags::CRL_SIGN),
    ]);
    let ca_cert = TbsCertificate::new(
        ca_name.clone(),
        ca_key.public_key_info().unwrap_or_else(|e| panic!("{e}")),
        ca_name,
        Validity::new(not_before, not_after),
    )
    .with_serial_number(Asn1Integer::from_i64(1))
    .with_extensions(ca_exts)
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)
    .unwrap_or_else(|e| panic!("sign ca: {e}"));

    let leaf_name = Name::from_str_dn("CN=service.example.test,O=Example Org,C=NL")
        .unwrap_or_else(|e| panic!("leaf dn: {e}"));
    let leaf_exts = Extensions::new(vec![
        Extension::basic_constraints(true, false, None),
        Extension::key_usage(true, KeyUsageFlags::DIGITAL_SIGNATURE),
    ]);
    let leaf_cert = TbsCertificate::new(
        leaf_name,
        leaf_key.public_key_info().unwrap_or_else(|e| panic!("{e}")),
        ca_cert.tbs_certificate().subject().clone(),
        Validity::new(not_before, not_after),
    )
    .with_serial_number(Asn1Integer::from_i64(2))
    .with_extensions(leaf_exts)
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)
    .unwrap_or_else(|e| panic!("sign leaf: {e}"));

    (ca_cert, leaf_cert, eval_time)
}

#[test]
fn config_defaults_and_validation() {
    let cfg = PkiConfig::default();
    assert!(cfg.validate().is_ok());
    assert_eq!(cfg.max_nesting_depth, 64);
    assert_eq!(cfg.max_elements, 65_536);
    assert_eq!(cfg.max_der_len, 16 * 1024 * 1024);
    assert_eq!(cfg.max_path_length, 3);
    assert!(cfg.hardened_policy);
    assert_eq!(cfg.path_validation_config().minimum_rsa_key_size, 2048);
    assert_eq!(cfg.path_validation_config().minimum_ec_key_size, 224);

    let mut bad = PkiConfig::default();
    bad.max_nesting_depth = 0;
    assert!(bad.validate().is_err());

    let mut bad_el = PkiConfig::default();
    bad_el.max_elements = 0;
    assert!(bad_el.validate().is_err());

    let mut bad_der = PkiConfig::default();
    bad_der.max_der_len = 0;
    assert!(bad_der.validate().is_err());
}

#[test]
fn service_enforces_decode_limits_and_validates_synthetic_chain() {
    let (ca, leaf, eval_time) = synthetic_chain();

    // Write CA PEM to a temporary trust-anchor file and load it via PkiConfig.
    let mut tmp = NamedTempFile::new().unwrap_or_else(|e| panic!("tmp file: {e}"));
    let ca_pem = ca
        .to_pem()
        .unwrap_or_else(|e| panic!("ca pem: {e}"))
        .to_pem_string();
    tmp.write_all(ca_pem.as_bytes())
        .unwrap_or_else(|e| panic!("write ca pem: {e}"));

    let mut cfg = PkiConfig::default();
    cfg.trust_anchors_pem_path = Some(tmp.path().to_string_lossy().into_owned());
    let service = PkiService::new(cfg).unwrap_or_else(|e| panic!("service: {e}"));
    assert_eq!(service.trust_anchors().len(), 1);

    let leaf_pem = leaf
        .to_pem()
        .unwrap_or_else(|e| panic!("leaf pem: {e}"))
        .to_pem_string();
    let parsed_leaf = service
        .parse_certificate_pem(&leaf_pem)
        .unwrap_or_else(|e| panic!("parse leaf: {e}"));
    let validated = service
        .validate_certificate(&parsed_leaf, None, Some(eval_time))
        .unwrap_or_else(|e| panic!("validate leaf: {e}"));
    assert!(validated.certificate().der_equals(&leaf));

    // Reject expired evaluation time.
    let too_late = UtcDateTime::from_ymd_hms(2030, 1, 1, 0, 0, 0).unwrap_or_else(|e| panic!("{e}"));
    assert!(matches!(
        service.validate_certificate(&parsed_leaf, None, Some(too_late)),
        Err(PkiError::PathValidation(_))
    ));

    // Reject oversized DER when max_der_len is tightened.
    let mut tiny_cfg = PkiConfig::default();
    tiny_cfg.max_der_len = 8;
    let tiny_service = PkiService::new(tiny_cfg).unwrap_or_else(|e| panic!("tiny service: {e}"));
    assert!(matches!(
        tiny_service.parse_certificate_pem(&leaf_pem),
        Err(PkiError::Asn1Limit(_))
    ));

    // Reject ASN.1 DER exceeding max_nesting_depth.
    let mut shallow_cfg = PkiConfig::default();
    shallow_cfg.max_nesting_depth = 2;
    let shallow_service = PkiService::new(shallow_cfg).unwrap_or_else(|e| panic!("shallow service: {e}"));
    let deep = Element::Sequence(vec![Element::Sequence(vec![Element::Sequence(vec![
        Element::Null,
    ])])])
    .to_der();
    assert!(matches!(
        shallow_service.decode_der(&deep),
        Err(PkiError::Asn1Limit(_))
    ));

    // Reject untrusted leaf when trust anchors are empty.
    let empty_service = PkiService::new(PkiConfig::default())
        .unwrap_or_else(|e| panic!("empty service: {e}"))
        .with_trust_anchors(CertificateBundle::new(Vec::new()));
    assert!(matches!(
        empty_service.validate_certificate(&leaf, None, Some(eval_time)),
        Err(PkiError::PathBuilding(_))
    ));
}

#[tokio::test]
async fn service_provider_boots_with_env_overrides_and_resolves_singleton() {
    let app = Application::configure()
        .replace_env(Env::default())
        .with_envs([
            ("PKI_MAX_NESTING_DEPTH", "16"),
            ("PKI_MAX_PATH_LENGTH", "5"),
            ("PKI_HARDENED_POLICY", "false"),
            ("PKI_MIN_RSA_KEY_SIZE", "3072"),
        ])
        .with_providers(|providers| {
            providers.add(PkiServiceProvider::new());
        })
        .create();

    let service = app.resolve::<PkiService>().await;
    let second = app.resolve::<PkiService>().await;
    assert!(std::ptr::eq(&*service, &*second));
    assert_eq!(service.config().max_nesting_depth, 16);
    assert_eq!(service.config().max_path_length, 5);
    assert!(!service.config().hardened_policy);
    assert_eq!(service.path_validation_config().minimum_rsa_key_size, 3072);
    assert_eq!(service.path_validation_config().minimum_ec_key_size, 160);
}

#[test]
#[should_panic(expected = "PKI_MAX_NESTING_DEPTH")]
fn service_provider_rejects_malformed_env_value() {
    let _app = Application::configure()
        .replace_env(Env::default())
        .with_envs([("PKI_MAX_NESTING_DEPTH", "not-a-number")])
        .with_providers(|providers| {
            providers.add(PkiServiceProvider::new());
        })
        .create();
}

#[test]
fn service_rejects_missing_trust_anchors_file() {
    let mut cfg = PkiConfig::default();
    cfg.trust_anchors_pem_path = Some("/nonexistent/path/to/ca-bundle.pem".to_owned());
    assert!(PkiService::new(cfg).is_err());
}

#[test]
fn service_attribute_policy_and_bundle_limit() -> Result<(), Box<dyn std::error::Error>> {
    use laravel_rust_pki::x509::{AcValidationConfig, CertificationPath};
    let (root, leaf, _) = synthetic_chain();
    let mut cfg = PkiConfig::default();
    assert_eq!(cfg.max_certificates, 100);
    cfg.max_certificates = 1;
    let svc = PkiService::new(cfg)?;
    let pem = leaf.to_pem()?.to_pem_string();
    assert!(
        svc.parse_certificate_bundle_pem(&format!("{pem}\n{pem}"))
            .is_err()
    );
    let path = CertificationPath::new(vec![root.clone(), leaf]);
    let mut ac = AcValidationConfig::new(path.clone(), path);
    ac.path_validation_config.trust_anchor = Some(root);
    let effective = svc.attribute_validation_config(&ac).path_validation_config;
    assert_eq!(effective.minimum_rsa_key_size, 2048);
    assert!(effective.trust_anchor.is_some());
    assert_eq!(
        effective.allowed_signature_algorithms,
        svc.path_validation_config().allowed_signature_algorithms
    );
    Ok(())
}

#[test]
fn trust_store_and_peer_limits() -> Result<(), Box<dyn std::error::Error>> {
    let (root, _, _) = synthetic_chain();
    let mut file = NamedTempFile::new()?;
    let text = (root.to_pem()?.to_pem_string() + "\n").repeat(101);
    file.write_all(text.as_bytes())?;
    let mut cfg = PkiConfig::default();
    cfg.trust_anchors_pem_path = Some(file.path().to_string_lossy().into_owned());
    let service = PkiService::new(cfg.clone())?;
    assert_eq!(service.trust_anchors().len(), 101);
    assert!(service.parse_certificate_bundle_pem(&text).is_err());
    cfg.max_trust_anchors = 100;
    assert!(PkiService::new(cfg).is_err());
    Ok(())
}

#[test]
fn issuer_candidates() -> Result<(), Box<dyn std::error::Error>> {
    use laravel_rust_pki::x509::{
        CertificationPathBuilder, ExtensionValue, GeneralName, GeneralNames, GeneralSubtree, ext_oid,
    };
    let root_key = OneAsymmetricKey::generate_ed25519()?;
    let mid_key = OneAsymmetricKey::generate_ed25519()?;
    let other = OneAsymmetricKey::generate_ed25519()?;
    let start = UtcDateTime::from_ymd_hms(2025, 1, 1, 0, 0, 0)?;
    let now = UtcDateTime::from_ymd_hms(2026, 6, 1, 0, 0, 0)?;
    let expired = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0)?;
    let end = UtcDateTime::from_ymd_hms(2027, 1, 1, 0, 0, 0)?;
    let ca = |subject: &str, key: &OneAsymmetricKey, until, serial| {
        TbsCertificate::new(
            Name::from_str_dn(subject)?,
            key.public_key_info()?,
            Name::from_str_dn("CN=Test Root")?,
            Validity::new(start, until),
        )
        .with_serial_number(Asn1Integer::from_i64(serial))
        .with_extensions(Extensions::new(vec![
            Extension::basic_constraints(true, true, None),
            Extension::key_usage(true, KeyUsageFlags::KEY_CERT_SIGN),
        ]))
        .sign_default(&AlgorithmIdentifier::Ed25519, &root_key)
    };
    let root = ca("CN=Test Root", &root_key, end, 1)?;
    let old_root = ca("CN=Test Root", &root_key, expired, 2)?;
    let mid = ca("CN=Test CA", &mid_key, end, 3)?;
    let old = ca("CN=Test CA", &mid_key, expired, 4)?;
    let alternate = ca("CN=Test CA", &other, end, 5)?;
    let skipped = ca(&format!("CN=a{}", "\u{301}".repeat(32)), &other, end, 6)?;
    let leaf = TbsCertificate::new(
        Name::from_str_dn("CN=Test Leaf")?,
        other.public_key_info()?,
        Name::from_str_dn("CN=Test CA")?,
        Validity::new(start, end),
    )
    .with_serial_number(Asn1Integer::from_i64(7))
    .with_extensions(Extensions::new(vec![Extension::new(
        ext_oid::SUBJECT_ALT_NAME,
        false,
        ExtensionValue::SubjectAltName(GeneralNames::new(vec![
            GeneralName::dns("leaf.example.test")?;
            200
        ])?),
    )]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &mid_key)?;
    let validate = |anchors, issuers| {
        PkiService::new(PkiConfig::default())
            .unwrap_or_else(|e| panic!("{e}"))
            .with_trust_anchors(CertificateBundle::new(anchors))
            .validate_certificate(&leaf, Some(&CertificateBundle::new(issuers)), Some(now))
    };
    validate(vec![root.clone()], vec![old.clone(), mid.clone()])?;
    validate(vec![old_root, root.clone()], vec![mid.clone()])?;
    validate(vec![root.clone()], vec![alternate.clone(), mid.clone()])?;
    validate(vec![mid.clone(), root.clone()], vec![mid.clone()])?;
    validate(
        vec![skipped.clone(), root.clone()],
        vec![skipped.clone(), mid.clone()],
    )?;
    let first = validate(vec![root.clone()], vec![old.clone()])
        .err()
        .ok_or("expected invalid path")?;
    assert_eq!(
        first.to_string(),
        validate(vec![root.clone()], vec![old, alternate])
            .err()
            .ok_or("expected invalid path")?
            .to_string()
    );
    let builder = CertificationPathBuilder::new(CertificateBundle::new(vec![root]));
    assert!(builder.all_paths_to_target(&skipped, None).is_err());
    let paths = builder.all_paths_to_target(&leaf, Some(&CertificateBundle::new(vec![mid.clone(); 99])))?;
    assert_eq!(paths.len(), 99);
    for path in paths {
        assert!(std::ptr::eq(
            path.certificates()[2].tbs_certificate(),
            leaf.tbs_certificate()
        ));
    }
    let subtree = |base| GeneralSubtree {
        base,
        min: 0,
        max: None,
    };
    let mut excluded = vec![subtree(GeneralName::dns("other.test")?); 200];
    excluded.extend(vec![
        subtree(GeneralName::Ipv4 {
            addr: [10, 0, 0, 0].into(),
            mask: Some([255, 0, 0, 0].into())
        });
        100
    ]);
    excluded.extend(vec![subtree(GeneralName::directory_name_str("CN=Other")?); 50]);
    let constrain = |excluded| {
        mid.tbs_certificate()
            .clone()
            .with_additional_extensions([Extension::new(
                ext_oid::NAME_CONSTRAINTS,
                true,
                ExtensionValue::NameConstraints {
                    permitted: None,
                    excluded: Some(excluded),
                },
            )])
            .sign_default(&AlgorithmIdentifier::Ed25519, &root_key)
    };
    let constrained = constrain(excluded.clone())?;
    excluded.push(subtree(GeneralName::dns("leaf.example.test")?));
    let denied = constrain(excluded)?;
    let anchor = ca("CN=Test Root", &root_key, end, 8)?;
    validate(vec![anchor.clone()], vec![constrained.clone()])?;
    // Each path fits by itself. A second full comparison pass exceeds the shared limit.
    let first = validate(vec![anchor.clone()], vec![denied.clone()])
        .err()
        .ok_or("expected excluded name")?;
    let combined = validate(vec![anchor], vec![denied, constrained])
        .err()
        .ok_or("expected combined limit")?;
    assert_eq!(combined.to_string(), first.to_string());
    Ok(())
}
