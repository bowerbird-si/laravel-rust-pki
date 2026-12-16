# Cookbook

Complete recipes for common PKI workflows: parsing PEM bundles, creating and verifying PKCS#10 CSRs, validating chains with name constraints, validating attribute certificates, and using `PkiService` in Laravel.

## Recipe 1: Parse untrusted ASN.1 DER with tight bounds

Tighten `DecodeLimits` when accepting untrusted DER blobs from HTTP requests or queues:

```rust
use laravel_rust_pki::asn1::{DecodeLimits, Element};

fn parse_untrusted_der(bytes: &[u8]) -> Result<Element, laravel_rust_pki::PkiError> {
    let limits = DecodeLimits::new()
        .with_max_der_len(64 * 1024)
        .with_max_nesting_depth(16)
        .with_max_elements(2_000);
    Element::from_der_exact_with_limits(bytes, limits)
}
```

## Recipe 2: Create a PKCS#10 CSR and issue a certificate safely

Generate a CSR with a requested `SubjectAltName`, verify its proof-of-possession signature, and build a `TbsCertificate` using an explicit extension allowlist:

```rust
use laravel_rust_pki::asn1::Asn1Integer;
use laravel_rust_pki::crypto::{AlgorithmIdentifier, OneAsymmetricKey};
use laravel_rust_pki::x501::Name;
use laravel_rust_pki::x509::{
    CertificationRequestInfo, Extension, ExtensionValue, Extensions, GeneralName, GeneralNames,
    KeyUsageFlags, TbsCertificate, Validity, ext_oid,
};
use laravel_rust_pki::UtcDateTime;

fn issue_from_csr() -> Result<(), Box<dyn std::error::Error>> {
    let ca_key = OneAsymmetricKey::generate_ed25519()?;
    let leaf_key = OneAsymmetricKey::generate_ed25519()?;
    let not_before = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0)?;
    let not_after = UtcDateTime::from_ymd_hms(2028, 1, 1, 0, 0, 0)?;

    let ca_name = Name::from_str_dn("CN=Example Root CA,O=Example Org,C=NL")?;
    let ca_cert = TbsCertificate::new(
        ca_name.clone(),
        ca_key.public_key_info()?,
        ca_name,
        Validity::new(not_before, not_after),
    )
    .with_serial_number(Asn1Integer::from_i64(1))
    .with_extensions(Extensions::new(vec![
        Extension::basic_constraints(true, true, Some(0)),
        Extension::key_usage(true, KeyUsageFlags::KEY_CERT_SIGN),
    ]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)?;

    let san = Extension::new(
        ext_oid::SUBJECT_ALT_NAME,
        false,
        ExtensionValue::SubjectAltName(GeneralNames::new(vec![
            GeneralName::DnsName("api.example.test".to_owned()),
        ])?),
    );
    let csr = CertificationRequestInfo::new(
        Name::from_str_dn("CN=api.example.test,O=Example Org,C=NL")?,
        leaf_key.public_key_info()?,
    )
    .with_extension_request(&Extensions::new(vec![san]))?
    .sign_default(&AlgorithmIdentifier::Ed25519, &leaf_key)?;

    assert!(csr.verify_default());

    let tbs = TbsCertificate::from_csr(&csr, Some(&[ext_oid::SUBJECT_ALT_NAME]))?
        .with_serial_number(Asn1Integer::from_i64(42))
        .with_issuer_certificate(&ca_cert)
        .with_validity(Validity::new(not_before, not_after))
        .with_additional_extensions([
            Extension::basic_constraints(true, false, None),
            Extension::key_usage(true, KeyUsageFlags::DIGITAL_SIGNATURE),
        ]);

    let issued = tbs.sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)?;
    assert!(issued.verify_default(ca_cert.tbs_certificate().subject_public_key_info()));
    Ok(())
}
```

## Recipe 3: Validate a peer-supplied certificate chain against an explicit trust anchor

Never trust the root certificate inside a peer-supplied `CertificateChain` implicitly. Pass the trusted CA certificate explicitly via `PathValidationConfig::with_trust_anchor`:

```rust
use laravel_rust_pki::x509::{Certificate, CertificateChain, CertificationPath, PathValidationConfig};
use laravel_rust_pki::UtcDateTime;

fn validate_peer_chain(
    peer_chain_pem: &str,
    trusted_root: Certificate,
    eval_time: UtcDateTime,
) -> Result<(), Box<dyn std::error::Error>> {
    let chain = CertificateChain::from_pem_str(peer_chain_pem)?;
    let path = CertificationPath::from_certificate_chain(&chain);

    let config = PathValidationConfig::hardened()
        .with_trust_anchor(trusted_root)
        .with_date_time(eval_time);

    let result = path.validate_default(&config)?;
    println!("Validated leaf: {}", result.certificate().tbs_certificate().subject());
    Ok(())
}
```

## Recipe 4: Resolve `PkiService` from a Laravel for Rust application

Configure `PKI_TRUST_ANCHORS_PEM_PATH` in your environment, register `PkiServiceProvider`, and resolve `PkiService` wherever you verify client or webhook certificates:

```rust
use laravel::Application;
use laravel_rust_pki::{PkiService, PkiServiceProvider};

async fn resolve_service(app: &Application) -> std::sync::Arc<PkiService> {
    app.resolve::<PkiService>().await
}

fn configure_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(PkiServiceProvider::new());
        })
        .create()
}
```

## Recipe 5: Compare X.501 Distinguished Names under RFC 4518

Use `Name::rfc5280_equals` rather than string comparison so case folding, whitespace normalization, and RDN attribute ordering match RFC 5280 rules:

```rust
use laravel_rust_pki::x501::Name;

fn compare_names() -> Result<(), Box<dyn std::error::Error>> {
    let left = Name::from_str_dn("CN=App Example, O=Example Org, C=NL")?;
    let right = Name::from_str_dn("cn=  app   example , o=example org, c=nl")?;
    assert!(left.rfc5280_equals(&right)?);
    Ok(())
}
```
