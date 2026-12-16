# Getting started

Install `laravel-rust-pki`, issue and validate a synthetic X.509 certificate chain, and register `PkiServiceProvider` in a Laravel for Rust application.

## Prerequisites

- Rust 1.99 or newer (edition 2024)
- Laravel for Rust `0.3` (optional: depend on `laravel-rust-pki-core` directly for framework-free projects)

## Install

Add the adapter crate from Git while the package is in pre-release:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-pki laravel-rust-pki
```

For framework-free usage without Laravel, add the core crate instead:

```shellscript
cargo add --git https://github.com/bowerbird-si/laravel-rust-pki laravel-rust-pki-core
```

## Issue and validate a synthetic certificate chain

The example below generates ephemeral Ed25519 keys, signs a synthetic root CA and leaf certificate for `app.example.test`, round-trips the leaf through PEM, and validates the chain through `PkiService`:

```rust
use laravel_rust_pki::asn1::Asn1Integer;
use laravel_rust_pki::crypto::{AlgorithmIdentifier, OneAsymmetricKey};
use laravel_rust_pki::x501::Name;
use laravel_rust_pki::x509::{
    CertificateBundle, Extension, ExtensionValue, Extensions, GeneralName, GeneralNames,
    KeyUsageFlags, TbsCertificate, Validity, ext_oid,
};
use laravel_rust_pki::{PkiConfig, PkiService, UtcDateTime};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    let ca_key = OneAsymmetricKey::generate_ed25519()?;
    let leaf_key = OneAsymmetricKey::generate_ed25519()?;

    let not_before = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0)?;
    let not_after = UtcDateTime::from_ymd_hms(2028, 1, 1, 0, 0, 0)?;
    let eval_time = UtcDateTime::from_ymd_hms(2026, 6, 1, 0, 0, 0)?;

    let ca_name = Name::from_str_dn("CN=Example Root CA,O=Example Org,C=NL")?;
    let ca_cert = TbsCertificate::new(
        ca_name.clone(),
        ca_key.public_key_info()?,
        ca_name,
        Validity::new(not_before, not_after),
    )
    .with_serial_number(Asn1Integer::from_i64(1))
    .with_extensions(Extensions::new(vec![
        Extension::basic_constraints(true, true, Some(1)),
        Extension::key_usage(true, KeyUsageFlags::KEY_CERT_SIGN | KeyUsageFlags::CRL_SIGN),
    ]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)?;

    let leaf_cert = TbsCertificate::new(
        Name::from_str_dn("CN=app.example.test,O=Example Org,C=NL")?,
        leaf_key.public_key_info()?,
        ca_cert.tbs_certificate().subject().clone(),
        Validity::new(not_before, not_after),
    )
    .with_serial_number(Asn1Integer::from_i64(2))
    .with_extensions(Extensions::new(vec![
        Extension::basic_constraints(true, false, None),
        Extension::key_usage(true, KeyUsageFlags::DIGITAL_SIGNATURE),
        Extension::new(
            ext_oid::SUBJECT_ALT_NAME,
            false,
            ExtensionValue::SubjectAltName(GeneralNames::new(vec![
                GeneralName::DnsName("app.example.test".to_owned()),
            ])?),
        ),
    ]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)?;

    let leaf_pem = leaf_cert.to_pem()?.to_pem_string();
    let service = PkiService::new(PkiConfig::default())?
        .with_trust_anchors(CertificateBundle::new(vec![ca_cert]));

    let parsed = service.parse_certificate_pem(&leaf_pem)?;
    let validated = service.validate_certificate(&parsed, None, Some(eval_time))?;
    println!("Validated subject: {}", validated.certificate().tbs_certificate().subject());
    Ok(())
}
```

## Register the Laravel service provider

Register `PkiServiceProvider` on your `Application` to discover `PkiConfig` from `PKI_*` environment variables and bind `PkiService` as a singleton:

```rust
use laravel::Application;
use laravel_rust_pki::PkiServiceProvider;

fn build_app() -> Application {
    Application::configure()
        .with_providers(|providers| {
            providers.add(PkiServiceProvider::new());
        })
        .create()
}
```

Invalid `PKI_*` settings or an unreadable `PKI_TRUST_ANCHORS_PEM_PATH` file fail fast during application boot.

## Next steps

- Learn how DER bounds and PEM parsing work in [ASN.1 DER and PEM](asn1-and-pem.md).
- Explore extensions, CSRs, attribute certificates, and path validation in [X.509 and path validation](x509-and-path-validation.md).
- See complete recipes in [Cookbook](cookbook.md).
