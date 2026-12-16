//! Quickstart example: issue synthetic Ed25519 root CA and leaf certificates, encode/decode PEM,
//! validate the RFC 5280 certification path through `PkiService`, and wire `PkiServiceProvider`
//! into a Laravel application.

use laravel::Application;
use laravel_rust_pki::asn1::Asn1Integer;
use laravel_rust_pki::crypto::{AlgorithmIdentifier, OneAsymmetricKey};
use laravel_rust_pki::x501::Name;
use laravel_rust_pki::x509::{
    CertificateBundle, Extension, ExtensionValue, Extensions, GeneralName, GeneralNames, KeyUsageFlags,
    TbsCertificate, Validity, ext_oid,
};
use laravel_rust_pki::{PkiConfig, PkiService, PkiServiceProvider, UtcDateTime};

fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Generate fresh throwaway Ed25519 keys for a synthetic CA and leaf certificate.
    let ca_key = OneAsymmetricKey::generate_ed25519()?;
    let leaf_key = OneAsymmetricKey::generate_ed25519()?;

    let not_before = UtcDateTime::from_ymd_hms(2026, 1, 1, 0, 0, 0)?;
    let not_after = UtcDateTime::from_ymd_hms(2028, 1, 1, 0, 0, 0)?;
    let eval_time = UtcDateTime::from_ymd_hms(2026, 6, 1, 0, 0, 0)?;

    // Self-sign a synthetic root CA for Example Org.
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

    // Issue a synthetic leaf certificate for app.example.test signed by the root CA.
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
            ExtensionValue::SubjectAltName(GeneralNames::new(vec![GeneralName::DnsName(
                "app.example.test".to_owned(),
            )])?),
        ),
    ]))
    .sign_default(&AlgorithmIdentifier::Ed25519, &ca_key)?;

    // Round-trip the leaf certificate through PEM and validate the certification path.
    let leaf_pem = leaf_cert.to_pem()?.to_pem_string();
    let service =
        PkiService::new(PkiConfig::default())?.with_trust_anchors(CertificateBundle::new(vec![ca_cert]));

    let parsed_leaf = service.parse_certificate_pem(&leaf_pem)?;
    let validated = service.validate_certificate(&parsed_leaf, None, Some(eval_time))?;
    println!(
        "Validated subject: {}",
        validated.certificate().tbs_certificate().subject()
    );

    // Register PkiServiceProvider on a Laravel for Rust application.
    let _app = Application::configure()
        .with_providers(|providers| {
            providers.add(PkiServiceProvider::new());
        })
        .create();

    Ok(())
}
