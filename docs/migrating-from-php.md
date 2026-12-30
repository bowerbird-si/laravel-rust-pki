# Migrating from PHP

Class and method mapping from `spomky-labs/pki-framework` 1.7.0 to `laravel-rust-pki`, with before-and-after examples and documented divergences.

## Namespace and type mapping

| PHP (`SpomkyLabs\Pki\*`) | Rust (`laravel_rust_pki::*`) |
| --- | --- |
| `ASN1\Element`, `ASN1\Type\*` | `asn1::Element`, `asn1::DecodeLimits`, `asn1::TaggedElement` |
| `CryptoEncoding\PEM`, `PEMBundle` | `pem::Pem`, `pem::PemBundle` |
| `CryptoTypes\AlgorithmIdentifier\*` | `crypto::AlgorithmIdentifier` |
| `CryptoTypes\Asymmetric\PublicKeyInfo`, `OneAsymmetricKey` | `crypto::PublicKeyInfo`, `crypto::OneAsymmetricKey` |
| `CryptoTypes\Signature\Signature`, `ECSignature` | `crypto::Signature`, `crypto::EcSignature` |
| `CryptoBridge\Crypto` | `crypto::Crypto` trait, `crypto::RustCrypto` |
| `X501\ASN1\Name`, `X501\DN\DNParser`, `X501\MatchingRule\*` | `x501::Name`, `x501::dn_parser`, `x501::stringprep` |
| `X509\Certificate\Certificate`, `TBSCertificate`, `CertificateBundle`, `CertificateChain` | `x509::Certificate`, `x509::TbsCertificate`, `x509::CertificateBundle`, `x509::CertificateChain` |
| `X509\Certificate\Extension\*` | `x509::Extension`, `x509::ExtensionValue`, `x509::Extensions` |
| `X509\CertificationRequest\CertificationRequest` | `x509::CertificationRequest`, `x509::CertificationRequestInfo` |
| `X509\AttributeCertificate\AttributeCertificate`, `ACValidator` | `x509::AttributeCertificate`, `x509::AcValidator`, `x509::AcValidationConfig` |
| `X509\CertificationPath\CertificationPath`, `PathValidator`, `PathValidationConfig` | `x509::CertificationPath`, `x509::PathValidator`, `x509::PathValidationConfig` |

## Before and after

PHP (`spomky-labs/pki-framework`):

```php
use SpomkyLabs\Pki\CryptoEncoding\PEM;
use SpomkyLabs\Pki\X509\Certificate\Certificate;
use SpomkyLabs\Pki\X509\Certificate\CertificateBundle;
use SpomkyLabs\Pki\X509\CertificationPath\CertificationPath;
use SpomkyLabs\Pki\X509\CertificationPath\PathValidation\PathValidationConfig;

$ca = Certificate::fromPEM(PEM::fromString($caPem));
$leaf = Certificate::fromPEM(PEM::fromString($leafPem));
$path = CertificationPath::toTarget($leaf, CertificateBundle::create($ca));
$config = PathValidationConfig::defaultConfig()
    ->withDateTime(new DateTimeImmutable('2026-06-01T00:00:00Z'));
$result = $path->validate($config);
```

Rust (`laravel-rust-pki`):

```rust
use laravel_rust_pki::x509::{Certificate, CertificateBundle, CertificationPath, PathValidationConfig};
use laravel_rust_pki::UtcDateTime;

fn validate(ca_pem: &str, leaf_pem: &str) -> Result<(), Box<dyn std::error::Error>> {
    let ca = Certificate::from_pem_str(ca_pem)?;
    let leaf = Certificate::from_pem_str(leaf_pem)?;
    let path = CertificationPath::to_target(&leaf, &CertificateBundle::new(vec![ca]), None)?;
    let config = PathValidationConfig::default_config()
        .with_date_time(UtcDateTime::from_ymd_hms(2026, 6, 1, 0, 0, 0)?);
    let _result = path.validate_default(&config)?;
    Ok(())
}
```

## Differences from PHP

Unlike PHP's null allowlist, `TbsCertificate::from_csr(&csr, None)` copies no requested extensions. Use `Some(&[ext_oid::SUBJECT_ALT_NAME])` to allow a subject alternative name.

1. **Indefinite-length BER (`asn1.indefinite_length`):** PHP's `Element::fromDER()` accepts BER indefinite-length encodings (`0x80` followed by `EOC`). `laravel-rust-pki` rejects indefinite-length encodings across all DER decoders with `PkiError::Asn1Decode` to match strict X.690 DER.
2. **Arbitrary-precision integers (`brick/math` replaced):** PHP depends on `brick/math` for `BigInteger` and `BigDecimal`. Rust uses `num-bigint` behind `asn1::Asn1Integer` with no PHP dependency.
3. **Hardened default in `PkiConfig`:** Core `PathValidationConfig::default_config()` matches PHP's defaults (`SHA-1` allowed, RSA >= 1024 bits, EC >= 160 bits) for parity, while `PkiConfig` (used by `PkiServiceProvider`) sets `hardened_policy = true` by default (dropping SHA-1, requiring RSA >= 2048 bits and EC >= 224 bits). Set `PKI_HARDENED_POLICY=false` if you need legacy compatibility.
4. **No CRL parsing in upstream 1.7.0:** Upstream `spomky-labs/pki-framework` 1.7.0 only defines `PEM::TYPE_CRL` and the `CrlDistributionPoints` / `FreshestCrl` certificate extensions; it does not parse or verify CRL files. `laravel-rust-pki` matches that scope.

## Version scope

The alpha targets PHP 1.7.0. The fixture set includes the public key identifiers derived from Ed25519 and Ed448 private keys.

Attribute certificate values use the general X.501 attribute and ASN.1 APIs. There are no separate PHP-style classes for role, group or service authentication values.

See [PHP 1.7 compatibility](php-1-7.md) for the encrypted key, ML-DSA and RSA-PSS differences and the new validation options.
