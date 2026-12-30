# laravel-rust-pki

Rust port of `spomky-labs/pki-framework` 1.7.0: ASN.1 DER, PEM, keys, X.501 names, X.509 certificates, CSRs, attribute certificates, and RFC 5280 path validation.

`laravel-rust-pki` ships a framework-free core crate (`laravel-rust-pki-core`) and a Laravel for Rust `0.7` adapter (`laravel-rust-pki`) with typed `PKI_*` configuration and a container-bound `PkiService`.

| If you want to... | Read |
| --- | --- |
| Import encrypted keys, verify RSA-PSS or match hosts | [PHP 1.7 compatibility](php-1-7.md) |
| Install the crate, validate your first certificate chain, and register `PkiServiceProvider` | [Getting started](getting-started.md) |
| Encode and decode strict ASN.1 DER elements and PEM bundles with resource limits | [ASN.1 DER and PEM](asn1-and-pem.md) |
| Issue and parse X.509 certificates, CSRs, attribute certificates, and run RFC 5280 path validation | [X.509 and path validation](x509-and-path-validation.md) |
| Copy complete task-oriented code examples | [Cookbook](cookbook.md) |
| Look up `PKI_*` environment variables and `PkiError` variants | [Configuration and errors](configuration.md) |
| Port code from PHP `spomky-labs/pki-framework` and review differences | [Migrating from PHP](migrating-from-php.md) |
| Diagnose decoding, signature policy, and path validation failures | [Troubleshooting](troubleshooting.md) |
| Review trust boundaries, decode limits, and fuzz targets | [Security](security.md) |

Community package, not affiliated with Laravel.
