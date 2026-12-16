# Configuration and errors

Reference for `PkiConfig` (`PKI_*` environment variables) and all `PkiError` variants returned by `laravel-rust-pki-core` and `laravel-rust-pki`.

## Environment variables

`PkiServiceProvider` discovers `PkiConfig` from the following environment variables:

| Variable | Type | Default | Description |
| --- | --- | --- | --- |
| `PKI_MAX_NESTING_DEPTH` | `usize` | `64` | Maximum ASN.1 DER nesting depth (must be `>= 1`) |
| `PKI_MAX_ELEMENTS` | `usize` | `100000` | Maximum total ASN.1 elements decoded per parse call (must be `>= 1`) |
| `PKI_MAX_DER_LEN` | `usize` | `16777216` | Maximum DER input byte length (16 MiB, must be `>= 1`) |
| `PKI_MAX_PATH_LENGTH` | `usize` | `3` | Maximum intermediate path length for RFC 5280 validation |
| `PKI_HARDENED_POLICY` | `bool` | `true` | Drop SHA-1 and require RSA >= 2048 bits and EC >= 224 bits by default |
| `PKI_MIN_RSA_KEY_SIZE` | `usize` (optional) | `2048` (hardened) / `1024` (default) | Override minimum RSA modulus size in bits (`0` disables size check; odd `e >= 3` always applies) |
| `PKI_MIN_EC_KEY_SIZE` | `usize` (optional) | `224` (hardened) / `160` (default) | Override minimum EC curve group order in bits (`0` disables check) |
| `PKI_TRUST_ANCHORS_PEM_PATH` | `String` (optional) | unset | Path to a local PEM bundle of trusted CA certificates loaded at boot |

Invalid integers or unreadable trust-anchor files cause application boot to fail immediately with a `ConfigError`.

## Error variants (`PkiError`)

`PkiError` is `#[non_exhaustive]` so new variants can be added without breaking callers:

| Variant | When it is returned |
| --- | --- |
| `PkiError::Asn1Decode` | Malformed DER, indefinite length (`0x80`), non-minimal tag/length/integer, trailing bytes, or structural mismatch |
| `PkiError::Asn1Encode` | Invalid OID, out-of-range field, or encoding constraint failure |
| `PkiError::Asn1Limit` | Input exceeded `max_der_len`, `max_nesting_depth`, `max_elements`, or base-128 length bounds |
| `PkiError::Pem` | Missing PEM boundaries, mismatched header/footer labels, or invalid/unpadded Base64 |
| `PkiError::Crypto` | Unsupported algorithm OID, malformed key/signature, or cipher/signing error |
| `PkiError::X501` | Malformed RFC 2253 Distinguished Name or RFC 4518 StringPrep failure |
| `PkiError::X509` | Malformed certificate, CSR, attribute certificate, duplicate extension OID, or outer/inner algorithm mismatch |
| `PkiError::PathBuilding` | No certification path could be built to any trust anchor, or DFS builder limits were reached |
| `PkiError::PathValidation` | Any RFC 5280 section 6.1 check failed (signature, policy, validity, basic constraints, key usage, name constraints, critical extension) |
| `PkiError::AcValidation` | Any RFC 5755 section 5 attribute certificate check failed |
