# Security

Trust boundaries, default resource limits, cryptographic choices, and operational responsibilities when handling untrusted ASN.1, PEM, and X.509 inputs with `laravel-rust-pki`.

For vulnerability reporting and supported release lines, see [SECURITY.md](../SECURITY.md). For the full threat analysis, see [design/threat-model.md](../design/threat-model.md).

## What this package enforces

1. **Strict DER and bounded decoding:** `DecodeLimits` bounds input length (`16 MiB`), nesting depth (`64`), and total element count (`100_000`). Base-128 tag and OID sub-identifiers are capped at 9 octets. BER indefinite lengths (`0x80`), non-minimal lengths/tags/integers, non-canonical booleans, trailing unused bits, and duplicate extension OIDs are rejected.
2. **Linear-time PEM parsing:** `Pem` and `PemBundle` scan boundaries in a single linear pass with no backtracking regular expressions and require strict Base64 padding.
3. **Vetted cryptography and memory zeroization:** All hashing, RSA, ECDSA (P-256, P-384, P-521, secp256k1), Ed25519, Ed448, AES, DES/3DES, and RC2 primitives come from audited RustCrypto crates. Private key structs derive `ZeroizeOnDrop`.
4. **Trust-anchor and RFC 5280 enforcement:** Peer-supplied chains (`CertificationPath::from_certificate_chain`) refuse to validate without an explicit `trust_anchor`. `Certificate::from_der` verifies verbatim `TBSCertificate` bytes and outer/inner `AlgorithmIdentifier` DER equality. `PathValidator` enforces validity, RFC 4518 name chaining, `BasicConstraints`, `KeyUsage`, `NameConstraints` (bounded to 65,536 comparisons), `PolicyTree` (bounded to 5,000 nodes / 262,144 steps), and critical extensions.
5. **Safe CSR extension filtering:** `TbsCertificate::from_csr` always strips 9 sensitive CA/path-control OIDs, applies caller allowlists, and drops unknown critical extensions.
6. **Memory safety and fuzzing:** Both workspace crates enforce `#![forbid(unsafe_code)]`, `#![deny(missing_docs)]`, `clippy::unwrap_used = "deny"`, and `clippy::expect_used = "deny"`. Four `libFuzzer` targets (`parse_asn1`, `parse_pem`, `parse_dn`, `parse_x509`) with committed synthetic seed corpora live in `fuzz/`.

## What your application must still do

- Cap HTTP request and upload sizes before buffering untrusted certificates, CSRs, or PEM bundles into memory.
- Keep `PKI_HARDENED_POLICY=true` (the `PkiConfig` default) unless legacy SHA-1 or 1024-bit RSA verification is explicitly required.
- Always supply trusted CA roots from a local store (`PKI_TRUST_ANCHORS_PEM_PATH` or `CertificateBundle`), never from untrusted client payloads.
- Integrate external CRL or OCSP revocation checking if your application must reject revoked certificates before expiry.
- Pass an explicit `trusted_attribute_authorities` bundle on `AcValidationConfig` when validating RFC 5755 attribute certificates.
