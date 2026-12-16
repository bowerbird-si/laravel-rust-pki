# Threat model

`laravel-rust-pki` parses, encodes, signs, and validates untrusted ASN.1 DER, PEM, X.501 Distinguished Names, PKCS#10 certification requests, X.509 public key certificates, RFC 5755 attribute certificates, and RFC 5280 certification paths.

## Trust boundaries

| Trusted | Untrusted |
| --- | --- |
| Application-configured trust anchors (`CertificateBundle` / `PathValidationConfig::trust_anchor`), trusted Attribute Authorities (`AcValidationConfig::trusted_attribute_authorities`), signature policy floors, and private signing keys | Peer-supplied certificates, intermediate chains, CSRs, attribute certificates, DER/PEM blobs, DN strings, and extension payloads |
| System clock (or caller-supplied evaluation `UtcDateTime`) | Timestamps (`UTCTime` / `GeneralizedTime`), `SubjectKeyIdentifier` claims, and requested CSR extensions |

Adversaries:

- A remote peer supplying malformed, deeply nested, oversized, or indefinite-length ASN.1 DER/PEM payloads to trigger stack overflow, memory exhaustion, or algorithmic complexity DoS.
- A remote peer supplying forged, self-signed, expired, non-CA intermediate, weak-key, weak-signature, or algorithm-substituted certificate chains or attribute certificates.
- A CSR submitter requesting privileged CA or policy extensions (`basicConstraints`, `keyUsage`, `nameConstraints`, `authorityKeyIdentifier`, etc.) or unknown critical extensions.
- An adversary crafting ambiguous URIs (backslashes, numeric/IP hosts, multiple `@`), wildcard DNS names intersecting excluded subtrees, spoofed `SubjectKeyIdentifier` extensions, or malleable ECDSA signatures.

## Assets

- Integrity of trust decisions: an invalid, expired, unanchored, weak-signed, or name-constraint-violating certificate or attribute certificate must never validate.
- Confidentiality of private key material: private key structs zeroize key octets on drop and never log secret bytes.
- Availability of server workers: parsing untrusted DER, PEM, StringPrep strings, policy trees, name constraints, and path graphs must complete within bounded time and memory.

## Threats and mitigations

| Threat | Mitigation | Where |
| --- | --- | --- |
| ASN.1 DER stack overflow, element flood, length bomb, or BER indefinite-length smuggling | Strict DER decoder rejects indefinite lengths (`0x80`), reserved `0xFF`, non-minimal lengths/tags/integers, non-canonical booleans, and trailing unused bits; enforces `DecodeLimits` (default 16 MiB max input, 64 max nesting depth, 100,000 max elements, 9-octet base-128 cap). | `crates/laravel-rust-pki-core/src/asn1/mod.rs` |
| PEM parser backtracking / ReDoS or unpadded Base64 | Linear-time single-pass scanner (`parse_pem_blocks`) with 16 MiB input cap, strict label matching, and strict 4-char Base64 padding check. | `crates/laravel-rust-pki-core/src/pem.rs` |
| Signature malleability and algorithm substitution (`SignedDER`) | Certificates, CSRs, and Attribute Certificates preserve raw outer DER and raw TBS DER verbatim, reject trailing bytes and non-zero signature unused bits, verify outer `signatureAlgorithm` DER matches inner TBS signature DER byte-for-byte, and enforce canonical DER round-trip & 173-byte cap on `EcSignature`. | `crates/laravel-rust-pki-core/src/x509/certificate.rs`, `crates/laravel-rust-pki-core/src/x509/ac.rs`, `crates/laravel-rust-pki-core/src/crypto/signature.rs` |
| Self-anchored peer chain bypass | `CertificationPath::from_certificate_chain` refuses to validate unless `PathValidationConfig::trust_anchor` is explicitly set. | `crates/laravel-rust-pki-core/src/x509/path.rs` |
| Weak signature algorithms or weak/malicious issuer keys | `check_signature_policy` enforces algorithm allowlists (default excludes MD2/MD4/MD5; hardened excludes SHA-1), always rejects RSA public exponents `< 3` or even, enforces RSA modulus bit floor and EC curve order bit floor (refusing unknown curves when EC floor > 0). | `crates/laravel-rust-pki-core/src/x509/path.rs` |
| CSR privilege escalation (`from_csr`) | `TbsCertificate::from_csr` forbids 9 authority/policy/constraint OIDs (`FORBIDDEN_CSR_EXTENSIONS`), honors an explicit allowlist, drops unknown critical extensions even if allowlisted, and documents that callers must verify CSR signatures first. | `crates/laravel-rust-pki-core/src/x509/certificate.rs` |
| Name constraints bypass (DNS wildcards, URI authority smuggling, missing SAN email, unsupported subtrees) | `NameConstraintsMatcher` checks non-backtracking wildcard label intersection against excluded DNS subtrees, uses a strict RFC 3986 URI authority parser rejecting backslashes/IPv4/IPv6/numeric-last-label hosts, checks subject `emailAddress` when SAN is absent, bounds total comparisons (`65,536`), and fails closed on unsupported tags or non-default `min`/`max`. | `crates/laravel-rust-pki-core/src/x509/path.rs` |
| Path-building or policy-tree algorithmic DoS | `CertificationPathBuilder` caps depth (`10`), candidate paths (`100`), and visited DFS nodes (`1,000`) with SHA-256 cycle detection; `PolicyTree` caps nodes (`5,000`) and steps (`262,144`). | `crates/laravel-rust-pki-core/src/x509/path.rs` |
| StringPrep combining-mark DoS and prohibited characters | `StringPreparer` enforces UAX #15 stream-safe limit (`MAX_COMBINING_MARKS = 30`) before NFKC normalization and rejects private-use/non-character/replacement code points fail-closed. | `crates/laravel-rust-pki-core/src/x501/stringprep.rs` |
| Spoofed `SubjectKeyIdentifier` displacing real intermediate CA | `CertificateBundle::all_by_subject_key_identifier` orders certificates matching the computed SPKI SHA-1 key ID ahead of certificates that only declare the ID in their SKI extension. | `crates/laravel-rust-pki-core/src/x509/certificate.rs` |
| Unauthorized Attribute Authority issuing Attribute Certificates | `AcValidator` checks issuer `KeyUsage` (`digitalSignature` or `nonRepudiation`), rejects CA issuers (`BasicConstraints cA=true`), enforces `trusted_attribute_authorities` when configured, and rejects unrecognized critical AC extensions. | `crates/laravel-rust-pki-core/src/x509/ac.rs` |
| Memory safety and private key leakage | `#![forbid(unsafe_code)]`, denied `unwrap`/`expect` in library code, and `ZeroizeOnDrop` on private key structs. | `crates/laravel-rust-pki-core/src/crypto/keys.rs` |

## Assumptions

- Like upstream `spomky-labs/pki-framework`, `PathValidator` does **not** perform online CRL or OCSP revocation checks; revocation checking is the calling application's responsibility.
- Applications validating Attribute Certificates must supply `AcValidationConfig::trusted_attribute_authorities` to restrict which end-entity certificates are authorized Attribute Authorities (RFC 5755 §5 check 4).
- Cryptographic primitives rely on well-reviewed RustCrypto crates (`rsa`, `p256`, `p384`, `p521`, `k256`, `ecdsa`, `ed25519-dalek`, `ed448-goldilocks-plus`, `sha2`, `sha1`, `md-5`, `aes`, `cbc`, `des`, `rc2`).

## Pre-release verification

Before releasing, run the independent `review-port` audit, the independent security review, all 204 PHP parity conformance tests, all security invariant tests, and the four fuzz targets (`parse_asn1`, `parse_pem`, `parse_dn`, `parse_x509`) over their seed corpora.
