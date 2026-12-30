# X.509 and path validation

Parse and issue X.509 v3 certificates, handle extensions and PKCS#10 CSRs, validate RFC 5755 attribute certificates, and verify certification paths under RFC 5280.

## Certificates and verbatim DER preservation

`Certificate::from_der` and `Certificate::from_pem_str` parse X.509 certificates while retaining the original `TBSCertificate` DER bytes (`raw_tbs_der`) for signature verification. The decoder verifies that the outer `Certificate.signatureAlgorithm` DER matches `TBSCertificate.signature` byte-for-byte before accepting the certificate.

`CertificateBundle` holds a collection of certificates (for trust anchors or intermediates). When indexing by Subject Key Identifier (`all_by_subject_key_identifier`), computed SPKI SHA-1 identifiers are checked alongside extension SKIs so a spoofed SKI extension cannot shadow a real CA key.

## Supported extensions

`x509::ExtensionValue` decodes and encodes 20 standard RFC 5280 and RFC 5755 extensions, plus `ExtensionValue::Unknown` for unrecognized OIDs:

- `BasicConstraints`, `KeyUsage`, `ExtendedKeyUsage`
- `SubjectKeyIdentifier`, `AuthorityKeyIdentifier`
- `SubjectAltName`, `IssuerAltName` (all 9 `GeneralName` choices)
- `NameConstraints` (DNS, RFC822, directory name, URI, IPv4/IPv6 CIDR subtrees)
- `CertificatePolicies`, `PolicyMappings`, `PolicyConstraints`, `InhibitAnyPolicy`
- `AuthorityInfoAccess`, `CrlDistributionPoints`, `FreshestCrl`, `IssuingDistributionPoint`
- `AccessDescription`, `TargetInformation`, `NoRevAvail`, `AuditIdentity`

Duplicate extension OIDs in a single `Extensions` sequence are rejected during decoding.

## PKCS#10 CSRs and `TbsCertificate::from_csr`

`CertificationRequest` encodes, signs, parses, and verifies PKCS#10 CSRs (including `extensionRequest` attributes).

When building a certificate from a CSR with `TbsCertificate::from_csr(&csr, allowed_extension_oids)`:

1. The issuer controls `basicConstraints`, `keyUsage`, `extKeyUsage`, `certificatePolicies`, `nameConstraints`, `policyMappings`, `policyConstraints`, `inhibitAnyPolicy`, `authorityKeyIdentifier`, `subjectKeyIdentifier`, `cRLDistributionPoints` and `authorityInfoAccess`. Listing any of these in the copy allowlist returns an error. Set their values explicitly on the certificate instead.
2. Only extensions named in the allowlist are copied. Both `None` and `Some(&[])` copy no requested extensions.
3. Unrecognized critical extensions from the CSR are always dropped.

## RFC 5280 certification-path validation

`CertificationPathBuilder` finds candidate chains from a `CertificateBundle` of trust anchors to a target certificate with bounded DFS (`MAX_BUILDER_PATH_LENGTH = 10`, `MAX_BUILDER_PATHS = 100`, `MAX_BUILDER_VISITED_NODES = 1000`).

`PathValidator` enforces RFC 5280 section 6.1 checks:

- Explicit trust-anchor safety: paths created from peer-supplied chains via `CertificationPath::from_certificate_chain` refuse to validate unless `PathValidationConfig::trust_anchor` is explicitly set.
- Validity window checks at `config.date_time` (UTC)
- Name chaining with RFC 4518 StringPrep (`Name::rfc5280_equals`)
- Cryptographic signature verification over original `TBSCertificate` DER bytes
- Signature algorithm allowlist and key-strength enforcement (`PathValidationConfig::hardened()` drops SHA-1 and requires RSA >= 2048 bits and EC >= 224 bits; odd RSA exponent `e >= 3` is always checked)
- `BasicConstraints` (`cA` flag and `pathLenConstraint`) and `KeyUsage` (`keyCertSign` on CAs)
- `NameConstraints` permitted and excluded subtrees (DNS, email with CN fallback, directory name, strict URI host extraction, IPv4/IPv6 CIDR)
- Certificate policy tree evaluation (`CertificatePolicies`, `PolicyMappings`, `PolicyConstraints`, `InhibitAnyPolicy`) with bounded node and step counts
- Rejection of unrecognized critical extensions unless explicitly listed in `additional_critical_extensions`

Note on revocation: upstream `spomky-labs/pki-framework` 1.7.0 does not include CRL parsing or OCSP checking. `laravel-rust-pki` parses `CrlDistributionPoints` and `FreshestCrl` extensions so your application can integrate external revocation checks when required.

## RFC 5755 attribute certificates

`AttributeCertificate` encodes, signs, parses, and verifies RFC 5755 v2 attribute certificates (`Holder`, `V2Form` issuer, `AttCertValidityPeriod`, attributes, and extensions).

`AcValidator::validate_default(&ac, &config)` validates:

1. Holder certification path and holder identity binding (`baseCertificateID` or `entityName`, with both checked when present). Optional `objectDigestInfo` checking supplements these identifiers. A digest alone is insufficient.
2. Issuer (Attribute Authority) certification path, issuer identity binding, signature policy, and AC signature
3. AA profile rules: `BasicConstraints` must not have `cA = true`, `KeyUsage` (if present) must include `digitalSignature` or `nonRepudiation`, and if `trusted_attribute_authorities` is configured the issuer must be in that bundle
4. Attribute certificate validity period, `TargetInformation` targeting, and critical extension checks
