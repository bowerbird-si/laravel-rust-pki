# Troubleshooting

Common ASN.1, PEM, key, and X.509 validation errors, their causes, and how to fix them.

## `ASN.1 decode error: indefinite length is not allowed in DER`

- **Cause:** The input uses BER indefinite-length encoding (`0x80` + `00 00` EOC).
- **Fix:** Re-encode the input as canonical DER before parsing. `laravel-rust-pki` enforces strict DER for untrusted input safety.

## `ASN.1 limit exceeded: ...`

- **Cause:** The input exceeded `DecodeLimits::max_der_len` (default 16 MiB), `max_nesting_depth` (default 64), `max_elements` (default 100,000), or the 9-octet base-128 tag/OID limit.
- **Fix:** For trusted large structures (such as large CA bundles), raise the specific limit via `DecodeLimits` or `PKI_MAX_*` environment variables. Keep tight bounds for untrusted inputs.

## `path validation error: peer-supplied certificate chain requires an explicit trust anchor`

- **Cause:** The path was built with `CertificationPath::from_certificate_chain(&chain)`, and `PathValidationConfig::trust_anchor` was left `None`.
- **Fix:** Pass a root CA from your own trusted store via `config.with_trust_anchor(trusted_ca)`, or build the path with `CertificationPath::to_target(&leaf, &trust_anchors, Some(&intermediates))`.

## `path validation error: signature algorithm ... is not allowed by policy` or weak key size error

- **Cause:** The certificate uses SHA-1, an RSA modulus smaller than `minimum_rsa_key_size` (2048 under `hardened()` / `PkiConfig` default), an even RSA exponent, or an EC curve smaller than `minimum_ec_key_size` (224 under `hardened()`).
- **Fix:** Re-issue the certificate with SHA-256/SHA-384/SHA-512, Ed25519/Ed448, RSA >= 2048 bits, or EC P-256/P-384/P-521. Only lower `PKI_HARDENED_POLICY=false` or `PathValidationConfig::default_config()` when validating legacy chains you explicitly accept.

## `X.509 error: Certificate outer signatureAlgorithm does not match TBSCertificate signature DER`

- **Cause:** The outer `Certificate.signatureAlgorithm` DER bytes differ from `TBSCertificate.signature` (for example, missing or extra `NULL` parameters).
- **Fix:** Re-issue the certificate with a standards-compliant encoder that writes identical `AlgorithmIdentifier` DER in both positions.

## `attribute certificate validation error: ...`

- **Cause:** Either the holder path or issuer (AA) path failed validation, the AA certificate has `BasicConstraints cA = true` or lacks `digitalSignature`/`nonRepudiation` key usage, the AA is not in `trusted_attribute_authorities`, or `TargetInformation` does not match any configured target.
- **Fix:** Verify that the AA certificate is a non-CA end-entity certificate signed by a trusted CA, set `trusted_attribute_authorities` if enforcing an AA allowlist, and supply matching `targets` when the AC carries `TargetInformation`.

## FAQ

**Why does `laravel-rust-pki` not check CRLs or OCSP automatically?**
Upstream `spomky-labs/pki-framework` 1.6.4 does not ship CRL parsing or OCSP clients; it only parses the `CrlDistributionPoints` and `FreshestCrl` extensions. Read those extensions from the validated certificates and integrate your own revocation source when your threat model requires revocation checking.

**Does `laravel-rust-pki` accept real-world certificates with non-canonical DER inside `TBSCertificate`?**
`Certificate::from_der` preserves the verbatim `TBSCertificate` DER slice (`raw_tbs_der`) for signature verification so re-encoding never invalidates an existing signature, while still enforcing strict DER framing (no indefinite lengths, no non-minimal tags or lengths).
