# ASN.1 DER and PEM

Encode and decode X.690 ASN.1 Distinguished Encoding Rules (DER) values and PEM bundles with bounded nesting depth, element counts, and input length.

## Encoding and decoding DER elements

Every universal ASN.1 type maps to a variant of `asn1::Element`: `Boolean`, `Integer`, `BitString`, `OctetString`, `Null`, `ObjectIdentifier`, `RelativeOid`, `Real`, `Enumerated`, `Sequence`, `Set`, `UtcTime`, `GeneralizedTime`, `String { tag, value }` (with constructors such as `Element::utf8_string`, `Element::printable_string`, and `Element::ia5_string`), and context/application/private `Tagged` elements.

```rust
use laravel_rust_pki::asn1::{Asn1Integer, DecodeLimits, Element, ObjectIdentifier};

fn round_trip_sequence() -> Result<(), Box<dyn std::error::Error>> {
    let seq = Element::Sequence(vec![
        Element::ObjectIdentifier(ObjectIdentifier::new("1.2.840.113549.1.1.11")?),
        Element::Integer(Asn1Integer::from_i64(2048)),
        Element::utf8_string("app.example.test"),
    ]);

    let der = seq.to_der();
    let decoded = Element::from_der_exact_with_limits(&der, DecodeLimits::default())?;
    assert_eq!(decoded.to_der(), der);
    Ok(())
}
```

Use `Element::from_der_exact` (or `from_der_exact_with_limits`) when decoding untrusted input so trailing bytes after the root element are rejected.

## Strict DER rules and `DecodeLimits`

`DecodeLimits` enforces three resource bounds during decoding:

| Field | Default | Purpose |
| --- | --- | --- |
| `max_nesting_depth` | `64` | Caps recursion depth of constructed elements |
| `max_elements` | `100_000` | Caps total ASN.1 elements decoded in one call |
| `max_der_len` | `16 MiB` | Caps input buffer size in bytes |

In addition, the DER decoder always rejects:

- BER indefinite-length encodings (`0x80` length byte) and unexpected `EOC` elements
- Non-minimal length encodings (such as `0x81 0x05` for length 5) and reserved length byte `0xFF`
- Non-minimal long-form tag numbers and base-128 tag or OID sub-identifiers exceeding 9 octets
- Non-canonical `BOOLEAN` values outside `0x00` and `0xFF`
- Non-minimal two's-complement `INTEGER` encodings and non-zero unused trailing bits in `BIT STRING`

## Explicit and implicit tagged elements

`TaggedElement` supports both explicit and implicit tagging across `Universal`, `Application`, `ContextSpecific`, and `Private` classes:

- Call `TaggedElement::explicit_context(tag, &inner)` or `TaggedElement::implicit_context(tag, &inner)` to construct tagged elements.
- On a decoded `TaggedElement`, call `as_explicit()` (or `as_explicit_with_limits(...)`) to unwrap an explicit tag, or `as_implicit(target_tag)` to reinterpret an implicit tag.
- Use `assert_unique_tagged_elements` and `assert_tagged_fields` to reject duplicate or out-of-order tagged fields in `SEQUENCE` structures.

## Parsing and encoding PEM

`pem::Pem` and `pem::PemBundle` parse single PEM blocks and multi-block PEM bundles (such as certificate chains) in linear time without backtracking regular expressions. Base64 payloads must have valid characters and strict padding; header and footer labels must match.

```rust
use laravel_rust_pki::pem::{Pem, PemBundle, pem_type};

fn parse_pem_example() -> Result<(), Box<dyn std::error::Error>> {
    let pem = Pem::new(pem_type::PUBLIC_KEY, vec![0x30, 0x00]);
    let text = pem.to_pem_string();

    let decoded = Pem::from_str_pem(&text)?;
    assert_eq!(decoded.pem_type(), pem_type::PUBLIC_KEY);
    assert_eq!(decoded.data(), &[0x30, 0x00]);

    let bundle = PemBundle::from_str_pem(&format!("{text}\n{text}"))?;
    assert_eq!(bundle.len(), 2);
    Ok(())
}
```
