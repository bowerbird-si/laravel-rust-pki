#![no_main]

use laravel_rust_pki_core::asn1::{DecodeLimits, Element};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let limits = DecodeLimits::default()
        .with_max_der_len(64 * 1024)
        .with_max_elements(4_096);
    if let Ok(el) = Element::from_der_exact_with_limits(data, limits) {
        let encoded = el.to_der();
        let _ = Element::from_der_exact_with_limits(&encoded, limits);
    }
});
