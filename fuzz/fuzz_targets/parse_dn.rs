#![no_main]

use laravel_rust_pki_core::x501::Name;
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data)
        && let Ok(name) = Name::from_str_dn(s)
    {
        let _ = name.to_rfc2253_string();
        if let Ok(der) = name.to_der() {
            let _ = laravel_rust_pki_core::asn1::Element::from_der_exact(&der)
                .and_then(|e| Name::from_asn1(&e));
        }
    }
});
