#![no_main]

use laravel_rust_pki_core::pem::{Pem, PemBundle};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    if let Ok(s) = std::str::from_utf8(data) {
        if let Ok(pem) = Pem::from_str_pem(s) {
            let reencoded = pem.to_pem_string();
            let _ = Pem::from_str_pem(&reencoded);
        }
        if let Ok(bundle) = PemBundle::from_str_pem(s) {
            let reencoded = bundle.to_pem_string();
            let _ = PemBundle::from_str_pem(&reencoded);
        }
    }
});
