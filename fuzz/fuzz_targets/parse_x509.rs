#![no_main]

use laravel_rust_pki_core::x509::{AttributeCertificate, Certificate, CertificationRequest};
use libfuzzer_sys::fuzz_target;

fuzz_target!(|data: &[u8]| {
    let _ = Certificate::from_der(data);
    let _ = CertificationRequest::from_der(data);
    let _ = AttributeCertificate::from_der(data);
});
