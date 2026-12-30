//! X.509 certificates, extensions, GeneralNames, CSRs (PKCS#10), attribute certificates
//! (RFC 5755), and certification path validation (RFC 5280).
//!
//! PHP equivalent: `SpomkyLabs\Pki\X509\*`.

pub mod ac;
pub mod certificate;
pub mod csr;
pub mod extension;
pub mod general_name;
pub mod host;
pub use host::HostNameMatcher;
pub mod path;

pub use ac::{
    AcValidationConfig, AcValidator, AttCertValidityPeriod, AttributeCertificate, AttributeCertificateInfo,
    Holder, IssuerSerial, ObjectDigestInfo, V2Form, ac_attr_oid,
};
pub use certificate::{
    Certificate, CertificateBundle, CertificateChain, DEFAULT_RANDOM_SERIAL_SIZE, FORBIDDEN_CSR_EXTENSIONS,
    TbsCertificate, Validity, X509Time,
};
pub use csr::{CertificationRequest, CertificationRequestInfo, OID_EXTENSION_REQUEST};
pub use extension::{
    AccessDescription, DisplayText, DistributionPoint, DistributionPointName, Extension, ExtensionValue,
    Extensions, GeneralSubtree, KeyUsageFlags, MAX_SERIAL_NUMBER_OCTETS, NoticeReference, PolicyInformation,
    PolicyMapping, PolicyQualifier, Target, ext_oid,
};
pub use general_name::{GeneralName, GeneralNames, MAX_DNS_NAME_LENGTH, gn_tag};
pub use path::{
    CertificationPath, CertificationPathBuilder, DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS,
    DEFAULT_MINIMUM_EC_KEY_SIZE, DEFAULT_MINIMUM_RSA_KEY_SIZE, HARDENED_ALLOWED_SIGNATURE_ALGORITHMS,
    HARDENED_MINIMUM_EC_KEY_SIZE, HARDENED_MINIMUM_RSA_KEY_SIZE, MAX_BUILDER_PATH_LENGTH, MAX_BUILDER_PATHS,
    MAX_BUILDER_VISITED_NODES, MAX_NAME_CONSTRAINT_COMPARISONS, MAX_POLICY_TREE_NODES, MAX_POLICY_TREE_STEPS,
    PathValidationConfig, PathValidationResult, PathValidator, check_signature_policy, key_refusal,
};
