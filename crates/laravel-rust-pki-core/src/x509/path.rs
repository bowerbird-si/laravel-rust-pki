//! RFC 5280 certification path building, signature policy, name constraints, policy tree, and
//! path validation (`X509\CertificationPath\*` in PHP).

use std::collections::{HashMap, HashSet};

use sha2::{Digest, Sha256};

use crate::crypto::algorithm::{ec_curve_order_bits, oid as alg_oid};
use crate::crypto::{AlgorithmIdentifier, Crypto, PublicKey, PublicKeyInfo, RustCrypto};
use crate::error::{PkiError, Result};
use crate::time::UtcDateTime;
use crate::x501::attr_oid;
use crate::x509::certificate::{Certificate, CertificateBundle, CertificateChain, TbsCertificate};
use crate::x509::extension::{
    ExtensionValue, GeneralSubtree, KeyUsageFlags, PolicyInformation, PolicyMapping, ext_oid,
};
use crate::x509::general_name::{GeneralName, MAX_DNS_NAME_LENGTH};

/// Maximum path length explored by [`CertificationPathBuilder`] (`MAX_PATH_LENGTH = 10`).
pub const MAX_BUILDER_PATH_LENGTH: usize = 10;
/// Maximum candidate paths returned by [`CertificationPathBuilder`] (`MAX_PATHS = 100`).
pub const MAX_BUILDER_PATHS: usize = 100;
/// Maximum DFS nodes visited by [`CertificationPathBuilder`] (`MAX_VISITED_NODES = 1000`).
pub const MAX_BUILDER_VISITED_NODES: usize = 1000;
/// Maximum name constraint comparisons per validation call (`MAX_NAME_CONSTRAINT_COMPARISONS = 65536`).
pub const MAX_NAME_CONSTRAINT_COMPARISONS: usize = 65_536;
/// Maximum nodes in a `PolicyTree` (`PolicyTree::MAX_NODES = 5000`).
pub const MAX_POLICY_TREE_NODES: usize = 5_000;
/// Maximum operations in a `PolicyTree` (`PolicyTree::MAX_STEPS = 262144`).
pub const MAX_POLICY_TREE_STEPS: usize = 262_144;

/// Default minimum RSA modulus bits (`PathValidationConfig::DEFAULT_MINIMUM_RSA_KEY_SIZE`).
pub const DEFAULT_MINIMUM_RSA_KEY_SIZE: usize = 1024;
/// Hardened minimum RSA modulus bits (`PathValidationConfig::HARDENED_MINIMUM_RSA_KEY_SIZE`).
pub const HARDENED_MINIMUM_RSA_KEY_SIZE: usize = 2048;
/// Default minimum EC group order bits (`PathValidationConfig::DEFAULT_MINIMUM_EC_KEY_SIZE`).
pub const DEFAULT_MINIMUM_EC_KEY_SIZE: usize = 160;
/// Hardened minimum EC group order bits (`PathValidationConfig::HARDENED_MINIMUM_EC_KEY_SIZE`).
pub const HARDENED_MINIMUM_EC_KEY_SIZE: usize = 224;

/// Default allowed signature algorithm OIDs (16 OIDs including RSA-PSS and ML-DSA).
pub const DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS: &[&str] = &[
    alg_oid::SHA1_WITH_RSA,
    alg_oid::SHA224_WITH_RSA,
    alg_oid::SHA256_WITH_RSA,
    alg_oid::SHA384_WITH_RSA,
    alg_oid::SHA512_WITH_RSA,
    alg_oid::ECDSA_WITH_SHA1,
    alg_oid::ECDSA_WITH_SHA224,
    alg_oid::ECDSA_WITH_SHA256,
    alg_oid::ECDSA_WITH_SHA384,
    alg_oid::ECDSA_WITH_SHA512,
    alg_oid::ED25519,
    alg_oid::ED448,
    alg_oid::RSASSA_PSS_ENCRYPTION,
    crate::crypto::mldsa::ML_DSA_44,
    crate::crypto::mldsa::ML_DSA_65,
    crate::crypto::mldsa::ML_DSA_87,
];

/// Hardened allowed signature algorithm OIDs (14 OIDs: drops SHA-1).
pub const HARDENED_ALLOWED_SIGNATURE_ALGORITHMS: &[&str] = &[
    alg_oid::SHA224_WITH_RSA,
    alg_oid::SHA256_WITH_RSA,
    alg_oid::SHA384_WITH_RSA,
    alg_oid::SHA512_WITH_RSA,
    alg_oid::ECDSA_WITH_SHA224,
    alg_oid::ECDSA_WITH_SHA256,
    alg_oid::ECDSA_WITH_SHA384,
    alg_oid::ECDSA_WITH_SHA512,
    alg_oid::ED25519,
    alg_oid::ED448,
    alg_oid::RSASSA_PSS_ENCRYPTION,
    crate::crypto::mldsa::ML_DSA_44,
    crate::crypto::mldsa::ML_DSA_65,
    crate::crypto::mldsa::ML_DSA_87,
];

/// Critical extensions processed by [`PathValidator`] (RFC 5280 §6.1.4(o) / §6.1.5(f)).
const PROCESSED_CRITICAL_EXTENSIONS: &[&str] = &[
    ext_oid::BASIC_CONSTRAINTS,
    ext_oid::KEY_USAGE,
    ext_oid::CERTIFICATE_POLICIES,
    ext_oid::POLICY_MAPPINGS,
    ext_oid::POLICY_CONSTRAINTS,
    ext_oid::INHIBIT_ANY_POLICY,
    ext_oid::NAME_CONSTRAINTS,
    ext_oid::SUBJECT_ALT_NAME,
];

/// Ordered certification path from trust anchor (index 0) to end-entity (last)
/// (`X509\CertificationPath\CertificationPath` in PHP).
#[derive(Debug, Clone)]
pub struct CertificationPath {
    certificates: Vec<Certificate>,
    from_peer_supplied_chain: bool,
    anchored_in_trust_list: bool,
}

impl CertificationPath {
    /// Creates a certification path ordered trust-anchor-first (`CertificationPath::create`).
    #[must_use]
    pub const fn new(certificates: Vec<Certificate>) -> Self {
        Self {
            certificates,
            from_peer_supplied_chain: false,
            anchored_in_trust_list: false,
        }
    }

    /// Creates a certification path known to be rooted in caller-supplied trust anchors.
    #[must_use]
    pub const fn from_trust_list(certificates: Vec<Certificate>) -> Self {
        Self {
            certificates,
            from_peer_supplied_chain: false,
            anchored_in_trust_list: true,
        }
    }

    /// Creates a certification path by reversing a peer-supplied [`CertificateChain`]
    /// (`CertificationPath::fromCertificateChain`). Refuses to validate without an explicit
    /// `trust_anchor` on [`PathValidationConfig`].
    #[must_use]
    pub fn from_certificate_chain(chain: &CertificateChain) -> Self {
        let mut certs = chain.certificates().to_vec();
        certs.reverse();
        Self {
            certificates: certs,
            from_peer_supplied_chain: true,
            anchored_in_trust_list: false,
        }
    }

    /// Builds the shortest path from `trust_anchors` to `target` using optional `intermediates`
    /// (`CertificationPath::toTarget`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathBuilding`] if no path can be found.
    pub fn to_target(
        target: &Certificate,
        trust_anchors: &CertificateBundle,
        intermediates: Option<&CertificateBundle>,
    ) -> Result<Self> {
        CertificationPathBuilder::new(trust_anchors.clone()).shortest_path_to_target(target, intermediates)
    }

    /// Returns the certificates in trust-anchor-first order.
    #[must_use]
    pub fn certificates(&self) -> &[Certificate] {
        &self.certificates
    }

    /// Returns the trust anchor certificate (index 0), if non-empty.
    #[must_use]
    pub fn trust_anchor_certificate(&self) -> Option<&Certificate> {
        self.certificates.first()
    }

    /// Returns the end-entity certificate (last), if non-empty.
    #[must_use]
    pub fn end_entity_certificate(&self) -> Option<&Certificate> {
        self.certificates.last()
    }

    /// Converts to a leaf-first [`CertificateChain`].
    #[must_use]
    pub fn to_certificate_chain(&self) -> CertificateChain {
        let mut certs = self.certificates.clone();
        certs.reverse();
        CertificateChain::new(certs)
    }

    /// Validates this certification path against `config` using `crypto` (`CertificationPath::validate`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathValidation`] if the path is empty, lacks an explicit trust anchor
    /// when created from a peer-supplied chain, or fails any RFC 5280 check.
    pub fn validate(
        &self,
        config: &PathValidationConfig,
        crypto: &dyn Crypto,
    ) -> Result<PathValidationResult> {
        self.validate_with_budget(config, crypto, &mut ValidationBudget::default())
    }
    fn validate_with_budget(
        &self,
        config: &PathValidationConfig,
        crypto: &dyn Crypto,
        budget: &mut ValidationBudget,
    ) -> Result<PathValidationResult> {
        if self.certificates.is_empty() {
            return Err(PkiError::PathValidation("certification path is empty".into()));
        }
        let anchor = match &config.trust_anchor {
            Some(ta) => ta,
            None if self.from_peer_supplied_chain => {
                return Err(PkiError::PathValidation(
                    "peer-supplied certificate chain requires an explicit trust anchor".into(),
                ));
            }
            None => &self.certificates[0],
        };
        let _ = self.anchored_in_trust_list;
        PathValidator::validate_with_budget(&self.certificates, anchor, config, crypto, budget)
    }

    /// Validates this certification path using the default [`RustCrypto`] backend.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathValidation`] on failure.
    pub fn validate_default(&self, config: &PathValidationConfig) -> Result<PathValidationResult> {
        self.validate(config, &RustCrypto::new())
    }
}

/// Certification path builder (`X509\CertificationPath\PathBuilding\CertificationPathBuilder`).
#[derive(Debug, Clone)]
pub struct CertificationPathBuilder {
    trust_list: CertificateBundle,
}

impl CertificationPathBuilder {
    /// Creates a builder with a trusted anchor bundle.
    #[must_use]
    pub const fn new(trust_list: CertificateBundle) -> Self {
        Self { trust_list }
    }

    /// Finds all certification paths from `trust_list` to `target` using optional `intermediates`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathBuilding`] if visited-node/path limits are exceeded or DN comparison
    /// fails.
    pub fn all_paths_to_target(
        &self,
        target: &Certificate,
        intermediates: Option<&CertificateBundle>,
    ) -> Result<Vec<CertificationPath>> {
        let mut visited_nodes = 0usize;
        let mut path_visited = HashSet::new();
        let anchors = IssuerIndex::new(Some(&self.trust_list));
        let candidates = IssuerIndex::new(intermediates);
        let raw_paths = Self::resolve_paths(
            &IndexedCert::new(target)?,
            &anchors,
            &candidates,
            &mut path_visited,
            &mut visited_nodes,
        )?;
        Ok(raw_paths
            .into_iter()
            .map(CertificationPath::from_trust_list)
            .collect())
    }

    /// Tries paths in increasing length order with one evaluation time and work budget.
    ///
    /// # Errors
    ///
    /// Returns a building error or the first validation error when no path succeeds.
    pub fn validate_to_target(
        &self,
        target: &Certificate,
        intermediates: Option<&CertificateBundle>,
        config: &PathValidationConfig,
        crypto: &dyn Crypto,
    ) -> Result<PathValidationResult> {
        let mut paths = self.all_paths_to_target(target, intermediates)?;
        paths.sort_by_key(|p| p.certificates().len());
        let mut config = config.clone();
        config.date_time.get_or_insert_with(UtcDateTime::now);
        let mut budget = ValidationBudget::default();
        let mut first = None;
        for path in paths {
            match path.validate_with_budget(&config, crypto, &mut budget) {
                Ok(result) => return Ok(result),
                Err(err) => {
                    first.get_or_insert(err);
                }
            }
            if budget.exhausted() {
                break;
            }
        }
        Err(first.unwrap_or_else(|| {
            PkiError::PathBuilding("no certification path could be built to any trust anchor".into())
        }))
    }

    /// Finds the shortest certification path to `target` (`shortestPathToTarget`).
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathBuilding`] if no path to any trust anchor exists.
    pub fn shortest_path_to_target(
        &self,
        target: &Certificate,
        intermediates: Option<&CertificateBundle>,
    ) -> Result<CertificationPath> {
        let mut paths = self.all_paths_to_target(target, intermediates)?;
        if paths.is_empty() {
            return Err(PkiError::PathBuilding(
                "no certification path could be built to any trust anchor".into(),
            ));
        }
        paths.sort_by_key(|p| p.certificates().len());
        Ok(paths.swap_remove(0))
    }

    fn resolve_paths(
        current: &IndexedCert<'_>,
        anchors: &IssuerIndex<'_>,
        candidates: &IssuerIndex<'_>,
        visited: &mut HashSet<[u8; 32]>,
        visited_nodes: &mut usize,
    ) -> Result<Vec<Vec<Certificate>>> {
        *visited_nodes += 1;
        if *visited_nodes > MAX_BUILDER_VISITED_NODES {
            return Err(PkiError::PathBuilding(format!(
                "path builder exceeded maximum visited nodes ({MAX_BUILDER_VISITED_NODES})"
            )));
        }

        let mut paths: Vec<Vec<Certificate>> = Vec::new();
        let target = current.cert;
        let trust_issuers = anchors.find(current);
        for issuer in trust_issuers {
            if current.hash == issuer.hash {
                paths.push(vec![target.clone()]);
            } else {
                paths.push(vec![issuer.cert.clone(), target.clone()]);
            }
            if paths.len() > MAX_BUILDER_PATHS {
                return Err(PkiError::PathBuilding(format!(
                    "path builder exceeded maximum paths ({MAX_BUILDER_PATHS})"
                )));
            }
        }

        {
            let target_hash = current.hash;
            visited.insert(target_hash);
            if visited.len() < MAX_BUILDER_PATH_LENGTH {
                for issuer in candidates.find(current) {
                    if issuer.self_issued || visited.contains(&issuer.hash) {
                        continue;
                    }
                    let subpaths = Self::resolve_paths(issuer, anchors, candidates, visited, visited_nodes)?;
                    for mut sp in subpaths {
                        sp.push(target.clone());
                        paths.push(sp);
                        if paths.len() > MAX_BUILDER_PATHS {
                            visited.remove(&target_hash);
                            return Err(PkiError::PathBuilding(format!(
                                "path builder exceeded maximum paths ({MAX_BUILDER_PATHS})"
                            )));
                        }
                    }
                }
            }
            visited.remove(&target_hash);
        }

        Ok(paths)
    }
}

// Keep RDN order, sorting only the attributes within one RDN.
type NameKey = Vec<Vec<(String, u8, Vec<u8>)>>;
fn name_key(name: &crate::x501::Name) -> Result<NameKey> {
    name.rdns()
        .iter()
        .map(|rdn| {
            let mut keys = rdn
                .all()
                .iter()
                .map(|a| a.comparison_key())
                .collect::<Result<Vec<_>>>()
                .map_err(|e| PkiError::PathBuilding(e.to_string()))?;
            keys.sort_unstable();
            Ok(keys)
        })
        .collect()
}
struct IndexedCert<'a> {
    cert: &'a Certificate,
    hash: [u8; 32],
    subject: NameKey,
    issuer: NameKey,
    self_issued: bool,
}
impl<'a> IndexedCert<'a> {
    fn new(cert: &'a Certificate) -> Result<Self> {
        let subject = name_key(cert.tbs_certificate().subject())?;
        let issuer = name_key(cert.tbs_certificate().issuer())?;
        Ok(Self {
            cert,
            hash: Sha256::digest(cert.der_bytes()).into(),
            self_issued: subject == issuer,
            subject,
            issuer,
        })
    }
}
#[derive(Default)]
struct IssuerIndex<'a> {
    entries: Vec<IndexedCert<'a>>,
    names: HashMap<NameKey, Vec<usize>>,
    keys: HashMap<Vec<u8>, HashMap<NameKey, Vec<usize>>>,
}
impl<'a> IssuerIndex<'a> {
    fn new(bundle: Option<&'a CertificateBundle>) -> Self {
        let mut index = Self::default();
        let Some(bundle) = bundle else { return index };
        let mut declared = Vec::new();
        for c in bundle.all() {
            // An issuer needs comparable names. The target is indexed separately.
            let Ok(entry) = IndexedCert::new(c) else { continue };
            let i = index.entries.len();
            index.names.entry(entry.subject.clone()).or_default().push(i);
            let t = c.tbs_certificate();
            let kid = t.subject_public_key_info().key_identifier();
            index
                .keys
                .entry(kid.to_vec())
                .or_default()
                .entry(entry.subject.clone())
                .or_default()
                .push(i);
            if let Some(ext) = t.extensions().get(ext_oid::SUBJECT_KEY_IDENTIFIER)
                && let ExtensionValue::SubjectKeyIdentifier(ski) = ext.value()
                && ski.as_slice() != kid
            {
                declared.push((ski, i));
            }
            index.entries.push(entry);
        }
        for (ski, i) in declared {
            index
                .keys
                .entry(ski.clone())
                .or_default()
                .entry(index.entries[i].subject.clone())
                .or_default()
                .push(i);
        }
        index
    }
    fn find(&self, target: &IndexedCert<'_>) -> impl Iterator<Item = &IndexedCert<'a>> {
        let mut names = &self.names;
        if let Some(ext) = target
            .cert
            .tbs_certificate()
            .extensions()
            .get(ext_oid::AUTHORITY_KEY_IDENTIFIER)
            && let ExtensionValue::AuthorityKeyIdentifier {
                key_identifier: Some(kid),
                ..
            } = ext.value()
            && let Some(matches) = self.keys.get(kid)
        {
            names = matches;
        }
        names
            .get(&target.issuer)
            .into_iter()
            .flatten()
            .map(|i| &self.entries[*i])
    }
}

/// Configuration for RFC 5280 certification path validation (`PathValidationConfig` in PHP).
#[derive(Debug, Clone)]
#[non_exhaustive]
pub struct PathValidationConfig {
    /// Also constrain host-like common names. Off by default.
    pub common_name_hosts_constrained: bool,
    /// Also constrain subject email attributes when SAN is present. Off by default.
    pub subject_email_addresses_constrained: bool,
    /// None preserves PHP's path-dependent default. Some(false) ignores anchor constraints.
    pub trust_anchor_constraints_enforced: Option<bool>,
    /// Reference evaluation time (UTC). None reads the clock once per validation.
    pub date_time: Option<UtcDateTime>,
    /// Maximum intermediate path length (default 3).
    pub max_length: usize,
    /// Acceptable initial policy set (default `[anyPolicy]`).
    pub policy_set: Vec<String>,
    /// Optional explicit trust anchor certificate.
    pub trust_anchor: Option<Certificate>,
    /// Allowed signature algorithm OIDs.
    pub allowed_signature_algorithms: Vec<String>,
    /// Minimum RSA modulus size in bits (0 disables size check; odd `e >= 3` is always enforced).
    pub minimum_rsa_key_size: usize,
    /// Minimum EC group order size in bits (0 disables check).
    pub minimum_ec_key_size: usize,
    /// Initial policy mapping inhibit flag.
    pub policy_mapping_inhibit: bool,
    /// Initial explicit policy flag.
    pub explicit_policy: bool,
    /// Initial inhibit anyPolicy flag.
    pub any_policy_inhibit: bool,
    /// Additional critical extension OIDs accepted by the application.
    pub additional_critical_extensions: Vec<String>,
    /// Whether legacy v1 intermediate certificates without BasicConstraints are trusted (default `false`).
    pub legacy_v1_intermediates_trusted: bool,
}

impl Default for PathValidationConfig {
    fn default() -> Self {
        Self::default_config()
    }
}

impl PathValidationConfig {
    /// Returns the default configuration matching `PathValidationConfig::defaultConfig()`.
    #[must_use]
    pub fn default_config() -> Self {
        Self {
            date_time: None,
            max_length: 3,
            policy_set: vec![ext_oid::ANY_POLICY.to_owned()],
            trust_anchor: None,
            common_name_hosts_constrained: false,
            subject_email_addresses_constrained: false,
            trust_anchor_constraints_enforced: None,
            allowed_signature_algorithms: DEFAULT_ALLOWED_SIGNATURE_ALGORITHMS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            minimum_rsa_key_size: DEFAULT_MINIMUM_RSA_KEY_SIZE,
            minimum_ec_key_size: DEFAULT_MINIMUM_EC_KEY_SIZE,
            policy_mapping_inhibit: false,
            explicit_policy: false,
            any_policy_inhibit: false,
            additional_critical_extensions: Vec::new(),
            legacy_v1_intermediates_trusted: false,
        }
    }

    /// Returns a hardened configuration (drops SHA-1, requires RSA >= 2048 bits and EC >= 224 bits).
    #[must_use]
    pub fn hardened() -> Self {
        Self {
            allowed_signature_algorithms: HARDENED_ALLOWED_SIGNATURE_ALGORITHMS
                .iter()
                .map(|s| (*s).to_owned())
                .collect(),
            minimum_rsa_key_size: HARDENED_MINIMUM_RSA_KEY_SIZE,
            minimum_ec_key_size: HARDENED_MINIMUM_EC_KEY_SIZE,
            ..Self::default_config()
        }
    }

    /// Sets the evaluation date-time.
    #[must_use]
    pub fn with_date_time(mut self, dt: UtcDateTime) -> Self {
        self.date_time = Some(dt);
        self
    }

    /// Sets the explicit trust anchor.
    #[must_use]
    pub fn with_trust_anchor(mut self, anchor: Certificate) -> Self {
        self.trust_anchor = Some(anchor);
        self
    }

    /// Sets the maximum intermediate path length.
    #[must_use]
    pub fn with_max_length(mut self, max_length: usize) -> Self {
        self.max_length = max_length;
        self
    }

    /// Sets the initial user policy set.
    #[must_use]
    pub fn with_policy_set(mut self, policies: Vec<String>) -> Self {
        self.policy_set = policies;
        self
    }
}

/// Checks signature algorithm allowlist and issuer public key strength (`SignaturePolicy` in PHP).
///
/// # Errors
///
/// Returns `Ok(Some(reason))` if the algorithm or key is refused, or `Ok(None)` if accepted.
pub fn check_signature_policy(
    sig_algo: &AlgorithmIdentifier,
    pubkey_info: &PublicKeyInfo,
    allowed_algorithms: &[String],
    minimum_rsa: usize,
    minimum_ec: usize,
) -> Option<String> {
    if !allowed_algorithms.iter().any(|o| o == sig_algo.oid()) {
        return Some(format!(
            "signature algorithm {} ({}) is not allowed by policy",
            sig_algo.name(),
            sig_algo.oid()
        ));
    }
    if sig_algo.oid() == alg_oid::RSASSA_PSS_ENCRYPTION {
        let Some(params) = sig_algo
            .parameters_asn1()
            .ok()
            .flatten()
            .and_then(|v| crate::crypto::pss::PssParameters::from_asn1(&v).ok())
        else {
            return Some("invalid RSASSA-PSS signature parameters".into());
        };
        if params.hash == alg_oid::SHA1 && !allowed_algorithms.iter().any(|o| o == alg_oid::SHA1_WITH_RSA) {
            return Some("RSASSA-PSS with SHA-1 is not allowed by policy".into());
        }
    }
    key_refusal(pubkey_info, minimum_rsa, minimum_ec)
}

/// Evaluates whether an issuer `PublicKeyInfo` violates RSA/EC key-strength policy
/// (`SignaturePolicy::keyRefusal` in PHP).
#[must_use]
pub fn key_refusal(pubkey_info: &PublicKeyInfo, minimum_rsa: usize, minimum_ec: usize) -> Option<String> {
    match pubkey_info.algorithm_identifier() {
        algo if matches!(
            algo.oid(),
            alg_oid::RSA_ENCRYPTION | alg_oid::RSASSA_PSS_ENCRYPTION
        ) =>
        {
            let Ok(PublicKey::Rsa(rsa)) = pubkey_info.public_key() else {
                return Some("failed to decode RSA public key".into());
            };
            let exp = rsa.public_exponent().to_bigint();
            let three = num_bigint::BigInt::from(3);
            let two = num_bigint::BigInt::from(2);
            let zero = num_bigint::BigInt::from(0);
            if exp < three || (&exp % &two) == zero {
                return Some(format!("RSA public exponent {exp} is not an odd integer >= 3"));
            }
            let bits = rsa.modulus_bits();
            if minimum_rsa > 0 && bits < minimum_rsa {
                return Some(format!(
                    "RSA modulus size {bits} bits is below minimum {minimum_rsa} bits"
                ));
            }
            None
        }
        AlgorithmIdentifier::EcPublicKey { named_curve } => {
            if minimum_ec == 0 {
                return None;
            }
            match ec_curve_order_bits(named_curve) {
                None => Some(format!(
                    "EC curve {named_curve} has unknown group order and cannot satisfy minimum {minimum_ec} bits"
                )),
                Some(bits) if bits < minimum_ec => Some(format!(
                    "EC curve {named_curve} order {bits} bits is below minimum {minimum_ec} bits"
                )),
                Some(_) => None,
            }
        }
        _ => None,
    }
}

/// Successful certification path validation output (`PathValidationResult` in PHP).
#[derive(Debug, Clone)]
pub struct PathValidationResult {
    anchor_policies: Vec<PolicyInformation>,
    certificate: Certificate,
    policies: Vec<PolicyInformation>,
    public_key_info: PublicKeyInfo,
    public_key_algorithm: AlgorithmIdentifier,
}

impl PathValidationResult {
    /// Policies in the anchor domain (PHP userConstrainedPolicies).
    #[must_use]
    pub fn user_constrained_policies(&self) -> &[PolicyInformation] {
        &self.anchor_policies
    }
    /// Returns the validated end-entity certificate.
    #[must_use]
    pub const fn certificate(&self) -> &Certificate {
        &self.certificate
    }

    /// Returns the resulting valid certificate policies.
    #[must_use]
    pub fn policies(&self) -> &[PolicyInformation] {
        &self.policies
    }

    /// Returns the working public key info of the validated leaf certificate.
    #[must_use]
    pub const fn public_key_info(&self) -> &PublicKeyInfo {
        &self.public_key_info
    }

    /// Returns the working public key algorithm of the validated leaf certificate.
    #[must_use]
    pub const fn public_key_algorithm(&self) -> &AlgorithmIdentifier {
        &self.public_key_algorithm
    }
}

/// RFC 5280 §6.1 certification path validator (`PathValidator` in PHP).
pub struct PathValidator;

impl PathValidator {
    /// Validates `certificates` (trust-anchor-first) anchored at `trust_anchor`.
    ///
    /// # Errors
    ///
    /// Returns [`PkiError::PathValidation`] if any RFC 5280 validation check fails.
    pub fn validate(
        certificates: &[Certificate],
        trust_anchor: &Certificate,
        config: &PathValidationConfig,
        crypto: &dyn Crypto,
    ) -> Result<PathValidationResult> {
        Self::validate_with_budget(
            certificates,
            trust_anchor,
            config,
            crypto,
            &mut ValidationBudget::default(),
        )
    }
    fn validate_with_budget(
        certificates: &[Certificate],
        trust_anchor: &Certificate,
        config: &PathValidationConfig,
        crypto: &dyn Crypto,
        budget: &mut ValidationBudget,
    ) -> Result<PathValidationResult> {
        let evaluation_time = config.date_time.unwrap_or_else(UtcDateTime::now);
        let heads = certificates.first().is_some_and(|c| c.der_equals(trust_anchor));
        let constrain =
            config.trust_anchor_constraints_enforced == Some(true) && (!heads || certificates.len() > 1);
        let certificates =
            if config.trust_anchor_constraints_enforced.is_some() && heads && certificates.len() > 1 {
                &certificates[1..]
            } else {
                certificates
            };
        let n = certificates.len();
        if n == 0 {
            return Err(PkiError::PathValidation("empty certification path".into()));
        }

        let mut policy_tree = Some(PolicyTree::initial(&mut budget.policy)?);
        let mut permitted_subtrees: Vec<Vec<GeneralSubtree>> = Vec::new();
        let mut excluded_subtrees: Vec<GeneralSubtree> = Vec::new();
        let mut explicit_policy: usize = if config.explicit_policy { 0 } else { n + 1 };
        let mut inhibit_any_policy: usize = if config.any_policy_inhibit { 0 } else { n + 1 };
        let mut policy_mapping: usize = if config.policy_mapping_inhibit { 0 } else { n + 1 };
        let mut working_public_key = trust_anchor.tbs_certificate().subject_public_key_info().clone();
        let mut working_public_key_algo = working_public_key.algorithm_identifier().clone();
        let mut working_issuer_name = trust_anchor.tbs_certificate().subject().clone();
        let mut max_path_length: usize = config.max_length;

        let mut policy_set = config.policy_set.clone();
        if constrain {
            let tbs = trust_anchor.tbs_certificate();
            if tbs.subject().is_empty()
                || evaluation_time < tbs.validity().not_before()
                || evaluation_time > tbs.validity().not_after()
            {
                return Err(PkiError::PathValidation(
                    "invalid trust anchor subject or validity".into(),
                ));
            }
            check_critical_extensions(trust_anchor, &config.additional_critical_extensions)?;
            collect_constraints(tbs, &mut permitted_subtrees, &mut excluded_subtrees)?;
            for ext in tbs.extensions().all() {
                match ext.value() {
                    ExtensionValue::BasicConstraints { ca, path_len } => {
                        if !ca {
                            return Err(PkiError::PathValidation("trust anchor is not a CA".into()));
                        }
                        if let Some(limit) = path_len {
                            max_path_length =
                                max_path_length.min(usize::try_from(*limit).unwrap_or(usize::MAX));
                        }
                    }
                    ExtensionValue::KeyUsage(ku) if !ku.has(KeyUsageFlags::KEY_CERT_SIGN) => {
                        return Err(PkiError::PathValidation("trust anchor lacks keyCertSign".into()));
                    }
                    ExtensionValue::PolicyConstraints {
                        require_explicit_policy,
                        inhibit_policy_mapping,
                    } => {
                        if require_explicit_policy.is_some() {
                            explicit_policy = 0
                        }
                        if inhibit_policy_mapping.is_some() {
                            policy_mapping = 0
                        }
                    }
                    ExtensionValue::InhibitAnyPolicy(_) => inhibit_any_policy = 0,
                    ExtensionValue::CertificatePolicies(cp)
                        if !cp.iter().any(|p| p.oid == ext_oid::ANY_POLICY) =>
                    {
                        let all =
                            policy_set.is_empty() || policy_set.iter().any(|p| p == ext_oid::ANY_POLICY);
                        policy_set = cp
                            .iter()
                            .filter(|p| all || policy_set.contains(&p.oid))
                            .map(|p| p.oid.clone())
                            .collect();
                        if policy_set.is_empty() {
                            return Err(PkiError::PathValidation("no common trust anchor policy".into()));
                        }
                    }
                    _ => (),
                }
            }
        }
        for (i, cert) in certificates.iter().enumerate() {
            let is_final = i + 1 == n;
            let tbs = cert.tbs_certificate();

            // 6.1.3(a)(1): signature policy + key strength + cryptographic signature check
            if let Some(reason) = check_signature_policy(
                cert.signature_algorithm(),
                &working_public_key,
                &config.allowed_signature_algorithms,
                config.minimum_rsa_key_size,
                config.minimum_ec_key_size,
            ) {
                return Err(PkiError::PathValidation(reason));
            }
            budget.signatures += 1;
            if budget.signatures > MAX_SIGNATURE_CHECKS {
                return Err(PkiError::PathValidation("signature check limit exceeded".into()));
            }
            if !cert.verify(&working_public_key, crypto) {
                return Err(PkiError::PathValidation(format!(
                    "signature verification failed for certificate at index {i}"
                )));
            }

            // 6.1.3(a)(2): validity time check
            let nb = tbs.validity().not_before();
            let na = tbs.validity().not_after();
            if evaluation_time < nb {
                return Err(PkiError::PathValidation(format!(
                    "certificate at index {i} is not valid before {nb}"
                )));
            }
            if evaluation_time > na {
                return Err(PkiError::PathValidation(format!(
                    "certificate at index {i} expired after {na}"
                )));
            }

            // 6.1.3(a)(4): issuer name chaining
            let issuer_ok = tbs
                .issuer()
                .rfc5280_equals(&working_issuer_name)
                .map_err(|e| PkiError::PathValidation(e.to_string()))?;
            if !issuer_ok {
                return Err(PkiError::PathValidation(format!(
                    "issuer name mismatch at index {i}"
                )));
            }

            // 6.1.3(b)(c): name constraints (skipped for non-final self-issued certificates)
            let self_issued = cert
                .is_self_issued()
                .map_err(|e| PkiError::PathValidation(e.to_string()))?;
            if is_final || !self_issued {
                check_certificate_name_constraints(
                    config,
                    cert,
                    &permitted_subtrees,
                    &excluded_subtrees,
                    &mut budget.comparisons,
                )?;
            }

            // 6.1.3(d)(e): certificate policies
            if let Some(ext) = tbs.extensions().get(ext_oid::CERTIFICATE_POLICIES)
                && let ExtensionValue::CertificatePolicies(policies) = ext.value()
            {
                if let Some(ref mut tree) = policy_tree {
                    let allow_any = inhibit_any_policy > 0 || (!is_final && self_issued);
                    if !tree.process_policies(policies, i + 1, allow_any)? {
                        policy_tree = None;
                    }
                }
            } else {
                policy_tree = None;
            }

            // 6.1.3(f): verify valid_policy_tree not null or explicit_policy > 0
            if explicit_policy == 0 && policy_tree.is_none() {
                return Err(PkiError::PathValidation("No valid policies.".into()));
            }

            if !is_final {
                // 6.1.4(a)(b): policy mappings
                if let Some(ext) = tbs.extensions().get(ext_oid::POLICY_MAPPINGS)
                    && let ExtensionValue::PolicyMappings(mappings) = ext.value()
                {
                    if mappings.iter().any(|m| {
                        m.issuer_domain_policy == ext_oid::ANY_POLICY
                            || m.subject_domain_policy == ext_oid::ANY_POLICY
                    }) {
                        return Err(PkiError::PathValidation(
                            "PolicyMappings must not map to or from anyPolicy".into(),
                        ));
                    }
                    if let Some(ref mut tree) = policy_tree
                        && !tree.process_mappings(mappings, i + 1, policy_mapping > 0)?
                    {
                        policy_tree = None;
                    }
                }

                // 6.1.4(c)-(f): update working issuer name & working public key
                working_issuer_name = tbs.subject().clone();
                working_public_key = tbs.subject_public_key_info().clone();
                working_public_key_algo = working_public_key.algorithm_identifier().clone();

                // 6.1.4(g): name constraints
                collect_constraints(tbs, &mut permitted_subtrees, &mut excluded_subtrees)?;
                // 6.1.4(h): decrement policy counters if not self-issued
                if !self_issued {
                    explicit_policy = explicit_policy.saturating_sub(1);
                    policy_mapping = policy_mapping.saturating_sub(1);
                    inhibit_any_policy = inhibit_any_policy.saturating_sub(1);
                }

                // 6.1.4(i): policy constraints
                if let Some(ext) = tbs.extensions().get(ext_oid::POLICY_CONSTRAINTS)
                    && let ExtensionValue::PolicyConstraints {
                        require_explicit_policy,
                        inhibit_policy_mapping,
                    } = ext.value()
                {
                    if let Some(req) = *require_explicit_policy
                        && (req.max(0) as usize) < explicit_policy
                    {
                        explicit_policy = req.max(0) as usize;
                    }
                    if let Some(inh) = *inhibit_policy_mapping
                        && (inh.max(0) as usize) < policy_mapping
                    {
                        policy_mapping = inh.max(0) as usize;
                    }
                }

                // 6.1.4(j): inhibit anyPolicy
                if let Some(ext) = tbs.extensions().get(ext_oid::INHIBIT_ANY_POLICY)
                    && let ExtensionValue::InhibitAnyPolicy(skip) = ext.value()
                    && ((*skip).max(0) as usize) < inhibit_any_policy
                {
                    inhibit_any_policy = (*skip).max(0) as usize;
                }

                // 6.1.4(k): basicConstraints (v3 requires cA=true; v1 rejected unless legacy flag)
                if tbs.version() != TbsCertificate::VERSION_3 {
                    if !config.legacy_v1_intermediates_trusted {
                        return Err(PkiError::PathValidation(
                            "non-v3 intermediate CA certificate rejected (legacy_v1_intermediates_trusted is false)".into(),
                        ));
                    }
                } else {
                    match tbs.extensions().get(ext_oid::BASIC_CONSTRAINTS) {
                        Some(ext) => {
                            if let ExtensionValue::BasicConstraints { ca, .. } = ext.value()
                                && !*ca
                            {
                                return Err(PkiError::PathValidation(format!(
                                    "intermediate certificate at index {i} is not a CA (cA=false)"
                                )));
                            }
                        }
                        None => {
                            return Err(PkiError::PathValidation(format!(
                                "intermediate v3 certificate at index {i} lacks BasicConstraints"
                            )));
                        }
                    }
                }

                // 6.1.4(l): max_path_length
                if !self_issued {
                    if max_path_length == 0 {
                        return Err(PkiError::PathValidation(
                            "certification path length exceeds max_path_length".into(),
                        ));
                    }
                    max_path_length -= 1;
                }

                // 6.1.4(m): pathLenConstraint
                if let Some(ext) = tbs.extensions().get(ext_oid::BASIC_CONSTRAINTS)
                    && let ExtensionValue::BasicConstraints {
                        path_len: Some(pl), ..
                    } = ext.value()
                    && (*pl as usize) < max_path_length
                {
                    max_path_length = *pl as usize;
                }

                // 6.1.4(n): keyUsage keyCertSign
                if let Some(ext) = tbs.extensions().get(ext_oid::KEY_USAGE)
                    && let ExtensionValue::KeyUsage(ku) = ext.value()
                    && !ku.has(KeyUsageFlags::KEY_CERT_SIGN)
                {
                    return Err(PkiError::PathValidation(format!(
                        "intermediate certificate at index {i} lacks keyCertSign key usage"
                    )));
                }

                // 6.1.4(o): unrecognized critical extensions
                check_critical_extensions(cert, &config.additional_critical_extensions)?;
            } else {
                // 6.1.5 Wrap-up
                explicit_policy = explicit_policy.saturating_sub(1);
                if let Some(ext) = tbs.extensions().get(ext_oid::POLICY_CONSTRAINTS)
                    && let ExtensionValue::PolicyConstraints {
                        require_explicit_policy: Some(0),
                        ..
                    } = ext.value()
                {
                    explicit_policy = 0;
                }
                working_public_key = tbs.subject_public_key_info().clone();
                working_public_key_algo = working_public_key.algorithm_identifier().clone();
                check_critical_extensions(cert, &config.additional_critical_extensions)?;

                if let Some(ref mut tree) = policy_tree
                    && !tree.calculate_intersection(&policy_set, n)?
                {
                    policy_tree = None;
                }
                if explicit_policy == 0 && policy_tree.is_none() {
                    return Err(PkiError::PathValidation("No valid policies.".into()));
                }
            }
        }

        let anchor_policies = policy_tree
            .as_ref()
            .map(|t| t.anchor_domain(n))
            .unwrap_or_default();
        let policies = policy_tree.map(|t| t.policies_at_depth(n)).unwrap_or_default();
        Ok(PathValidationResult {
            anchor_policies,
            certificate: certificates[n - 1].clone(),
            policies,
            public_key_info: working_public_key,
            public_key_algorithm: working_public_key_algo,
        })
    }
}

fn check_critical_extensions(cert: &Certificate, additional: &[String]) -> Result<()> {
    for ext in cert.tbs_certificate().extensions().all() {
        if ext.is_critical()
            && !PROCESSED_CRITICAL_EXTENSIONS.contains(&ext.oid())
            && !additional.iter().any(|o| o == ext.oid())
        {
            return Err(PkiError::PathValidation(format!(
                "unrecognized critical extension: {}",
                ext.oid()
            )));
        }
    }
    Ok(())
}

// =========================================================================
// Name Constraints Matching (RFC 5280 §4.2.1.10; NameConstraintsMatcher)
// =========================================================================

fn assert_subtree_supported(subtree: &GeneralSubtree) -> Result<()> {
    if subtree.min != 0 || subtree.max.is_some() {
        return Err(PkiError::PathValidation(
            "NameConstraints GeneralSubtree non-default minimum/maximum is not supported".into(),
        ));
    }
    match &subtree.base {
        GeneralName::DnsName(base) | GeneralName::Uri(base) if !base.is_empty() => {
            return host_check(base.strip_prefix('.').unwrap_or(base), false);
        }
        GeneralName::Rfc822Name(base) => {
            matches_rfc822("test@example.test", base)?;
            return Ok(());
        }
        _ => (),
    }
    match subtree.base {
        GeneralName::Rfc822Name(_)
        | GeneralName::DnsName(_)
        | GeneralName::DirectoryName(_)
        | GeneralName::Uri(_)
        | GeneralName::Ipv4 { mask: Some(_), .. }
        | GeneralName::Ipv6 { mask: Some(_), .. } => Ok(()),
        _ => Err(PkiError::PathValidation(format!(
            "unsupported NameConstraints subtree type: {}",
            subtree.base.php_class_name()
        ))),
    }
}

fn certificate_names(cert: &Certificate, cfg: &PathValidationConfig) -> Result<Vec<GeneralName>> {
    let tbs = cert.tbs_certificate();
    let mut names = Vec::new();
    if !tbs.subject().is_empty() {
        names.push(GeneralName::DirectoryName(tbs.subject().clone()));
    }
    if let Some(ext) = tbs.extensions().get(ext_oid::SUBJECT_ALT_NAME)
        && let ExtensionValue::SubjectAltName(gns) = ext.value()
    {
        names.extend(gns.all().iter().cloned());
    }
    if cfg.subject_email_addresses_constrained || !tbs.extensions().has(ext_oid::SUBJECT_ALT_NAME) {
        let emails = tbs.subject().all_values_of(attr_oid::EMAIL_ADDRESS)?;
        for email in emails {
            names.push(
                GeneralName::rfc822(email.identity_text()?)
                    .map_err(|_| PkiError::PathValidation("invalid subject email".into()))?,
            );
        }
    }
    if cfg.common_name_hosts_constrained {
        for cn in tbs.subject().all_values_of(attr_oid::COMMON_NAME)? {
            if let Some(host) = super::host::common_host(&cn.identity_text()?) {
                names.push(GeneralName::DnsName(host.to_owned()));
            }
        }
    }
    Ok(names)
}

fn check_certificate_name_constraints(
    cfg: &PathValidationConfig,
    cert: &Certificate,
    permitted_sets: &[Vec<GeneralSubtree>],
    excluded: &[GeneralSubtree],
    comparisons: &mut usize,
) -> Result<()> {
    if permitted_sets.is_empty() && excluded.is_empty() {
        return Ok(());
    }
    let names = certificate_names(cert, cfg)?;
    let mut groups = std::collections::BTreeMap::<_, Vec<_>>::new();
    for name in &names {
        groups.entry(name.tag()).or_default().push(name);
    }
    for subtree in permitted_sets.iter().flatten().chain(excluded) {
        if let Some(group) = groups.get(&subtree.base.tag()) {
            *comparisons = comparisons.saturating_add(subtree_cost(subtree).saturating_mul(group.len()));
        }
    }
    if *comparisons > MAX_NAME_CONSTRAINT_COMPARISONS {
        return Err(PkiError::PathValidation(
            "name constraint comparison limit exceeded".into(),
        ));
    }
    for (tag, group) in groups {
        for pset in permitted_sets {
            let applicable: Vec<_> = pset.iter().filter(|s| s.base.tag() == tag).collect();
            if applicable.is_empty() {
                continue;
            }
            for name in &group {
                let mut matched = false;
                for sub in &applicable {
                    if name_matches_subtree(name, &sub.base)? {
                        matched = true;
                        break;
                    }
                }
                if !matched {
                    return Err(PkiError::PathValidation(format!(
                        "name {} is not permitted by NameConstraints",
                        name.to_string_value()
                    )));
                }
            }
        }
        for sub in excluded.iter().filter(|s| s.base.tag() == tag) {
            for name in &group {
                if name_intersects_subtree(name, &sub.base)? {
                    return Err(PkiError::PathValidation(format!(
                        "name {} is excluded by NameConstraints",
                        name.to_string_value()
                    )));
                }
            }
        }
    }
    Ok(())
}

fn subtree_cost(sub: &GeneralSubtree) -> usize {
    match &sub.base {
        GeneralName::DirectoryName(dn) => dn.len().max(1),
        _ => 1,
    }
}

fn is_valid_dns_host(host: &str) -> bool {
    if host.is_empty() || host.len() > MAX_DNS_NAME_LENGTH {
        return false;
    }
    for label in host.split('.') {
        if label.is_empty() {
            return false;
        }
        let b = label.as_bytes();
        let is_edge = |c: u8| c.is_ascii_alphanumeric() || c == b'_' || c == b'*';
        let is_mid = |c: u8| is_edge(c) || c == b'-';
        if !is_edge(b[0]) || !is_edge(b[b.len() - 1]) || !b.iter().all(|&c| is_mid(c)) {
            return false;
        }
    }
    true
}

fn host_check(host: &str, wildcards: bool) -> Result<()> {
    if !is_valid_dns_host(host) || (!wildcards && host.contains('*')) {
        return Err(PkiError::PathValidation(
            "invalid host in name constraints".into(),
        ));
    }
    Ok(())
}
fn matches_host(name: &str, base: &str, dns: bool) -> Result<bool> {
    host_check(name, dns)?;
    if base.is_empty() {
        return Ok(true);
    }
    let b = base.to_ascii_lowercase();
    host_check(b.strip_prefix('.').unwrap_or(&b), false)?;
    let n = name.to_ascii_lowercase();
    Ok(if b.starts_with('.') {
        n.ends_with(&b)
    } else {
        n == b || dns && n.ends_with(&format!(".{b}"))
    })
}
fn label_covers(pattern_label: &str, target_label: &str) -> bool {
    let Some(first_star) = pattern_label.find('*') else {
        return pattern_label == target_label;
    };
    let last_star = pattern_label.rfind('*').unwrap_or(first_star);
    let prefix = &pattern_label[..first_star];
    let suffix = &pattern_label[last_star + 1..];
    target_label.len() >= prefix.len() + suffix.len()
        && target_label.starts_with(prefix)
        && target_label.ends_with(suffix)
}

fn intersects_dns(name: &str, base: &str) -> Result<bool> {
    if matches_host(name, base, true)? {
        return Ok(true);
    }
    if !name.contains('*') {
        return Ok(false);
    }
    let n = name.to_ascii_lowercase();
    let b = base.to_ascii_lowercase();
    let labels: Vec<_> = n.split('.').rev().collect();
    let suffix: Vec<_> = b.strip_prefix('.').unwrap_or(&b).split('.').rev().collect();
    Ok(labels.len() >= suffix.len() + usize::from(b.starts_with('.'))
        && labels.iter().zip(suffix).all(|(l, r)| label_covers(l, r)))
}
fn matches_rfc822(name: &str, base: &str) -> Result<bool> {
    let mailbox = |s: &str| {
        s.rfind('@')
            .filter(|i| *i > 0)
            .ok_or_else(|| PkiError::PathValidation("invalid mailbox".into()))
    };
    let i = mailbox(name)?;
    let host = &name[i + 1..];
    if base.contains('@') {
        let j = mailbox(base)?;
        let domain = &base[j + 1..];
        host_check(domain, false)?;
        host_check(host, false)?;
        return Ok(name[..i] == base[..j] && host.eq_ignore_ascii_case(domain));
    }
    matches_host(host, base, false)
}
/// Strict RFC 3986 URI authority host extractor matching PHP `NameConstraintsMatcher::extractURIHost`.
fn extract_uri_host(uri: &str) -> Option<String> {
    if uri.contains('\\') {
        return None;
    }
    let (scheme, after_scheme) = uri.split_once("://")?;
    if scheme.is_empty()
        || !scheme.as_bytes()[0].is_ascii_alphabetic()
        || !scheme
            .bytes()
            .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'+' | b'-' | b'.'))
    {
        return None;
    }
    let authority_end = after_scheme.find(['/', '?', '#']).unwrap_or(after_scheme.len());
    let authority = &after_scheme[..authority_end];
    if authority.is_empty() {
        return None;
    }
    // At most one '@'
    let hostport = match authority.split_once('@') {
        Some((_, rest)) => {
            if rest.contains('@') {
                return None;
            }
            rest
        }
        None => authority,
    };
    // Reject IPv6 bracketed literal
    if hostport.contains('[') || hostport.contains(']') {
        return None;
    }
    let host = match hostport.split_once(':') {
        Some((h, port)) => {
            if port.contains(':') || !port.bytes().all(|b| b.is_ascii_digit()) {
                return None;
            }
            h
        }
        None => hostport,
    };
    let lower = host.to_ascii_lowercase();
    if !is_valid_dns_host(&lower) {
        return None;
    }
    // Reject IPv4 / WHATWG numeric-last-label hosts
    let last_label = lower.rsplit('.').next().unwrap_or("");
    let is_numeric = !last_label.is_empty() && last_label.bytes().all(|b| b.is_ascii_digit());
    let is_hex = last_label
        .strip_prefix("0x")
        .is_some_and(|h| h.bytes().all(|b| b.is_ascii_hexdigit()));
    if is_numeric || is_hex {
        return None;
    }
    Some(lower)
}

fn matches_uri(name: &str, base: &str) -> Result<bool> {
    let host = extract_uri_host(name).ok_or_else(|| PkiError::PathValidation("invalid URI host".into()))?;
    matches_host(&host, base, false)
}
fn name_matches_subtree(name: &GeneralName, base: &GeneralName) -> Result<bool> {
    if matches!(
        name,
        GeneralName::Ipv4 { mask: Some(_), .. } | GeneralName::Ipv6 { mask: Some(_), .. }
    ) {
        return Err(PkiError::PathValidation(
            "certificate IP address has a mask".into(),
        ));
    }
    match (name, base) {
        (GeneralName::DnsName(n), GeneralName::DnsName(b)) => matches_host(n, b, true),
        (GeneralName::Rfc822Name(n), GeneralName::Rfc822Name(b)) => matches_rfc822(n, b),
        (GeneralName::Uri(n), GeneralName::Uri(b)) => matches_uri(n, b),
        (GeneralName::DirectoryName(n), GeneralName::DirectoryName(b)) => b
            .is_prefix_of(n)
            .map_err(|e| PkiError::PathValidation(e.to_string())),
        (
            GeneralName::Ipv4 { addr: n, .. },
            GeneralName::Ipv4 {
                addr: b,
                mask: Some(m),
            },
        ) => {
            let nb = u32::from(*n);
            let bb = u32::from(*b);
            let mb = u32::from(*m);
            Ok((nb & mb) == (bb & mb))
        }
        (
            GeneralName::Ipv6 { addr: n, .. },
            GeneralName::Ipv6 {
                addr: b,
                mask: Some(m),
            },
        ) => {
            let nb = u128::from(*n);
            let bb = u128::from(*b);
            let mb = u128::from(*m);
            Ok((nb & mb) == (bb & mb))
        }
        (GeneralName::Ipv4 { .. }, GeneralName::Ipv6 { .. })
        | (GeneralName::Ipv6 { .. }, GeneralName::Ipv4 { .. }) => Ok(false),
        _ => Ok(false),
    }
}

fn name_intersects_subtree(name: &GeneralName, base: &GeneralName) -> Result<bool> {
    match (name, base) {
        (GeneralName::DnsName(n), GeneralName::DnsName(b)) => intersects_dns(n, b),
        _ => name_matches_subtree(name, base),
    }
}

// =========================================================================
// RFC 5280 Policy Tree (PolicyTree / PolicyNode)
// =========================================================================

#[derive(Debug, Clone)]
struct PolicyNode {
    valid_policy: String,
    qualifiers: Vec<crate::x509::extension::PolicyQualifier>,
    expected_policy_set: Vec<String>,
    parent: Option<usize>,
    children: Vec<usize>,
    depth: usize,
    alive: bool,
}

const MAX_SIGNATURE_CHECKS: usize = 256;
#[derive(Default)]
struct ValidationBudget {
    signatures: usize,
    comparisons: usize,
    policy: PolicyWork,
}
impl ValidationBudget {
    fn exhausted(&self) -> bool {
        self.signatures >= MAX_SIGNATURE_CHECKS
            || self.comparisons > MAX_NAME_CONSTRAINT_COMPARISONS
            || self.policy.steps > MAX_POLICY_TREE_STEPS
            || self.policy.nodes >= MAX_POLICY_TREE_NODES
    }
}
#[derive(Default)]
struct PolicyWork {
    steps: usize,
    nodes: usize,
}
impl PolicyWork {
    fn add_node(&mut self) -> Result<()> {
        if self.nodes >= MAX_POLICY_TREE_NODES {
            return Err(PkiError::PathValidation(
                "PolicyTree exceeded maximum nodes".into(),
            ));
        }
        self.nodes += 1;
        Ok(())
    }
}
struct PolicyTree<'a> {
    nodes: Vec<PolicyNode>,
    work: &'a mut PolicyWork,
}
impl<'a> PolicyTree<'a> {
    fn initial(work: &'a mut PolicyWork) -> Result<Self> {
        work.add_node()?;
        Ok(Self {
            nodes: vec![PolicyNode {
                valid_policy: ext_oid::ANY_POLICY.to_owned(),
                qualifiers: Vec::new(),
                expected_policy_set: vec![ext_oid::ANY_POLICY.to_owned()],
                parent: None,
                children: Vec::new(),
                depth: 0,
                alive: true,
            }],
            work,
        })
    }

    fn step(&mut self) -> Result<()> {
        self.charge(1)
    }
    fn charge(&mut self, n: usize) -> Result<()> {
        self.work.steps = self.work.steps.saturating_add(n);
        if self.work.steps > MAX_POLICY_TREE_STEPS {
            return Err(PkiError::PathValidation(
                "PolicyTree exceeded maximum steps".into(),
            ));
        }
        Ok(())
    }

    fn add_child(
        &mut self,
        parent_idx: usize,
        valid_policy: String,
        qualifiers: Vec<crate::x509::extension::PolicyQualifier>,
        expected_policy_set: Vec<String>,
    ) -> Result<usize> {
        self.step()?;
        self.work.add_node()?;
        let depth = self.nodes[parent_idx].depth + 1;
        let idx = self.nodes.len();
        self.nodes.push(PolicyNode {
            valid_policy,
            qualifiers,
            expected_policy_set,
            parent: Some(parent_idx),
            children: Vec::new(),
            depth,
            alive: true,
        });
        self.nodes[parent_idx].children.push(idx);
        Ok(idx)
    }

    fn nodes_at_depth(&self, depth: usize) -> Vec<usize> {
        self.nodes
            .iter()
            .enumerate()
            .filter_map(|(i, n)| (n.alive && n.depth == depth).then_some(i))
            .collect()
    }

    fn prune(&mut self, max_depth: usize) -> bool {
        for d in (0..max_depth).rev() {
            let level = self.nodes_at_depth(d);
            for idx in level {
                let alive_children: Vec<usize> = self.nodes[idx]
                    .children
                    .iter()
                    .copied()
                    .filter(|&c| self.nodes[c].alive)
                    .collect();
                self.nodes[idx].children = alive_children;
                if self.nodes[idx].children.is_empty() {
                    self.nodes[idx].alive = false;
                }
            }
        }
        self.nodes[0].alive
    }

    fn process_policies(
        &mut self,
        policies: &[PolicyInformation],
        depth: usize,
        allow_any_policy: bool,
    ) -> Result<bool> {
        let parents = self.nodes_at_depth(depth - 1);
        for pi in policies {
            if pi.oid == ext_oid::ANY_POLICY {
                continue;
            }
            let mut matched = false;
            for &p_idx in &parents {
                self.charge(1 + self.nodes[p_idx].expected_policy_set.len())?;
                if self.nodes[p_idx].expected_policy_set.iter().any(|e| e == &pi.oid) {
                    matched = true;
                    self.add_child(p_idx, pi.oid.clone(), pi.qualifiers.clone(), vec![pi.oid.clone()])?;
                }
            }
            if !matched {
                for &p_idx in &parents {
                    self.step()?;
                    if self.nodes[p_idx].valid_policy == ext_oid::ANY_POLICY {
                        self.add_child(p_idx, pi.oid.clone(), pi.qualifiers.clone(), vec![pi.oid.clone()])?;
                    }
                }
            }
        }

        if let Some(any_pi) = policies.iter().find(|p| p.oid == ext_oid::ANY_POLICY)
            && allow_any_policy
        {
            for &p_idx in &parents {
                self.charge(self.nodes[p_idx].expected_policy_set.len())?;
                let expected = self.nodes[p_idx].expected_policy_set.clone();
                let existing_child_oids: HashSet<String> = self.nodes[p_idx]
                    .children
                    .iter()
                    .filter(|&&c| self.nodes[c].alive)
                    .map(|&c| self.nodes[c].valid_policy.clone())
                    .collect();
                for exp_oid in expected {
                    self.step()?;
                    if !existing_child_oids.contains(&exp_oid) {
                        self.add_child(p_idx, exp_oid.clone(), any_pi.qualifiers.clone(), vec![exp_oid])?;
                    }
                }
            }
        }

        Ok(self.prune(depth))
    }

    fn process_mappings(
        &mut self,
        mappings: &[PolicyMapping],
        depth: usize,
        mapping_allowed: bool,
    ) -> Result<bool> {
        self.charge(mappings.len())?;
        let mut by_issuer = std::collections::BTreeMap::<&str, Vec<String>>::new();
        for m in mappings {
            by_issuer
                .entry(&m.issuer_domain_policy)
                .or_default()
                .push(m.subject_domain_policy.clone());
        }
        let level = self.nodes_at_depth(depth);
        if mapping_allowed {
            for (idp, sdps) in by_issuer {
                let mut found = false;
                for &idx in &level {
                    self.step()?;
                    if self.nodes[idx].valid_policy == idp {
                        self.charge(sdps.len())?;
                        self.nodes[idx].expected_policy_set = sdps.clone();
                        found = true;
                    }
                }
                if !found {
                    for &idx in &level {
                        self.step()?;
                        if self.nodes[idx].valid_policy == ext_oid::ANY_POLICY {
                            let Some(parent_idx) = self.nodes[idx].parent else {
                                continue;
                            };
                            let quals = self.nodes[idx].qualifiers.clone();
                            self.charge(sdps.len())?;
                            self.add_child(parent_idx, idp.to_owned(), quals, sdps.clone())?;
                        }
                    }
                }
            }
            Ok(true)
        } else {
            for (idp, _) in by_issuer {
                for &idx in &level {
                    self.step()?;
                    if self.nodes[idx].valid_policy == idp {
                        self.nodes[idx].alive = false;
                    }
                }
            }
            Ok(self.prune(depth))
        }
    }

    fn calculate_intersection(&mut self, user_policy_set: &[String], depth: usize) -> Result<bool> {
        if user_policy_set.iter().any(|p| p == ext_oid::ANY_POLICY) {
            return Ok(self.nodes[0].alive);
        }
        // RFC 5280 §6.1.5(g)(iii): find valid_policy_node_set
        let mut valid_set: Vec<usize> = Vec::new();
        for (i, node) in self.nodes.iter().enumerate() {
            if !node.alive || i == 0 {
                continue;
            }
            let parent_is_any = node
                .parent
                .is_some_and(|p| self.nodes[p].valid_policy == ext_oid::ANY_POLICY);
            if parent_is_any && node.valid_policy != ext_oid::ANY_POLICY {
                valid_set.push(i);
            }
        }
        let mut retained_oids = HashSet::new();
        for &idx in &valid_set {
            self.step()?;
            if user_policy_set.iter().any(|p| p == &self.nodes[idx].valid_policy) {
                retained_oids.insert(self.nodes[idx].valid_policy.clone());
            } else {
                self.kill_subtree(idx);
            }
        }

        // Handle anyPolicy node at depth
        let level = self.nodes_at_depth(depth);
        for &idx in &level {
            if self.nodes[idx].valid_policy == ext_oid::ANY_POLICY {
                let quals = self.nodes[idx].qualifiers.clone();
                let parent_idx = self.nodes[idx].parent;
                self.nodes[idx].alive = false;
                if let Some(p_idx) = parent_idx {
                    for u_oid in user_policy_set {
                        self.step()?;
                        if !retained_oids.contains(u_oid) {
                            self.add_child(p_idx, u_oid.clone(), quals.clone(), vec![u_oid.clone()])?;
                        }
                    }
                }
            }
        }
        Ok(self.prune(depth))
    }

    fn kill_subtree(&mut self, idx: usize) {
        self.nodes[idx].alive = false;
        let children = self.nodes[idx].children.clone();
        for c in children {
            self.kill_subtree(c);
        }
    }

    fn anchor_domain(&self, n: usize) -> Vec<PolicyInformation> {
        let mut current = vec![0];
        let mut policies = Vec::new();
        let mut seen = HashSet::new();
        for depth in 1..=n {
            let mut next = Vec::new();
            for parent in current {
                for &idx in &self.nodes[parent].children {
                    let node = &self.nodes[idx];
                    if !node.alive {
                        continue;
                    }
                    if node.valid_policy == ext_oid::ANY_POLICY && depth < n {
                        next.push(idx);
                    } else if seen.insert(&node.valid_policy) {
                        policies.push(PolicyInformation {
                            oid: node.valid_policy.clone(),
                            qualifiers: node.qualifiers.clone(),
                        });
                    }
                }
            }
            current = next;
            if current.is_empty() {
                break;
            }
        }
        policies
    }
    fn policies_at_depth(&self, depth: usize) -> Vec<PolicyInformation> {
        self.nodes_at_depth(depth)
            .into_iter()
            .map(|idx| PolicyInformation {
                oid: self.nodes[idx].valid_policy.clone(),
                qualifiers: self.nodes[idx].qualifiers.clone(),
            })
            .collect()
    }
}

fn collect_constraints(
    tbs: &TbsCertificate,
    permitted_subtrees: &mut Vec<Vec<GeneralSubtree>>,
    excluded_subtrees: &mut Vec<GeneralSubtree>,
) -> Result<()> {
    if let Some(ext) = tbs.extensions().get(ext_oid::NAME_CONSTRAINTS)
        && let ExtensionValue::NameConstraints { permitted, excluded } = ext.value()
    {
        if permitted.as_ref().is_none_or(Vec::is_empty) && excluded.as_ref().is_none_or(Vec::is_empty) {
            return Err(PkiError::PathValidation(
                "NameConstraints extension must contain permitted or excluded subtrees".into(),
            ));
        }
        if let Some(p) = permitted {
            for s in p {
                assert_subtree_supported(s)?;
            }
            permitted_subtrees.push(p.clone());
        }
        if let Some(e) = excluded {
            for s in e {
                assert_subtree_supported(s)?;
            }
            excluded_subtrees.extend(e.iter().cloned());
        }
    }

    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn constrained_name_syntax() {
        for (name, base) in [
            ("admin.example.test.", "example.test"),
            ("*.example.test.", "example.test"),
            ("a.example.test", "example.test."),
        ] {
            assert!(intersects_dns(name, base).is_err());
        }
        assert!(matches_rfc822("a@evil.test.", "evil.test").is_err());
        assert!(matches_uri(r"https://evil.test\x", "evil.test").is_err());
    }
    #[test]
    fn policy_mapping_budget() {
        let mut work = PolicyWork {
            steps: MAX_POLICY_TREE_STEPS,
            nodes: 0,
        };
        let mut tree = PolicyTree::initial(&mut work).unwrap_or_else(|e| panic!("{e}"));
        let mapping = PolicyMapping {
            issuer_domain_policy: "1.2.3".into(),
            subject_domain_policy: "1.2.4".into(),
        };
        assert!(tree.process_mappings(&[mapping], 1, true).is_err());
    }
}
