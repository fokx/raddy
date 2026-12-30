use parking_lot::RwLock;
use rustls::SignatureScheme;
use rustls::server::{ClientHello, ResolvesServerCert};
use rustls::sign::CertifiedKey;
use std::collections::HashMap;
use std::sync::Arc;

const PQ_SIGNATURE_SCHEMES: &[SignatureScheme] = &[
    SignatureScheme::ML_DSA_87,
    SignatureScheme::ML_DSA_65,
    SignatureScheme::ML_DSA_44,
];

fn is_pq_cert(cert: &CertifiedKey) -> bool {
    cert.key.choose_scheme(PQ_SIGNATURE_SCHEMES).is_some()
}

fn upsert_cert(candidates: &mut Vec<Arc<CertifiedKey>>, key: Arc<CertifiedKey>) {
    let incoming_pq = is_pq_cert(&key);
    if let Some(existing) = candidates.iter_mut().find(|c| is_pq_cert(c) == incoming_pq) {
        *existing = key;
    } else {
        candidates.push(key);
    }
}

fn select_best_cert(
    candidates: &[Arc<CertifiedKey>],
    offered_schemes: &[SignatureScheme],
) -> Option<Arc<CertifiedKey>> {
    if candidates.is_empty() {
        return None;
    }

    // Prefer a PQ-signed certificate (ML-DSA) when the client supports it.
    if let Some(pq_cert) = candidates
        .iter()
        .find(|c| is_pq_cert(c) && c.key.choose_scheme(offered_schemes).is_some())
    {
        return Some(pq_cert.clone());
    }

    // Otherwise select the first certificate compatible with the client's signature schemes.
    if let Some(compat) = candidates
        .iter()
        .find(|c| c.key.choose_scheme(offered_schemes).is_some())
    {
        return Some(compat.clone());
    }

    // Fallback to the first registered certificate.
    candidates.first().cloned()
}

/// SNI-based certificate resolver implementing `rustls::server::ResolvesServerCert`.
///
/// Supports dual-certificate resolution per hostname (e.g. a Post-Quantum ML-DSA
/// certificate alongside a classical ECDSA/RSA certificate), preferring PQ when
/// the client advertises ML-DSA support in `ClientHello.signature_algorithms`.
#[derive(Clone, Default)]
pub struct SniResolver {
    exact_certs: Arc<RwLock<HashMap<String, Vec<Arc<CertifiedKey>>>>>,
    wildcard_certs: Arc<RwLock<Vec<(String, Vec<Arc<CertifiedKey>>)>>>,
    default_cert: Arc<RwLock<Vec<Arc<CertifiedKey>>>>,
    alpn_challenge_certs: Arc<RwLock<HashMap<String, Arc<CertifiedKey>>>>,
}

impl SniResolver {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&self, name: impl Into<String>, key: Arc<CertifiedKey>) {
        let name_str = name.into().to_lowercase();
        if let Some(suffix) = name_str.strip_prefix("*.") {
            let mut wildcards = self.wildcard_certs.write();
            if let Some((_, list)) = wildcards.iter_mut().find(|(s, _)| s == suffix) {
                upsert_cert(list, key);
            } else {
                wildcards.push((suffix.to_string(), vec![key]));
            }
        } else {
            let mut exact = self.exact_certs.write();
            let list = exact.entry(name_str).or_default();
            upsert_cert(list, key);
        }
    }

    pub fn set_default(&self, key: Arc<CertifiedKey>) {
        let mut defaults = self.default_cert.write();
        upsert_cert(&mut defaults, key);
    }

    pub fn insert_alpn_challenge(&self, name: impl Into<String>, key: Arc<CertifiedKey>) {
        let key_str = name.into().trim().trim_end_matches('.').to_lowercase();
        self.alpn_challenge_certs.write().insert(key_str, key);
    }

    pub fn remove_alpn_challenge(&self, name: &str) {
        let key_str = name.trim().trim_end_matches('.').to_lowercase();
        self.alpn_challenge_certs.write().remove(&key_str);
    }

    pub fn alpn_challenge_count(&self) -> usize {
        self.alpn_challenge_certs.read().len()
    }

    pub fn cert_count(&self) -> usize {
        self.exact_certs.read().len() + self.wildcard_certs.read().len()
    }
}

impl std::fmt::Debug for SniResolver {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SniResolver")
            .field("exact_count", &self.exact_certs.read().len())
            .field("wildcard_count", &self.wildcard_certs.read().len())
            .field(
                "alpn_challenge_count",
                &self.alpn_challenge_certs.read().len(),
            )
            .finish()
    }
}

impl ResolvesServerCert for SniResolver {
    fn resolve(&self, client_hello: ClientHello<'_>) -> Option<Arc<CertifiedKey>> {
        // If client connects with ALPN "acme-tls/1", resolve strictly from alpn_challenge_certs (RFC 8737)
        let is_acme_alpn = client_hello
            .alpn()
            .map(|mut it| it.any(|p| p == b"acme-tls/1"))
            .unwrap_or(false);

        if is_acme_alpn {
            let challenges = self.alpn_challenge_certs.read();
            if let Some(sni) = client_hello.server_name() {
                let sni_clean = sni.trim().trim_end_matches('.').to_lowercase();
                if let Some(cert) = challenges.get(&sni_clean) {
                    return Some(cert.clone());
                }
            }
            // Fallback for IP address challenge or single active ALPN challenge
            if challenges.len() == 1 {
                return challenges.values().next().cloned();
            }
            // RFC 8737 §3: Must NOT serve normal certificates for acme-tls/1
            return None;
        }

        let offered_schemes = client_hello.signature_schemes();

        if let Some(sni) = client_hello.server_name() {
            let sni_lower = sni.to_lowercase();

            // 1. Exact match
            if let Some(candidates) = self.exact_certs.read().get(&sni_lower) {
                if let Some(cert) = select_best_cert(candidates, offered_schemes) {
                    return Some(cert);
                }
            }

            // 2. Wildcard match (*.example.com)
            for (suffix, candidates) in self.wildcard_certs.read().iter() {
                if sni_lower.ends_with(suffix) && sni_lower.len() > suffix.len() {
                    if let Some(cert) = select_best_cert(candidates, offered_schemes) {
                        return Some(cert);
                    }
                }
            }
        }

        // 3. Fallback default certificate
        select_best_cert(&self.default_cert.read(), offered_schemes)
    }
}
