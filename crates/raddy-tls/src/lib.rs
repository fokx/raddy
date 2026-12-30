//! Raddy TLS and ACME automation crate
//! Provides certificate storage, local development CA (rcgen),
//! ACME client for public domains & short-lived public IPs (instant-acme),
//! dynamic SNI certificate resolution (rustls), and TLS acceptor generation.

pub mod acme;
pub mod cloudflare;
pub mod crypto;
pub mod error;
pub mod local_ca;
pub mod manager;
pub mod matchers;
pub mod sni;
pub mod storage;

pub use acme::{
    AcmeClient, ChallengeTypePreference, Dns01Provider, Http01ChallengeStore,
    LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING,
};
pub use cloudflare::{CloudflareDnsProvider, is_valid_cloudflare_token, resolve_cloudflare_token};
pub use crypto::{
    DEFAULT_PQ_KX_GROUPS, crypto_provider_for_curves, default_crypto_provider,
    default_pq_crypto_provider, parse_kx_group, resolve_protocol_versions,
};
pub use error::{Result, TlsError};
pub use local_ca::LocalCa;
pub use manager::{TlsManager, is_local_or_private};
pub use matchers::{RemoteIpMatcher, ServerNameMatcher, ServerNameREMatcher};
pub use sni::SniResolver;
pub use storage::{CertStorage, FileCertStorage, parse_certified_key};

/// Installs the default process-level CryptoProvider (AWS-LC-RS with Post-Quantum
/// hybrid ML-KEM key exchange groups prioritized) for Rustls.
pub fn install_default_crypto_provider() {
    let _ = crypto::default_crypto_provider().install_default();
}
