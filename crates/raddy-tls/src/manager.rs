use crate::acme::{
    AcmeClient, ChallengeTypePreference, Dns01Provider, Http01ChallengeStore,
    LETS_ENCRYPT_PRODUCTION, LETS_ENCRYPT_STAGING,
};
use crate::error::Result;
use crate::local_ca::LocalCa;
use crate::sni::SniResolver;
use crate::storage::{CertStorage, FileCertStorage, parse_certified_key};
use ipnet::IpNet;
use rustls::server::ServerConfig;
use std::net::IpAddr;
use std::sync::Arc;
use tokio_rustls::TlsAcceptor;

pub struct TlsManager {
    local_ca: Arc<LocalCa>,
    storage: Arc<dyn CertStorage>,
    acme: Arc<AcmeClient>,
    sni_resolver: Arc<SniResolver>,
}

impl TlsManager {
    pub fn new_with_ca(email: Option<String>, acme_url: impl Into<String>) -> Result<Self> {
        crate::install_default_crypto_provider();

        let local_ca = Arc::new(LocalCa::new()?);
        let storage = Arc::new(FileCertStorage::new(FileCertStorage::default_dir()));
        let challenge_store = Http01ChallengeStore::new();
        let sni_resolver = Arc::new(SniResolver::new());
        let acme = Arc::new(AcmeClient::new(
            acme_url.into(),
            email,
            challenge_store,
            sni_resolver.clone(),
            storage.clone(),
        ));

        Ok(Self {
            local_ca,
            storage,
            acme,
            sni_resolver,
        })
    }

    pub fn new(email: Option<String>, staging: bool) -> Result<Self> {
        let acme_url = if staging {
            LETS_ENCRYPT_STAGING
        } else {
            LETS_ENCRYPT_PRODUCTION
        };
        Self::new_with_ca(email, acme_url)
    }

    pub fn with_challenge_preference(mut self, pref: ChallengeTypePreference) -> Self {
        self.acme = Arc::new((*self.acme).clone().with_challenge_preference(pref));
        self
    }

    pub fn with_dns_provider(mut self, provider: Arc<dyn Dns01Provider>) -> Self {
        self.acme = Arc::new((*self.acme).clone().with_dns_provider(provider));
        self
    }

    pub fn dns_provider(&self) -> Option<Arc<dyn Dns01Provider>> {
        self.acme.dns_provider()
    }

    pub fn challenge_preference(&self) -> ChallengeTypePreference {
        self.acme.challenge_preference()
    }

    pub fn with_storage(mut self, storage: Arc<dyn CertStorage>) -> Self {
        let pref = self.acme.challenge_preference();
        let dns = self.acme.dns_provider();
        self.storage = storage.clone();
        let mut acme = AcmeClient::new(
            self.acme.directory_url().to_string(),
            self.acme.email().map(|s| s.to_string()),
            self.acme.challenge_store().clone(),
            self.sni_resolver.clone(),
            storage,
        )
        .with_challenge_preference(pref);
        if let Some(d) = dns {
            acme = acme.with_dns_provider(d);
        }
        self.acme = Arc::new(acme);
        self
    }

    pub fn directory_url(&self) -> &str {
        self.acme.directory_url()
    }

    pub fn is_staging(&self) -> bool {
        self.acme.directory_url().contains("staging")
    }

    pub fn storage(&self) -> Arc<dyn CertStorage> {
        self.storage.clone()
    }

    pub async fn cert_exists(&self, identifier: &str) -> bool {
        self.storage.exists(identifier).await
    }

    pub fn sni_resolver(&self) -> Arc<SniResolver> {
        self.sni_resolver.clone()
    }

    pub fn challenge_store(&self) -> Http01ChallengeStore {
        self.acme.challenge_store().clone()
    }

    /// Automatically provisions and installs a certificate for the given identifier.
    /// Checks if internal/local (Local CA) or public (ACME, supporting both domain names and public IPs).
    pub async fn provision_identifier(&self, identifier: &str, force_internal: bool) -> Result<()> {
        let is_internal = force_internal || is_local_or_private(identifier);

        if is_internal {
            // Check storage first
            if let Some((cert_pem, key_pem)) = self.storage.load(identifier).await? {
                let certified_key = parse_certified_key(&cert_pem, &key_pem)?;
                self.sni_resolver.insert(identifier, certified_key.clone());
                if self.sni_resolver.cert_count() == 1 {
                    self.sni_resolver.set_default(certified_key);
                }
                return Ok(());
            }

            // Generate via Local CA
            let (cert_pem, key_pem) = self.local_ca.issue_certificate(&[identifier.to_string()])?;
            self.storage
                .store_with_ca(identifier, &cert_pem, &key_pem, None)
                .await?;

            let certified_key = parse_certified_key(&cert_pem, &key_pem)?;
            self.sni_resolver.insert(identifier, certified_key.clone());
            if self.sni_resolver.cert_count() == 1 {
                self.sni_resolver.set_default(certified_key);
            }
            tracing::info!("Issued local development certificate for '{}'", identifier);
        } else {
            // Check storage first
            if let Some((cert_pem, key_pem)) = self.storage.load(identifier).await? {
                let certified_key = parse_certified_key(&cert_pem, &key_pem)?;
                self.sni_resolver.insert(identifier, certified_key.clone());
                if self.sni_resolver.cert_count() == 1 {
                    self.sni_resolver.set_default(certified_key);
                }
                return Ok(());
            }

            // Public domain or public IP certificate via ACME (instant-acme)
            tracing::info!(
                "Requesting ACME certificate for '{}' from CA '{}'...",
                identifier,
                self.acme.directory_url()
            );
            let (cert_pem, key_pem) = self
                .acme
                .issue_certificate(&[identifier.to_string()])
                .await?;
            self.storage
                .store_with_ca(
                    identifier,
                    &cert_pem,
                    &key_pem,
                    Some(self.acme.directory_url()),
                )
                .await?;

            let certified_key = parse_certified_key(&cert_pem, &key_pem)?;
            self.sni_resolver.insert(identifier, certified_key.clone());
            if self.sni_resolver.cert_count() == 1 {
                self.sni_resolver.set_default(certified_key);
            }
            tracing::info!(
                "Successfully obtained and installed ACME certificate for '{}'",
                identifier
            );
        }

        Ok(())
    }

    /// Builds a rustls ServerConfig configured with the SniResolver, ALPN (h2, http/1.1, acme-tls/1),
    /// and optional `TlsConnectionPolicy` overrides (`curves`, `protocol_min`, `protocol_max`).
    /// By default, Post-Quantum hybrid ML-KEM key exchange groups are prioritized.
    pub fn build_server_config_for_policies(
        &self,
        policies: Option<&[raddy_core::config::TlsConnectionPolicy]>,
    ) -> Result<Arc<ServerConfig>> {
        let curves = policies.and_then(|pols| {
            pols.iter()
                .find_map(|p| p.curves.as_deref().filter(|c| !c.is_empty()))
        });
        let protocol_min =
            policies.and_then(|pols| pols.iter().find_map(|p| p.protocol_min.as_deref()));
        let protocol_max =
            policies.and_then(|pols| pols.iter().find_map(|p| p.protocol_max.as_deref()));

        let provider = match curves {
            Some(c) => crate::crypto::crypto_provider_for_curves(c)?,
            None => crate::crypto::default_pq_crypto_provider(),
        };
        let versions = crate::crypto::resolve_protocol_versions(protocol_min, protocol_max)?;

        let mut config = ServerConfig::builder_with_provider(provider)
            .with_protocol_versions(&versions)?
            .with_no_client_auth()
            .with_cert_resolver(self.sni_resolver.clone());

        // Enable ALPN for HTTP/2, HTTP/1.1 and ACME TLS-ALPN-01 (RFC 8737)
        config.alpn_protocols = vec![b"h2".to_vec(), b"http/1.1".to_vec(), b"acme-tls/1".to_vec()];

        Ok(Arc::new(config))
    }

    /// Builds a rustls ServerConfig configured with the SniResolver and ALPN (h2, http/1.1).
    pub fn build_server_config(&self) -> Result<Arc<ServerConfig>> {
        self.build_server_config_for_policies(None)
    }

    /// Creates a tokio-rustls TlsAcceptor applying optional `TlsConnectionPolicy` overrides.
    pub fn build_tls_acceptor_for_policies(
        &self,
        policies: Option<&[raddy_core::config::TlsConnectionPolicy]>,
    ) -> Result<TlsAcceptor> {
        let cfg = self.build_server_config_for_policies(policies)?;
        Ok(TlsAcceptor::from(cfg))
    }

    /// Creates a tokio-rustls TlsAcceptor.
    pub fn build_tls_acceptor(&self) -> Result<TlsAcceptor> {
        self.build_tls_acceptor_for_policies(None)
    }
}

/// Determines if an identifier is local/internal or private IP.
pub fn is_local_or_private(identifier: &str) -> bool {
    let lower = identifier.to_lowercase();
    if lower == "localhost"
        || lower.ends_with(".localhost")
        || lower.ends_with(".local")
        || lower.ends_with(".internal")
        || lower.ends_with(".test")
    {
        return true;
    }

    if let Ok(ip) = lower.parse::<IpAddr>() {
        match ip {
            IpAddr::V4(v4) => {
                let loopback = "127.0.0.0/8".parse::<IpNet>().unwrap();
                let private_10 = "10.0.0.0/8".parse::<IpNet>().unwrap();
                let private_172 = "172.16.0.0/12".parse::<IpNet>().unwrap();
                let private_192 = "192.168.0.0/16".parse::<IpNet>().unwrap();
                let link_local = "169.254.0.0/16".parse::<IpNet>().unwrap();

                let ip_net = IpNet::from(IpAddr::V4(v4));
                loopback.contains(&ip_net)
                    || private_10.contains(&ip_net)
                    || private_172.contains(&ip_net)
                    || private_192.contains(&ip_net)
                    || link_local.contains(&ip_net)
            }
            IpAddr::V6(v6) => v6.is_loopback(),
        }
    } else {
        false
    }
}
