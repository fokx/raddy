use crate::error::{Result, TlsError};
use rcgen::{
    BasicConstraints, CertificateParams, DistinguishedName, DnType, IsCa, Issuer, KeyPair, SanType,
};
use std::net::IpAddr;

/// Internal Certificate Authority for self-signed development certificates.
pub struct LocalCa {
    issuer: Issuer<'static, KeyPair>,
    ca_cert_pem: String,
    ca_key_pem: String,
    key_alg: &'static rcgen::SignatureAlgorithm,
}

impl LocalCa {
    /// Generates or initializes a Local Root CA using ECDSA P-256 (classical compatibility).
    pub fn new() -> Result<Self> {
        Self::new_with_algorithm(&rcgen::PKCS_ECDSA_P256_SHA256)
    }

    /// Generates or initializes a Post-Quantum Local Root CA using ML-DSA-65 (FIPS 204).
    pub fn new_pq() -> Result<Self> {
        Self::new_with_algorithm(&rcgen::PKCS_ML_DSA_65)
    }

    /// Generates or initializes a Local Root CA with the specified signature algorithm.
    pub fn new_with_algorithm(alg: &'static rcgen::SignatureAlgorithm) -> Result<Self> {
        crate::install_default_crypto_provider();

        let mut params = CertificateParams::default();
        params.is_ca = IsCa::Ca(BasicConstraints::Unconstrained);

        let mut dn = DistinguishedName::new();
        dn.push(DnType::CommonName, "Raddy Local Authority - Development CA");
        dn.push(DnType::OrganizationName, "Raddy Web Server");
        params.distinguished_name = dn;

        let key_pair = KeyPair::generate_for(alg)?;
        let ca_cert = params.self_signed(&key_pair)?;

        let ca_cert_pem = ca_cert.pem();
        let ca_key_pem = key_pair.serialize_pem();
        let issuer = Issuer::new(params, key_pair);

        Ok(Self {
            issuer,
            ca_cert_pem,
            ca_key_pem,
            key_alg: alg,
        })
    }

    pub fn ca_cert_pem(&self) -> &str {
        &self.ca_cert_pem
    }

    pub fn ca_key_pem(&self) -> &str {
        &self.ca_key_pem
    }

    /// Issues a leaf certificate signed by this CA using the CA's default algorithm.
    pub fn issue_certificate(&self, names_or_ips: &[String]) -> Result<(String, String)> {
        self.issue_certificate_with_algorithm(names_or_ips, self.key_alg)
    }

    /// Issues a Post-Quantum ML-DSA-65 (FIPS 204) leaf certificate signed by this CA.
    pub fn issue_pq_certificate(&self, names_or_ips: &[String]) -> Result<(String, String)> {
        self.issue_certificate_with_algorithm(names_or_ips, &rcgen::PKCS_ML_DSA_65)
    }

    /// Issues a leaf certificate signed by this CA for domain names and/or IP addresses
    /// using the specified leaf key signature algorithm.
    pub fn issue_certificate_with_algorithm(
        &self,
        names_or_ips: &[String],
        alg: &'static rcgen::SignatureAlgorithm,
    ) -> Result<(String, String)> {
        let mut params = CertificateParams::default();

        let mut san_list = Vec::new();
        for item in names_or_ips {
            if let Ok(ip) = item.parse::<IpAddr>() {
                san_list.push(SanType::IpAddress(ip));
            } else {
                san_list.push(SanType::DnsName(item.clone().try_into().map_err(|e| {
                    TlsError::Certificate(format!("Invalid DNS name '{}': {:?}", item, e))
                })?));
            }
        }

        if let Some(first) = names_or_ips.first() {
            let mut dn = DistinguishedName::new();
            dn.push(DnType::CommonName, first.as_str());
            params.distinguished_name = dn;
        }

        params.subject_alt_names = san_list;

        let leaf_key = KeyPair::generate_for(alg)?;
        let leaf_cert = params.signed_by(&leaf_key, &self.issuer)?;

        // Chain contains the leaf certificate followed by the CA certificate
        let cert_chain_pem = format!("{}\n{}", leaf_cert.pem(), self.ca_cert_pem);
        let key_pem = leaf_key.serialize_pem();

        Ok((cert_chain_pem, key_pem))
    }
}
