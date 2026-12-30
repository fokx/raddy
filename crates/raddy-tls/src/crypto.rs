//! Post-Quantum Cryptography (PQC) defaults and policy helpers for Rustls.
//!
//! Prioritizes standardized FIPS 203 ML-KEM hybrid key exchange groups for TLS 1.3
//! (`X25519MLKEM768`, `secp256r1MLKEM768`, `secp384r1MLKEM1024`) with classical
//! ECDHE fallbacks (`X25519`, `secp256r1`, `secp384r1`). The underlying
//! `aws-lc-rs` provider also includes FIPS 204 ML-DSA (`ML_DSA_44`, `ML_DSA_65`,
//! `ML_DSA_87`) signature verification and signing key support.

use crate::error::{Result, TlsError};
use rustls::SupportedProtocolVersion;
use rustls::crypto::aws_lc_rs::{self, kx_group};
use rustls::crypto::{CryptoProvider, SupportedKxGroup};
use std::sync::Arc;

/// Default TLS 1.3 key exchange groups prioritizing Post-Quantum hybrid ML-KEM
/// groups with classical ECDHE fallbacks for full interoperability.
pub static DEFAULT_PQ_KX_GROUPS: &[&dyn SupportedKxGroup] = &[
    kx_group::X25519MLKEM768,
    kx_group::SECP256R1MLKEM768,
    kx_group::SECP384R1MLKEM1024,
    kx_group::X25519,
    kx_group::SECP256R1,
    kx_group::SECP384R1,
];

/// Returns the default Raddy `CryptoProvider` backed by `aws-lc-rs` with
/// Post-Quantum hybrid ML-KEM key exchange groups prioritized by default.
pub fn default_crypto_provider() -> CryptoProvider {
    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = DEFAULT_PQ_KX_GROUPS.to_vec();
    provider
}

/// Returns an `Arc`-wrapped default Post-Quantum `CryptoProvider`.
pub fn default_pq_crypto_provider() -> Arc<CryptoProvider> {
    Arc::new(default_crypto_provider())
}

/// Parses a curve / key exchange group name (case-insensitive, ignoring `-` and `_`)
/// into its corresponding `rustls` `SupportedKxGroup`.
pub fn parse_kx_group(name: &str) -> Option<&'static dyn SupportedKxGroup> {
    let normalized: String = name
        .chars()
        .filter(|c| *c != '-' && *c != '_')
        .flat_map(|c| c.to_lowercase())
        .collect();

    match normalized.as_str() {
        "x25519mlkem768" => Some(kx_group::X25519MLKEM768),
        "secp256r1mlkem768" | "p256mlkem768" => Some(kx_group::SECP256R1MLKEM768),
        "secp384r1mlkem1024" | "p384mlkem1024" => Some(kx_group::SECP384R1MLKEM1024),
        "mlkem768" => Some(kx_group::MLKEM768),
        "mlkem1024" => Some(kx_group::MLKEM1024),
        "x25519" => Some(kx_group::X25519),
        "secp256r1" | "p256" | "prime256v1" => Some(kx_group::SECP256R1),
        "secp384r1" | "p384" => Some(kx_group::SECP384R1),
        _ => None,
    }
}

/// Builds a `CryptoProvider` configured with the exact key exchange groups
/// specified by `curves`, preserving order.
pub fn crypto_provider_for_curves(curves: &[String]) -> Result<Arc<CryptoProvider>> {
    if curves.is_empty() {
        return Err(TlsError::Config(
            "TLS curves list must not be empty".to_string(),
        ));
    }

    let mut kx_groups = Vec::with_capacity(curves.len());
    for name in curves {
        let group = parse_kx_group(name).ok_or_else(|| {
            TlsError::Config(format!("Unsupported TLS curve/key exchange group: '{}'", name))
        })?;
        kx_groups.push(group);
    }

    let mut provider = aws_lc_rs::default_provider();
    provider.kx_groups = kx_groups;
    Ok(Arc::new(provider))
}

fn parse_protocol_version(version: &str) -> Result<u16> {
    let normalized = version.trim().to_ascii_lowercase();
    match normalized.as_str() {
        "tls1.2" | "1.2" => Ok(0x0303),
        "tls1.3" | "1.3" => Ok(0x0304),
        _ => Err(TlsError::Config(format!(
            "Unsupported TLS protocol version: '{}'",
            version
        ))),
    }
}

/// Resolves `protocol_min` and `protocol_max` policy strings into rustls
/// `SupportedProtocolVersion`s. Defaults to TLS 1.3 and TLS 1.2.
pub fn resolve_protocol_versions(
    protocol_min: Option<&str>,
    protocol_max: Option<&str>,
) -> Result<Vec<&'static SupportedProtocolVersion>> {
    let min = match protocol_min {
        Some(v) => parse_protocol_version(v)?,
        None => 0x0303, // TLS 1.2
    };
    let max = match protocol_max {
        Some(v) => parse_protocol_version(v)?,
        None => 0x0304, // TLS 1.3
    };

    if min > max {
        return Err(TlsError::Config(format!(
            "Invalid TLS protocol range: min {:?} is greater than max {:?}",
            protocol_min, protocol_max
        )));
    }

    let mut versions = Vec::new();
    if max >= 0x0304 && min <= 0x0304 {
        versions.push(&rustls::version::TLS13);
    }
    if max >= 0x0303 && min <= 0x0303 {
        versions.push(&rustls::version::TLS12);
    }

    Ok(versions)
}
