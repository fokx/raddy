use raddy_core::config::TlsConnectionPolicy;
use raddy_tls::crypto::{
    DEFAULT_PQ_KX_GROUPS, crypto_provider_for_curves, default_crypto_provider,
    default_pq_crypto_provider, parse_kx_group, resolve_protocol_versions,
};
use raddy_tls::local_ca::LocalCa;
use raddy_tls::manager::TlsManager;
use raddy_tls::sni::SniResolver;
use raddy_tls::storage::parse_certified_key;
use rustls::client::danger::{HandshakeSignatureValid, ServerCertVerified, ServerCertVerifier};
use rustls::pki_types::{CertificateDer, ServerName, UnixTime};
use rustls::{DigitallySignedStruct, Error as RustlsError, NamedGroup, SignatureScheme};
use std::sync::{Arc, Mutex};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

fn root_store_from_pems(pems: &[&str]) -> rustls::RootCertStore {
    let mut root_store = rustls::RootCertStore::empty();
    for pem in pems {
        let mut reader = std::io::Cursor::new(pem.as_bytes());
        let certs = rustls_pemfile::certs(&mut reader)
            .collect::<std::result::Result<Vec<_>, _>>()
            .expect("Failed to parse CA PEM");
        for c in certs {
            root_store.add(c).expect("Failed to add CA cert");
        }
    }
    root_store
}

#[test]
fn test_default_pq_provider_order_and_mldsa_support() {
    let provider = default_crypto_provider();
    let names: Vec<NamedGroup> = provider.kx_groups.iter().map(|g| g.name()).collect();

    assert_eq!(names.len(), DEFAULT_PQ_KX_GROUPS.len());
    assert_eq!(names[0], NamedGroup::X25519MLKEM768);
    assert_eq!(names[1], NamedGroup::secp256r1MLKEM768);
    assert_eq!(names[2], NamedGroup::secp384r1MLKEM1024);
    assert_eq!(names[3], NamedGroup::X25519);
    assert_eq!(names[4], NamedGroup::secp256r1);
    assert_eq!(names[5], NamedGroup::secp384r1);

    let schemes: Vec<SignatureScheme> = provider
        .signature_verification_algorithms
        .supported_schemes();
    assert!(schemes.contains(&SignatureScheme::ML_DSA_44));
    assert!(schemes.contains(&SignatureScheme::ML_DSA_65));
    assert!(schemes.contains(&SignatureScheme::ML_DSA_87));
}

#[test]
fn test_parse_kx_group_and_protocol_versions() {
    assert_eq!(
        parse_kx_group("X25519MLKEM768").unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        parse_kx_group("x25519_mlkem-768").unwrap().name(),
        NamedGroup::X25519MLKEM768
    );
    assert_eq!(
        parse_kx_group("p256mlkem768").unwrap().name(),
        NamedGroup::secp256r1MLKEM768
    );
    assert_eq!(
        parse_kx_group("secp384r1mlkem1024").unwrap().name(),
        NamedGroup::secp384r1MLKEM1024
    );
    assert_eq!(
        parse_kx_group("mlkem768").unwrap().name(),
        NamedGroup::MLKEM768
    );
    assert_eq!(
        parse_kx_group("mlkem1024").unwrap().name(),
        NamedGroup::MLKEM1024
    );
    assert!(parse_kx_group("unknown_curve").is_none());

    assert!(crypto_provider_for_curves(&[]).is_err());
    assert!(crypto_provider_for_curves(&["invalid".to_string()]).is_err());

    let default_vers = resolve_protocol_versions(None, None).unwrap();
    assert_eq!(default_vers.len(), 2);

    let tls13_only = resolve_protocol_versions(Some("tls1.3"), None).unwrap();
    assert_eq!(tls13_only.len(), 1);
    assert_eq!(tls13_only[0].version, rustls::ProtocolVersion::TLSv1_3);

    assert!(resolve_protocol_versions(Some("tls1.3"), Some("tls1.2")).is_err());
}

async fn run_handshake(
    acceptor: TlsAcceptor,
    client_config: Arc<rustls::ClientConfig>,
) -> (NamedGroup, Option<Vec<CertificateDer<'static>>>) {
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();

    let server_task = tokio::spawn(async move {
        let (tcp, _) = listener.accept().await.unwrap();
        let tls = acceptor.accept(tcp).await.expect("Server handshake failed");
        let (_, conn) = tls.get_ref();
        conn.negotiated_key_exchange_group()
            .expect("Expected negotiated key exchange group")
            .name()
    });

    let tcp = TcpStream::connect(addr).await.unwrap();
    let connector = TlsConnector::from(client_config);
    let server_name = ServerName::try_from("localhost".to_string()).unwrap();
    let tls = connector
        .connect(server_name, tcp)
        .await
        .expect("Client handshake failed");

    let (_, client_conn) = tls.get_ref();
    let client_kx = client_conn
        .negotiated_key_exchange_group()
        .expect("Expected client negotiated key exchange group")
        .name();
    let peer_certs = client_conn.peer_certificates().map(|c| c.to_vec());

    let server_kx = server_task.await.unwrap();
    assert_eq!(server_kx, client_kx);
    (client_kx, peer_certs)
}

#[tokio::test]
async fn test_default_tls_manager_negotiates_x25519mlkem768() {
    let manager = TlsManager::new(None, true).unwrap();
    let ca = LocalCa::new().unwrap();
    let (cert_pem, key_pem) = ca.issue_certificate(&["localhost".into()]).unwrap();
    let ck = parse_certified_key(&cert_pem, &key_pem).unwrap();
    manager.sni_resolver().insert("localhost", ck);

    let acceptor = manager.build_tls_acceptor().unwrap();
    let root_store = root_store_from_pems(&[ca.ca_cert_pem()]);
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(default_pq_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    let (group, _) = run_handshake(acceptor, client_cfg).await;
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

#[tokio::test]
async fn test_policy_curves_pq_groups() {
    let manager = TlsManager::new(None, true).unwrap();
    let ca = LocalCa::new().unwrap();
    let (cert_pem, key_pem) = ca.issue_certificate(&["localhost".into()]).unwrap();
    let ck = parse_certified_key(&cert_pem, &key_pem).unwrap();
    manager.sni_resolver().insert("localhost", ck);

    let root_store = root_store_from_pems(&[ca.ca_cert_pem()]);

    for (curve_name, expected_group) in [
        ("secp256r1mlkem768", NamedGroup::secp256r1MLKEM768),
        ("secp384r1mlkem1024", NamedGroup::secp384r1MLKEM1024),
        ("mlkem768", NamedGroup::MLKEM768),
    ] {
        let policy = TlsConnectionPolicy {
            curves: Some(vec![curve_name.to_string()]),
            ..Default::default()
        };
        let acceptor = manager
            .build_tls_acceptor_for_policies(Some(&[policy]))
            .unwrap();

        let client_provider = crypto_provider_for_curves(&[curve_name.to_string()]).unwrap();
        let client_cfg = Arc::new(
            rustls::ClientConfig::builder_with_provider(client_provider)
                .with_safe_default_protocol_versions()
                .unwrap()
                .with_root_certificates(root_store.clone())
                .with_no_client_auth(),
        );

        let (group, _) = run_handshake(acceptor, client_cfg).await;
        assert_eq!(group, expected_group, "mismatch for curve '{}'", curve_name);
    }
}

#[tokio::test]
async fn test_classical_fallback_x25519() {
    let manager = TlsManager::new(None, true).unwrap();
    let ca = LocalCa::new().unwrap();
    let (cert_pem, key_pem) = ca.issue_certificate(&["localhost".into()]).unwrap();
    let ck = parse_certified_key(&cert_pem, &key_pem).unwrap();
    manager.sni_resolver().insert("localhost", ck);

    let acceptor = manager.build_tls_acceptor().unwrap();
    let root_store = root_store_from_pems(&[ca.ca_cert_pem()]);

    let classical_provider = crypto_provider_for_curves(&["x25519".to_string()]).unwrap();
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(classical_provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    let (group, _) = run_handshake(acceptor, client_cfg).await;
    assert_eq!(group, NamedGroup::X25519);
}

#[tokio::test]
async fn test_pq_mldsa65_certificate_handshake() {
    let ca = LocalCa::new_pq().expect("Failed to create PQ LocalCa");
    let (cert_pem, key_pem) = ca
        .issue_certificate(&["localhost".into()])
        .expect("Failed to issue ML-DSA-65 cert");
    let ck = parse_certified_key(&cert_pem, &key_pem).expect("Failed to parse ML-DSA-65 key");

    let manager = TlsManager::new(None, true).unwrap();
    manager.sni_resolver().insert("localhost", ck);

    let acceptor = manager.build_tls_acceptor().unwrap();
    let root_store = root_store_from_pems(&[ca.ca_cert_pem()]);
    let client_cfg = Arc::new(
        rustls::ClientConfig::builder_with_provider(default_pq_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(root_store)
            .with_no_client_auth(),
    );

    let (group, _) = run_handshake(acceptor, client_cfg).await;
    assert_eq!(group, NamedGroup::X25519MLKEM768);
}

#[derive(Debug)]
struct SchemeRecordingVerifier {
    schemes: Vec<SignatureScheme>,
    last_scheme: Arc<Mutex<Option<SignatureScheme>>>,
}

impl ServerCertVerifier for SchemeRecordingVerifier {
    fn verify_server_cert(
        &self,
        _end_entity: &CertificateDer<'_>,
        _intermediates: &[CertificateDer<'_>],
        _server_name: &ServerName<'_>,
        _ocsp_response: &[u8],
        _now: UnixTime,
    ) -> Result<ServerCertVerified, RustlsError> {
        Ok(ServerCertVerified::assertion())
    }

    fn verify_tls12_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        *self.last_scheme.lock().unwrap() = Some(dss.scheme);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn verify_tls13_signature(
        &self,
        _message: &[u8],
        _cert: &CertificateDer<'_>,
        dss: &DigitallySignedStruct,
    ) -> Result<HandshakeSignatureValid, RustlsError> {
        *self.last_scheme.lock().unwrap() = Some(dss.scheme);
        Ok(HandshakeSignatureValid::assertion())
    }

    fn supported_verify_schemes(&self) -> Vec<SignatureScheme> {
        self.schemes.clone()
    }
}

#[tokio::test]
async fn test_dual_cert_sni_resolver_prefers_mldsa_for_pq_clients() {
    let classical_ca = LocalCa::new().unwrap();
    let (classical_cert, classical_key) =
        classical_ca.issue_certificate(&["localhost".into()]).unwrap();
    let classical_ck = parse_certified_key(&classical_cert, &classical_key).unwrap();

    let pq_ca = LocalCa::new_pq().unwrap();
    let (pq_cert, pq_key) = pq_ca.issue_certificate(&["localhost".into()]).unwrap();
    let pq_ck = parse_certified_key(&pq_cert, &pq_key).unwrap();

    let resolver = Arc::new(SniResolver::new());
    // Insert classical first, then PQ, to verify selection is preference-based (not insertion order).
    resolver.insert("localhost", classical_ck);
    resolver.insert("localhost", pq_ck);
    assert_eq!(resolver.cert_count(), 1);

    let server_cfg = Arc::new(
        rustls::ServerConfig::builder_with_provider(default_pq_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_cert_resolver(resolver),
    );
    let acceptor = TlsAcceptor::from(server_cfg);

    // 1. PQ-capable client should receive ML-DSA-65.
    let pq_scheme_seen = Arc::new(Mutex::new(None));
    let pq_verifier = Arc::new(SchemeRecordingVerifier {
        schemes: vec![
            SignatureScheme::ECDSA_NISTP256_SHA256,
            SignatureScheme::ML_DSA_65,
        ],
        last_scheme: pq_scheme_seen.clone(),
    });
    let pq_client = Arc::new(
        rustls::ClientConfig::builder_with_provider(default_pq_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(pq_verifier)
            .with_no_client_auth(),
    );
    let (group, _) = run_handshake(acceptor.clone(), pq_client).await;
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        *pq_scheme_seen.lock().unwrap(),
        Some(SignatureScheme::ML_DSA_65)
    );

    // 2. Classical-only client should receive ECDSA P-256.
    let classical_scheme_seen = Arc::new(Mutex::new(None));
    let classical_verifier = Arc::new(SchemeRecordingVerifier {
        schemes: vec![SignatureScheme::ECDSA_NISTP256_SHA256],
        last_scheme: classical_scheme_seen.clone(),
    });
    let classical_client = Arc::new(
        rustls::ClientConfig::builder_with_provider(default_pq_crypto_provider())
            .with_safe_default_protocol_versions()
            .unwrap()
            .dangerous()
            .with_custom_certificate_verifier(classical_verifier)
            .with_no_client_auth(),
    );
    let (group, _) = run_handshake(acceptor, classical_client).await;
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    assert_eq!(
        *classical_scheme_seen.lock().unwrap(),
        Some(SignatureScheme::ECDSA_NISTP256_SHA256)
    );
}
