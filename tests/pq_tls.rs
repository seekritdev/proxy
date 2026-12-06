//! Post-quantum TLS on both of the proxy's legs, checked against an independent
//! implementation.
//!
//! `src/tls.rs` builds X25519MLKEM768 from RustCrypto ML-KEM and *ring* X25519.
//! A hybrid that only ever talks to itself proves nothing — swap the two halves
//! of the shared secret and both ends still agree — so every handshake here has
//! rustls' **aws-lc-rs** hybrid on the other side, restricted to that one group
//! so a fallback cannot make a broken hybrid look like a pass.
//!
//! - interception leg: the proxy's minted-leaf `ServerConfig` vs an aws-lc client
//! - upstream leg: `tls::client_config` vs an aws-lc server
//! - both at once: an aws-lc agent `CONNECT`s through the forward proxy to an
//!   aws-lc upstream, and both hops report X25519MLKEM768
//! - and the classical fallbacks, including no HelloRetryRequest on the way down
//!
//! Not built on Windows (see the dev-dependency note in Cargo.toml).
#![cfg(not(windows))]

use std::convert::Infallible;
use std::sync::atomic::{AtomicUsize, Ordering::SeqCst};
use std::sync::{Arc, Mutex};

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::Full;
use hyper::body::Incoming;
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Request, Response};
use hyper_util::rt::TokioIo;
use rustls::crypto::{aws_lc_rs, CryptoProvider};
use rustls::pki_types::{CertificateDer, PrivateKeyDer, PrivatePkcs8KeyDer, ServerName};
use rustls::{ClientConfig, HandshakeKind, NamedGroup, RootCertStore, ServerConfig};
use seekrit_proxy::ca::Ca;
use seekrit_proxy::config::Config;
use seekrit_proxy::forward::{self, ForwardState};
use seekrit_proxy::secrets::SecretStore;
use seekrit_proxy::tls;
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::{TlsAcceptor, TlsConnector};

/// aws-lc-rs speaking **only** X25519MLKEM768: a handshake with it succeeds
/// only if the hybrid interoperates.
fn aws_lc_pq_only() -> Arc<CryptoProvider> {
    Arc::new(CryptoProvider {
        kx_groups: vec![aws_lc_rs::kx_group::X25519MLKEM768],
        ..aws_lc_rs::default_provider()
    })
}

/// *ring* with classical groups only: a peer that has never heard of ML-KEM.
fn ring_classical() -> Arc<CryptoProvider> {
    #[allow(deprecated)]
    let ring = rustls::crypto::ring::default_provider();
    Arc::new(CryptoProvider {
        kx_groups: vec![
            rustls::crypto::ring::kx_group::X25519,
            rustls::crypto::ring::kx_group::SECP256R1,
        ],
        ..ring
    })
}

fn temp_ca() -> Ca {
    static SEQ: AtomicUsize = AtomicUsize::new(0);
    let dir = std::env::temp_dir().join(format!(
        "seekrit-proxy-pq-{}-{}",
        std::process::id(),
        SEQ.fetch_add(1, SeqCst)
    ));
    std::fs::create_dir_all(&dir).unwrap();
    Ca::load_or_generate(
        dir.join("ca.pem").to_str().unwrap(),
        dir.join("ca-key.pem").to_str().unwrap(),
    )
    .unwrap()
}

fn roots_from_pem(pem: &str) -> RootCertStore {
    let der = rustls::pki_types::pem::PemObject::from_pem_slice(pem.as_bytes()).unwrap();
    let mut roots = RootCertStore::empty();
    roots.add(der).unwrap();
    roots
}

/// A self-signed upstream identity for `host` and the root store that trusts it.
fn upstream_identity(
    host: &str,
) -> (
    CertificateDer<'static>,
    PrivateKeyDer<'static>,
    RootCertStore,
) {
    let key = rcgen::KeyPair::generate().unwrap();
    let cert = rcgen::CertificateParams::new(vec![host.to_string()])
        .unwrap()
        .self_signed(&key)
        .unwrap();
    let der = cert.der().clone();
    let mut roots = RootCertStore::empty();
    roots.add(der.clone()).unwrap();
    let key = PrivateKeyDer::Pkcs8(PrivatePkcs8KeyDer::from(key.serialize_der()));
    (der, key, roots)
}

fn server_config(
    provider: Arc<CryptoProvider>,
    cert: CertificateDer<'static>,
    key: PrivateKeyDer<'static>,
) -> Arc<ServerConfig> {
    Arc::new(
        ServerConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_no_client_auth()
            .with_single_cert(vec![cert], key)
            .unwrap(),
    )
}

fn plain_client_config(provider: Arc<CryptoProvider>, roots: RootCertStore) -> Arc<ClientConfig> {
    Arc::new(
        ClientConfig::builder_with_provider(provider)
            .with_safe_default_protocol_versions()
            .unwrap()
            .with_root_certificates(roots)
            .with_no_client_auth(),
    )
}

/// What each end negotiated.
#[derive(Debug)]
struct Negotiated {
    server_group: NamedGroup,
    client_group: NamedGroup,
    client_kind: HandshakeKind,
}

/// One TLS handshake over an in-memory pipe.
async fn handshake(server: Arc<ServerConfig>, client: Arc<ClientConfig>, sni: &str) -> Negotiated {
    let (c, s) = tokio::io::duplex(64 * 1024);
    let sni = ServerName::try_from(sni.to_string()).unwrap();
    let (client, server) = tokio::join!(
        TlsConnector::from(client).connect(sni, c),
        TlsAcceptor::from(server).accept(s),
    );
    let (client, server) = (
        client.expect("client handshake"),
        server.expect("server handshake"),
    );
    let group = |g: Option<&'static dyn rustls::crypto::SupportedKxGroup>| g.unwrap().name();
    Negotiated {
        server_group: group(server.get_ref().1.negotiated_key_exchange_group()),
        client_group: group(client.get_ref().1.negotiated_key_exchange_group()),
        client_kind: client.get_ref().1.handshake_kind().unwrap(),
    }
}

#[tokio::test]
async fn interception_leg_negotiates_x25519mlkem768_with_an_independent_client() {
    let ca = temp_ca();
    let server = ca.server_config("api.example.test").unwrap();
    let client = plain_client_config(aws_lc_pq_only(), roots_from_pem(ca.cert_pem()));

    let n = handshake(server, client, "api.example.test").await;
    assert_eq!(n.server_group, NamedGroup::X25519MLKEM768);
    assert_eq!(n.client_group, NamedGroup::X25519MLKEM768);
    // The client led with the hybrid share, so no retry was needed.
    assert_eq!(n.client_kind, HandshakeKind::Full);
}

#[tokio::test]
async fn interception_leg_still_serves_classical_clients() {
    let ca = temp_ca();
    let server = ca.server_config("api.example.test").unwrap();
    let client = plain_client_config(ring_classical(), roots_from_pem(ca.cert_pem()));

    let n = handshake(server, client, "api.example.test").await;
    assert_eq!(n.server_group, NamedGroup::X25519);
    assert_eq!(n.client_kind, HandshakeKind::Full);
}

#[tokio::test]
async fn upstream_leg_negotiates_x25519mlkem768_with_an_independent_server() {
    let (cert, key, roots) = upstream_identity("upstream.test");
    let server = server_config(aws_lc_pq_only(), cert, key);
    let client = Arc::new(tls::client_config_with_roots(roots));

    let n = handshake(server, client, "upstream.test").await;
    assert_eq!(n.server_group, NamedGroup::X25519MLKEM768);
    assert_eq!(n.client_group, NamedGroup::X25519MLKEM768);
    assert_eq!(n.client_kind, HandshakeKind::Full);
}

#[tokio::test]
async fn upstream_leg_falls_back_to_x25519_without_a_retry() {
    let (cert, key, roots) = upstream_identity("upstream.test");
    let server = server_config(ring_classical(), cert, key);
    let client = Arc::new(tls::client_config_with_roots(roots));

    let n = handshake(server, client, "upstream.test").await;
    assert_eq!(n.client_group, NamedGroup::X25519);
    // The hybrid's X25519 half rode along as its own key share, so a classical
    // server answered it directly — not with a HelloRetryRequest.
    assert_eq!(n.client_kind, HandshakeKind::Full);
}

#[test]
fn upstream_leg_offers_the_hybrid_first_and_alpn_like_reqwest() {
    let config = tls::client_config();
    let groups: Vec<_> = config
        .crypto_provider()
        .kx_groups
        .iter()
        .map(|g| g.name())
        .collect();
    assert_eq!(
        groups,
        [
            NamedGroup::X25519MLKEM768,
            NamedGroup::X25519,
            NamedGroup::secp256r1,
            NamedGroup::secp384r1
        ]
    );
    assert_eq!(
        config.alpn_protocols,
        [b"h2".to_vec(), b"http/1.1".to_vec()]
    );
    // The production clients build with it.
    seekrit_proxy::api_client().unwrap();
}

/// The upstream's view: which group it negotiated, and the credential it got.
#[derive(Clone, Default)]
struct Seen(Arc<Mutex<Option<(NamedGroup, String)>>>);

/// An HTTPS upstream on aws-lc-rs, hybrid only, that records what it saw.
async fn spawn_pq_upstream(seen: Seen) -> (std::net::SocketAddr, RootCertStore) {
    let (cert, key, roots) = upstream_identity("upstream.test");
    let acceptor = TlsAcceptor::from(server_config(aws_lc_pq_only(), cert, key));
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let addr = listener.local_addr().unwrap();
    tokio::spawn(async move {
        while let Ok((tcp, _)) = listener.accept().await {
            let (acceptor, seen) = (acceptor.clone(), seen.clone());
            tokio::spawn(async move {
                let Ok(tls) = acceptor.accept(tcp).await else {
                    return;
                };
                let group = tls
                    .get_ref()
                    .1
                    .negotiated_key_exchange_group()
                    .unwrap()
                    .name();
                let svc = service_fn(move |req: Request<Incoming>| {
                    let auth = req
                        .headers()
                        .get("authorization")
                        .and_then(|v| v.to_str().ok())
                        .unwrap_or("")
                        .to_string();
                    *seen.0.lock().unwrap() = Some((group, auth));
                    async { Ok::<_, Infallible>(Response::new(Full::new(Bytes::from("ok")))) }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    (addr, roots)
}

#[tokio::test]
async fn both_legs_negotiate_x25519mlkem768_through_the_forward_proxy() {
    let seen = Seen::default();
    let (upstream, upstream_roots) = spawn_pq_upstream(seen.clone()).await;
    let ca = temp_ca();
    let agent_roots = roots_from_pem(ca.cert_pem());

    let cfg = format!(
        "[forward]\nlisten='127.0.0.1:0'\n[[forward.host]]\nmatch='upstream.test'\nallow=['TEST_KEY']\nhttps_ports=[{}]\n",
        upstream.port()
    );
    let config = Config::from_toml(&cfg).unwrap();
    // The production upstream TLS config, pointed at the test upstream's root.
    let client = reqwest::Client::builder()
        .use_preconfigured_tls(tls::client_config_with_roots(upstream_roots))
        .resolve("upstream.test", upstream)
        .build()
        .unwrap();
    let state = ForwardState {
        egress: Arc::new(seekrit_proxy::egress::Egress::from_config(&config)),
        config: Arc::new(config),
        store: Arc::new(ArcSwap::from_pointee(SecretStore::from_values([(
            "TEST_KEY".to_string(),
            "s3cr3t-value".to_string(),
        )]))),
        client,
        ca: Arc::new(ca),
        metrics: Arc::new(seekrit_proxy::telemetry::Metrics::new()),
        policy: None,
        sessions: Arc::new(seekrit_proxy::tasks::SessionResolver::new(None, None)),
        ratchet: None,
        activity: None,
        approvals: None,
    };
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let proxy = listener.local_addr().unwrap();
    tokio::spawn(forward::serve(
        listener,
        state,
        std::future::pending::<()>(),
    ));

    // The agent: CONNECT, then TLS with an aws-lc client that only speaks the
    // hybrid, then one HTTP/1.1 request carrying a placeholder.
    let authority = format!("upstream.test:{}", upstream.port());
    let mut tcp = TcpStream::connect(proxy).await.unwrap();
    tcp.write_all(format!("CONNECT {authority} HTTP/1.1\r\nHost: {authority}\r\n\r\n").as_bytes())
        .await
        .unwrap();
    let mut head = Vec::new();
    while !head.ends_with(b"\r\n\r\n") {
        let mut b = [0u8; 1];
        tcp.read_exact(&mut b).await.unwrap();
        head.push(b[0]);
    }
    assert!(
        head.starts_with(b"HTTP/1.1 200"),
        "{}",
        String::from_utf8_lossy(&head)
    );

    let agent = TlsConnector::from(plain_client_config(aws_lc_pq_only(), agent_roots));
    let mut tls = agent
        .connect(ServerName::try_from("upstream.test").unwrap(), tcp)
        .await
        .expect("agent ↔ proxy handshake");
    assert_eq!(
        tls.get_ref()
            .1
            .negotiated_key_exchange_group()
            .unwrap()
            .name(),
        NamedGroup::X25519MLKEM768
    );
    tls.write_all(
        format!(
            "GET /v1/x HTTP/1.1\r\nHost: {authority}\r\nAuthorization: Bearer {{{{seekrit:TEST_KEY}}}}\r\nConnection: close\r\n\r\n"
        )
        .as_bytes(),
    )
    .await
    .unwrap();
    let mut response = Vec::new();
    tls.read_to_end(&mut response).await.unwrap();
    let response = String::from_utf8_lossy(&response);
    assert!(response.starts_with("HTTP/1.1 200"), "{response}");

    // The proxy ↔ upstream hop was post-quantum too, and carried the secret.
    let (group, auth) = seen.0.lock().unwrap().clone().expect("upstream reached");
    assert_eq!(group, NamedGroup::X25519MLKEM768);
    assert_eq!(auth, "Bearer s3cr3t-value");
}
