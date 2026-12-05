use super::*;
use axum::{routing::get, Json, Router};
use futures_util::{stream, StreamExt};
use p256::ecdsa::{signature::Signer, Signature, SigningKey};
use p256::pkcs8::DecodePrivateKey;
use seekrit_core::{b64, policy::SignerJwk};
use serde_json::{json, Value};
use std::net::SocketAddr;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering::SeqCst};
use tokio::io::{AsyncReadExt, AsyncWriteExt};
use tokio::net::TcpStream;
use tokio_rustls::TlsConnector;

// The public mirror vendors this shared, synthetic cross-SDK resolve fixture.
const VECTORS: &str = include_str!("../../testdata/run-vectors.json");

fn signed_policy(fixture: &Value, port: u16) -> (String, String) {
    let jwk: Value = serde_json::from_str(fixture["publicKeyJwk"].as_str().unwrap()).unwrap();
    let pin = serde_json::from_value::<SignerJwk>(jwk.clone())
        .unwrap()
        .thumbprint();
    let private = fixture["token"]
        .as_str()
        .unwrap()
        .rsplit('.')
        .next()
        .unwrap();
    let key = SigningKey::from_pkcs8_der(&b64::decode(private).unwrap()).unwrap();
    let body = serde_json::to_vec(&json!({
        "v":2, "org":"org_test", "agent":"agt_fixture", "policy_version":1,
        "issued_at":policy::now_secs(), "expires_at":policy::now_secs()+3600,
        "rules":[{"host":"provider.test","methods":["POST"],"paths":["/allowed","/stream"],
            "https_ports":[port],"allow":["API_KEY"]}],
        "signer":{"kid":pin,"jwk":jwk}
    }))
    .unwrap();
    let sig: Signature = key.sign(&body);
    (
        format!(
            "ap1.{}.{}",
            b64::encode(&body),
            b64::encode(&sig.to_bytes())
        ),
        pin,
    )
}

async fn provider(ca: &Ca, expected: String, hits: Arc<AtomicUsize>) -> SocketAddr {
    let tls = TlsAcceptor::from(ca.server_config("provider.test").unwrap());
    let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
    let address = listener.local_addr().unwrap();
    tokio::spawn(async move {
        loop {
            let (socket, _) = listener.accept().await.unwrap();
            let (tls, expected, hits) = (tls.clone(), expected.clone(), hits.clone());
            tokio::spawn(async move {
                let tls = tls.accept(socket).await.unwrap();
                let svc = service_fn(move |req: Request<Incoming>| {
                    let expected = expected.clone();
                    let hits = hits.clone();
                    async move {
                        assert_eq!(req.headers()[header::AUTHORIZATION], expected.as_str());
                        assert!(req.headers().get(header::PROXY_AUTHORIZATION).is_none());
                        hits.fetch_add(1, SeqCst);
                        let body = if req.uri().path() == "/stream" {
                            axum::body::Body::from_stream(
                                stream::iter([Ok::<_, Infallible>(Bytes::from_static(b"ready\n"))])
                                    .chain(stream::pending()),
                            )
                        } else {
                            axum::body::Body::from(expected)
                        };
                        Ok::<_, Infallible>(Response::new(body))
                    }
                });
                let _ = http1::Builder::new()
                    .serve_connection(TokioIo::new(tls), svc)
                    .await;
            });
        }
    });
    address
}

struct Fixture {
    data: Value,
    registration: Value,
    addr: SocketAddr,
    outer_ca: Arc<Ca>,
    control: reqwest::Client,
    enabled: Arc<AtomicBool>,
    hits: Arc<AtomicUsize>,
    origin: String,
}

impl Fixture {
    async fn new(ttl: Duration) -> Self {
        let data: Value = serde_json::from_str(VECTORS).unwrap();
        let hits = Arc::new(AtomicUsize::new(0));
        let upstream_ca = Ca::ephemeral().unwrap();
        let expected = format!(
            "Bearer {}",
            data["expectedManagedValues"]["API_KEY"].as_str().unwrap()
        );
        let address = provider(&upstream_ca, expected, hits.clone()).await;
        let (bundle, pin) = signed_policy(&data, address.port());
        let enabled = Arc::new(AtomicBool::new(true));
        let policy_enabled = enabled.clone();
        let expected_auth = format!("Bearer {}", data["authToken"].as_str().unwrap());
        let resolve_auth = expected_auth.clone();
        let resolved = data["resolve"].clone();
        let app = Router::new()
            .route(
                "/v1/resolve",
                get(move |h: HeaderMap| async move {
                    assert_eq!(h[header::AUTHORIZATION], resolve_auth);
                    Json(resolved)
                }),
            )
            .route(
                "/v1/agents/agt_fixture/policy",
                get(move |h: HeaderMap| async move {
                    assert_eq!(h[header::AUTHORIZATION], expected_auth);
                    if policy_enabled.load(SeqCst) {
                        Ok(Json(json!({"bundle":bundle})))
                    } else {
                        Err(StatusCode::FORBIDDEN)
                    }
                }),
            );
        let api = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let api_url = format!("http://{}", api.local_addr().unwrap());
        tokio::spawn(async move {
            axum::serve(api, app).await.unwrap();
        });
        let mut service = HostedProxy::new().unwrap();
        service.ttl = ttl;
        let backend = Arc::get_mut(&mut service.backend).unwrap();
        backend.api_url = api_url;
        backend.make_upstream = Box::new(move || {
            // Only this synthetic provider maps to loopback. Production always uses EgressResolver.
            crate::upstream_client_builder(Arc::new(Egress::new(Default::default(), [])))
                .no_proxy()
                .resolve("provider.test", address)
                .add_root_certificate(reqwest::Certificate::from_pem(
                    upstream_ca.cert_pem().as_bytes(),
                )?)
                .build()
        });
        let listener = TcpListener::bind("127.0.0.1:0").await.unwrap();
        let addr = listener.local_addr().unwrap();
        let outer_ca = Arc::new(Ca::ephemeral().unwrap());
        let tls = TlsAcceptor::from(outer_ca.server_config("localhost").unwrap());
        tokio::spawn(serve(listener, tls, Arc::new(service)));
        let control = reqwest::Client::builder()
            .no_proxy()
            .resolve("localhost", addr)
            .add_root_certificate(
                reqwest::Certificate::from_pem(outer_ca.cert_pem().as_bytes()).unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap();
        Self {
            data,
            addr,
            control,
            outer_ca,
            enabled,
            hits,
            origin: format!("https://provider.test:{}", address.port()),
            registration: json!({"orgId":"org_test","agentId":"agt_fixture","signerThumbprint":pin}),
        }
    }

    fn host(&self) -> String {
        format!("https://localhost:{}", self.addr.port())
    }
    async fn register(&self, config: &Value) -> reqwest::Response {
        self.control
            .post(format!("{}/v1/sessions", self.host()))
            .bearer_auth(self.data["token"].as_str().unwrap())
            .json(config)
            .send()
            .await
            .unwrap()
    }
    async fn create(&self) -> Value {
        let resp = self.register(&self.registration).await;
        assert_eq!(resp.status(), StatusCode::CREATED);
        assert_eq!(resp.headers()[header::CACHE_CONTROL], "no-store");
        resp.json().await.unwrap()
    }
    fn agent(&self, login: &Value, trust: &Value) -> reqwest::Client {
        reqwest::Client::builder()
            .proxy(
                reqwest::Proxy::https(self.host())
                    .unwrap()
                    .basic_auth("agent", login["proxyPassword"].as_str().unwrap()),
            )
            .add_root_certificate(
                reqwest::Certificate::from_pem(self.outer_ca.cert_pem().as_bytes()).unwrap(),
            )
            .add_root_certificate(
                reqwest::Certificate::from_pem(trust["caCertificate"].as_str().unwrap().as_bytes())
                    .unwrap(),
            )
            .timeout(Duration::from_secs(5))
            .build()
            .unwrap()
    }
    fn post(&self, agent: &reqwest::Client, path: &str) -> reqwest::RequestBuilder {
        agent
            .post(format!("{}{path}", self.origin))
            .header(header::AUTHORIZATION, "Bearer {{seekrit:API_KEY}}")
    }
    async fn revoke(&self, password: &Value) {
        let res = self
            .control
            .delete(format!("{}/v1/session", self.host()))
            .bearer_auth(password.as_str().unwrap())
            .send()
            .await
            .unwrap();
        assert_eq!(res.status(), StatusCode::NO_CONTENT);
    }
    async fn connect_status(&self, authorization: &str) -> String {
        let mut roots = rustls::RootCertStore::empty();
        use rustls::pki_types::{pem::PemObject, CertificateDer};
        roots
            .add(CertificateDer::from_pem_slice(self.outer_ca.cert_pem().as_bytes()).unwrap())
            .unwrap();
        let cfg = rustls::ClientConfig::builder_with_provider(Arc::new(
            rustls::crypto::ring::default_provider(),
        ))
        .with_safe_default_protocol_versions()
        .unwrap()
        .with_root_certificates(roots)
        .with_no_client_auth();
        let mut tls = TlsConnector::from(Arc::new(cfg))
            .connect(
                "localhost".try_into().unwrap(),
                TcpStream::connect(self.addr).await.unwrap(),
            )
            .await
            .unwrap();
        let req = format!(
            "CONNECT provider.test:443 HTTP/1.1\r\nHost: provider.test:443\r\n{authorization}\r\n"
        );
        tls.write_all(req.as_bytes()).await.unwrap();
        let mut buf = [0u8; 1024];
        let n = tls.read(&mut buf).await.unwrap();
        String::from_utf8_lossy(&buf[..n]).into_owned()
    }
}

#[tokio::test]
async fn hosted_https_proxy_substitutes_isolates_and_revokes_open_streams() {
    let f = Fixture::new(SESSION_TTL).await;
    assert!(f
        .connect_status("")
        .await
        .contains("407 Proxy Authentication Required"));
    assert!(f
        .connect_status("Proxy-Authorization: Basic YWdlbnQ6d3Jvbmc=\r\n")
        .await
        .contains("407"));
    for (key, value) in [
        ("orgId", "org_other"),
        ("agentId", "agt_other"),
        (
            "signerThumbprint",
            "AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA",
        ),
    ] {
        let mut bad = f.registration.clone();
        bad[key] = json!(value);
        assert_eq!(f.register(&bad).await.status(), StatusCode::FORBIDDEN);
    }
    let one = f.create().await;
    let two = f.create().await;
    assert_ne!(one["caCertificate"], two["caCertificate"]);
    assert_ne!(one["proxyPassword"], two["proxyPassword"]);
    assert!(f
        .post(&f.agent(&one, &two), "/allowed")
        .send()
        .await
        .is_err());
    let agent = f.agent(&one, &one);
    let body = f
        .post(&agent, "/allowed")
        .send()
        .await
        .unwrap()
        .text()
        .await
        .unwrap();
    assert_eq!(
        body,
        format!("Bearer {}", crate::redact::DEFAULT_PLACEHOLDER)
    );
    assert_eq!(
        f.post(&agent, "/other").send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(
        f.post(&agent, "/allowed")
            .header("x-extra", "{{seekrit:DATABASE_URL}}")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::FORBIDDEN
    );
    assert!(agent.get("https://unlisted.test/").send().await.is_err());
    assert!(agent.get("https://127.0.0.1/").send().await.is_err());
    f.enabled.store(false, SeqCst);
    assert_eq!(
        f.post(&agent, "/allowed").send().await.unwrap().status(),
        StatusCode::FORBIDDEN
    );
    assert_eq!(f.hits.load(SeqCst), 1);
    f.enabled.store(true, SeqCst);
    let mut open = f.post(&agent, "/stream").send().await.unwrap();
    assert_eq!(
        open.chunk().await.unwrap().unwrap(),
        Bytes::from_static(b"ready\n")
    );
    f.revoke(&one["proxyPassword"]).await;
    assert!(!matches!(
        timeout(Duration::from_secs(2), open.chunk()).await.unwrap(),
        Ok(Some(_))
    ));
    assert!(f
        .post(&f.agent(&one, &one), "/allowed")
        .send()
        .await
        .is_err());
    assert_eq!(
        f.post(&f.agent(&two, &two), "/allowed")
            .send()
            .await
            .unwrap()
            .status(),
        StatusCode::OK
    );
    assert_eq!(f.hits.load(SeqCst), 3);
}

#[tokio::test]
async fn expired_password_closes_an_open_tunnel() {
    let f = Fixture::new(Duration::from_secs(2)).await;
    let session = f.create().await;
    let agent = f.agent(&session, &session);
    let mut open = f.post(&agent, "/stream").send().await.unwrap();
    assert!(open.chunk().await.unwrap().is_some());
    assert!(!matches!(
        timeout(Duration::from_secs(3), open.chunk()).await.unwrap(),
        Ok(Some(_))
    ));
    assert!(f
        .post(&f.agent(&session, &session), "/allowed")
        .send()
        .await
        .is_err());
    assert_eq!(f.hits.load(SeqCst), 1);
}

// Also run in the Linux CI leg with an HTTPS-proxy capable curl and Node 24.
#[tokio::test(flavor = "multi_thread", worker_threads = 2)]
#[ignore = "requires curl with HTTPS-proxy support and Node 24"]
async fn launcher_and_curl_use_https_proxy_environment() {
    use std::fs;
    use std::process::Command;
    let f = Fixture::new(SESSION_TTL).await;
    let mut nonce = [0; 12];
    getrandom::fill(&mut nonce).unwrap();
    let dir = std::env::temp_dir().join(format!("seekrit-hosted-{}", b64::encode(&nonce)));
    fs::create_dir(&dir).unwrap();
    let outer = dir.join("outer.pem");
    fs::write(&outer, f.outer_ca.cert_pem()).unwrap();
    let session_dir = dir.join("session");
    let launcher = |command| {
        let mut node = Command::new("node");
        node.arg(concat!(env!("CARGO_MANIFEST_DIR"), "/hosted/session.mjs"))
            .arg(command)
            .arg(&session_dir)
            .env("NODE_EXTRA_CA_CERTS", &outer)
            .env("SEEKRIT_HOSTED_ORIGIN", f.host())
            .env("SEEKRIT_ORG_ID", "org_test")
            .env("SEEKRIT_AGENT_ID", "agt_fixture")
            .env(
                "SEEKRIT_SIGNER_THUMBPRINT",
                f.registration["signerThumbprint"].as_str().unwrap(),
            )
            .env_remove("SEEKRIT_TOKEN");
        if command == "create" {
            node.env("SEEKRIT_TOKEN", f.data["token"].as_str().unwrap());
        }
        let output = node.output().unwrap();
        assert!(
            output.status.success(),
            "{}",
            String::from_utf8_lossy(&output.stderr)
        );
        assert!(!String::from_utf8_lossy(&output.stdout).contains("skp_"));
    };
    launcher("create");
    let config = fs::read_to_string(session_dir.join("proxy.env")).unwrap();
    assert!(!config.contains("skt_"));
    let proxy = config
        .lines()
        .next()
        .unwrap()
        .strip_prefix("HTTPS_PROXY=")
        .unwrap();
    let curl = || {
        Command::new("curl")
            .args([
                "-q",
                "--fail",
                "--silent",
                "--show-error",
                "--max-time",
                "8",
                "--request",
                "POST",
                "--header",
                "Authorization: Bearer {{seekrit:API_KEY}}",
                "--proxy-cacert",
            ])
            .arg(&outer)
            .arg("--cacert")
            .arg(session_dir.join("ca.pem"))
            .arg(format!("{}/allowed", f.origin))
            .env_remove("https_proxy")
            .env_remove("ALL_PROXY")
            .env_remove("all_proxy")
            .env_remove("SEEKRIT_TOKEN")
            .env("HTTPS_PROXY", proxy)
            .env("NO_PROXY", "")
            .env("no_proxy", "")
            .output()
            .unwrap()
    };
    let ok = curl();
    assert!(
        ok.status.success(),
        "{}",
        String::from_utf8_lossy(&ok.stderr)
    );
    assert_eq!(
        String::from_utf8(ok.stdout).unwrap(),
        format!("Bearer {}", crate::redact::DEFAULT_PLACEHOLDER)
    );
    launcher("revoke");
    assert!(!curl().status.success());
    assert_eq!(f.hits.load(SeqCst), 1);
    fs::remove_dir_all(dir).unwrap();
}
