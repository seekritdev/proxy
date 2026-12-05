//! TLS forward proxy for remote workloads. A trusted launcher delegates one
//! environment token and pins the signer of one agent's published policy.
//! Each workload receives an expiring proxy password and its own public CA.

use std::collections::HashMap;
use std::convert::Infallible;
use std::sync::{Arc, Mutex};
use std::time::Duration;

use arc_swap::ArcSwap;
use bytes::Bytes;
use http_body_util::{BodyExt, Limited};
use hyper::body::Incoming;
use hyper::header::{self, HeaderMap, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::{TokioIo, TokioTimer};
use serde::Deserialize;
use sha2::{Digest, Sha256};
use tokio::net::TcpListener;
use tokio::sync::{watch, OwnedSemaphorePermit, Semaphore};
use tokio::time::{sleep_until, timeout, Instant};
use tokio_rustls::TlsAcceptor;
use zeroize::Zeroizing;

use crate::ca::Ca;
use crate::config::Config;
use crate::egress::Egress;
use crate::forward::{self, full, text, Body, ForwardState};
use crate::policy::{self, PolicyStore};
use crate::{resolve, secrets};

const SESSION_TTL: Duration = Duration::from_secs(15 * 60);
const IO_TIMEOUT: Duration = Duration::from_secs(10);
const MAX_SESSIONS: usize = 128;

#[derive(Deserialize)]
#[serde(rename_all = "camelCase", deny_unknown_fields)]
struct Registration {
    org_id: String,
    agent_id: String,
    signer_thumbprint: String,
}

impl Registration {
    fn config(&self) -> Option<Config> {
        let identifier = |s: &str| {
            !s.is_empty()
                && s.len() <= 128
                && s.bytes()
                    .all(|b| b.is_ascii_alphanumeric() || matches!(b, b'_' | b'-'))
        };
        if !identifier(&self.org_id)
            || !identifier(&self.agent_id)
            || !identifier(&self.signer_thumbprint)
            || self.signer_thumbprint.len() != 43
        {
            return None;
        }
        Config::from_toml(&format!(
            "[forward]\nunmatched_host_policy = 'deny'\n[policy]\nsource = 'server'\norg = '{}'\nagent = '{}'\nsigners = ['{}']",
            self.org_id, self.agent_id, self.signer_thumbprint
        )).ok()
    }
}

struct Backend {
    api_url: String,
    api: reqwest::Client,
    egress: Arc<Egress>,
    make_upstream: Box<dyn Fn() -> reqwest::Result<reqwest::Client> + Send + Sync>,
    metrics: Arc<crate::telemetry::Metrics>,
}

pub(crate) struct Session {
    backend: Arc<Backend>,
    config: Arc<Config>,
    token: Zeroizing<String>,
    agent: String,
    ca: Arc<Ca>,
    upstream: reqwest::Client,
    deadline: Instant,
    revoked: watch::Sender<bool>,
    tunnels: Arc<Semaphore>,
}

impl Session {
    fn active(&self) -> bool {
        !*self.revoked.borrow() && Instant::now() < self.deadline
    }

    pub(crate) async fn closed(&self) {
        let mut revoked = self.revoked.subscribe();
        tokio::select! {
            _ = revoked.wait_for(|revoked| *revoked) => (),
            _ = sleep_until(self.deadline) => (),
        }
    }

    /// Resolve against live grants and verify the current signed bundle before
    /// each request, including subsequent requests on a reused CONNECT tunnel.
    pub(crate) async fn authorized_state(&self) -> Result<ForwardState, StatusCode> {
        if !self.active() {
            return Err(StatusCode::FORBIDDEN);
        }
        let Backend { api_url, api, .. } = self.backend.as_ref();
        let (resolved, fetched) = tokio::join!(
            resolve::fetch_body(api, api_url, &self.token),
            policy::fetch(api, api_url, &self.token, &self.agent, None),
        );
        let body = resolved.map_err(|e| {
            if e.may_fall_back() {
                StatusCode::SERVICE_UNAVAILABLE
            } else {
                StatusCode::FORBIDDEN
            }
        })?;
        let bundle = fetched
            .map_err(|e| {
                if e.may_fall_back() {
                    StatusCode::SERVICE_UNAVAILABLE
                } else {
                    StatusCode::FORBIDDEN
                }
            })?
            .ok_or(StatusCode::FORBIDDEN)?;
        let resolved = resolve::parse(&body).map_err(|_| StatusCode::FORBIDDEN)?;
        if resolved.scope.org_id.as_deref() != self.config.policy.org.as_deref() {
            return Err(StatusCode::FORBIDDEN);
        }
        let snapshot = policy::accept(
            &bundle.envelope,
            &self.config.policy,
            &self.agent,
            policy::now_secs(),
        )
        .map_err(|_| StatusCode::FORBIDDEN)?;
        let store =
            secrets::decode_resolved(resolved, &self.token).map_err(|_| StatusCode::FORBIDDEN)?;
        if !self.active() {
            return Err(StatusCode::FORBIDDEN);
        }
        Ok(ForwardState {
            config: self.config.clone(),
            store: Arc::new(ArcSwap::from_pointee(store)),
            ca: self.ca.clone(),
            client: self.upstream.clone(),
            egress: self.backend.egress.clone(),
            metrics: self.backend.metrics.clone(),
            policy: Some(Arc::new(PolicyStore::new(
                self.agent.clone(),
                vec![(self.agent.clone(), snapshot)],
            ))),
            sessions: Arc::new(crate::tasks::SessionResolver::new(None, None)),
            ratchet: None,
            activity: None,
            approvals: None,
        })
    }
}

pub(crate) struct Tunnel {
    pub(crate) session: Arc<Session>,
    _session_permit: OwnedSemaphorePermit,
    _service_permit: OwnedSemaphorePermit,
}

/// Path placeholders and URL normalization can change the operation. Verify
/// the exact URL the HTTP client will send against this session's signed rules.
pub(crate) fn permits_target(
    state: &ForwardState,
    url: &reqwest::Url,
    method: &Method,
    injected: &std::collections::BTreeSet<String>,
) -> bool {
    let Some(snapshot) = state.policy.as_ref().and_then(|p| p.snapshot(None)) else {
        return false;
    };
    let Some(rules) = snapshot.active_rules(policy::now_secs()) else {
        return false;
    };
    let Some(host) = url.host_str() else {
        return false;
    };
    let port = seekrit_core::policy::Transport::https(url.port().unwrap_or(443));
    url.scheme() == "https"
        && rules
            .find(host, Some(port), method.as_str(), url.path())
            .is_some_and(|(_, rule)| injected.is_subset(&rule.allow))
}

/// Process-local session registry. Only a digest of the agent-facing password is stored.
pub struct HostedProxy {
    backend: Arc<Backend>,
    sessions: Mutex<HashMap<[u8; 32], Arc<Session>>>,
    registrations: Semaphore,
    tunnels: Arc<Semaphore>,
    ttl: Duration,
}

impl HostedProxy {
    pub fn new() -> reqwest::Result<Self> {
        let egress = Arc::new(Egress::new(Default::default(), []));
        let resolver = egress.clone();
        Ok(Self {
            backend: Arc::new(Backend {
                api_url: resolve::DEFAULT_API_URL.into(),
                api: reqwest::Client::builder()
                    .no_proxy()
                    .redirect(reqwest::redirect::Policy::none())
                    .timeout(IO_TIMEOUT)
                    .build()?,
                make_upstream: Box::new(move || {
                    crate::upstream_client_builder(resolver.clone())
                        .no_proxy()
                        .connect_timeout(IO_TIMEOUT)
                        .build()
                }),
                egress,
                metrics: Arc::new(crate::telemetry::Metrics::new()),
            }),
            sessions: Mutex::new(HashMap::new()),
            registrations: Semaphore::new(8),
            tunnels: Arc::new(Semaphore::new(32)),
            ttl: SESSION_TTL,
        })
    }

    async fn register(self: &Arc<Self>, req: Request<Incoming>) -> Response<Body> {
        let Some(token) = bearer(req.headers()) else {
            return text(StatusCode::UNAUTHORIZED, "service token required");
        };
        let Ok(_slot) = self.registrations.try_acquire() else {
            return busy();
        };
        if self.sessions.lock().unwrap().len() >= MAX_SESSIONS {
            return busy();
        }
        if seekrit_core::crypto::service_token_auth(token).is_err()
            || seekrit_core::crypto::TokenKey::parse(token).is_err()
        {
            return text(
                StatusCode::UNAUTHORIZED,
                "a full v2 service token is required",
            );
        }
        let token = Zeroizing::new(token.to_owned());
        let Ok(Ok(collected)) =
            timeout(IO_TIMEOUT, Limited::new(req.into_body(), 4096).collect()).await
        else {
            return text(StatusCode::BAD_REQUEST, "invalid registration body");
        };
        let Ok(reg) = serde_json::from_slice::<Registration>(&collected.to_bytes()) else {
            return text(
                StatusCode::BAD_REQUEST,
                "expected orgId, agentId and signerThumbprint",
            );
        };
        let Some(config) = reg.config() else {
            return text(StatusCode::BAD_REQUEST, "invalid agent configuration");
        };
        let Ok(ca) = Ca::ephemeral() else {
            return text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not create session CA",
            );
        };
        let Ok(upstream) = (self.backend.make_upstream)() else {
            return text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not create upstream client",
            );
        };
        let session = Arc::new(Session {
            backend: self.backend.clone(),
            config: Arc::new(config),
            token,
            agent: reg.agent_id,
            ca: Arc::new(ca),
            upstream,
            deadline: Instant::now() + self.ttl,
            revoked: watch::channel(false).0,
            tunnels: Arc::new(Semaphore::new(16)),
        });
        if let Err(status) = session.authorized_state().await {
            return text(status, "session authorization failed");
        }
        let mut random = Zeroizing::new([0u8; 32]);
        if getrandom::fill(random.as_mut()).is_err() {
            return text(
                StatusCode::INTERNAL_SERVER_ERROR,
                "could not create session password",
            );
        }
        let password = format!("skp_{}", seekrit_core::b64::encode(random.as_ref()));
        let digest = password_digest(&password);
        {
            let mut sessions = self.sessions.lock().unwrap();
            if sessions.len() >= MAX_SESSIONS {
                return busy();
            }
            sessions.insert(digest, session.clone());
        }
        let registry = Arc::downgrade(self);
        let deadline = session.deadline;
        tokio::spawn(async move {
            sleep_until(deadline).await;
            if let Some(registry) = registry.upgrade() {
                registry.sessions.lock().unwrap().remove(&digest);
            }
        });
        let payload = serde_json::json!({
            "proxyPassword": password, "caCertificate": session.ca.cert_pem(),
            "expiresAt": policy::now_secs() + deadline.saturating_duration_since(Instant::now()).as_secs() as i64,
        });
        Response::builder()
            .status(StatusCode::CREATED)
            .header(header::CONTENT_TYPE, "application/json")
            .header(header::CACHE_CONTROL, "no-store")
            .body(full(Bytes::from(payload.to_string())))
            .unwrap()
    }

    async fn dispatch(
        self: Arc<Self>,
        req: Request<Incoming>,
    ) -> Result<Response<Body>, Infallible> {
        if req.method() == Method::CONNECT {
            let credential = single(req.headers(), "proxy-authorization").and_then(|v| {
                crate::substitute::basic_credential("proxy-authorization", v.as_bytes())
            });
            let session = credential
                .as_ref()
                .and_then(|(_, decoded)| decoded.strip_prefix("agent:"))
                .and_then(|p| {
                    self.sessions
                        .lock()
                        .unwrap()
                        .get(&password_digest(p))
                        .cloned()
                })
                .filter(|s| s.active());
            let Some(session) = session else {
                let mut res = text(
                    StatusCode::PROXY_AUTHENTICATION_REQUIRED,
                    "proxy session required",
                );
                res.headers_mut().insert(
                    header::PROXY_AUTHENTICATE,
                    HeaderValue::from_static("Basic realm=\"seekrit\""),
                );
                return Ok(res);
            };
            let Ok(permit) = session.tunnels.clone().try_acquire_owned() else {
                return Ok(busy());
            };
            let Ok(global) = self.tunnels.clone().try_acquire_owned() else {
                return Ok(busy());
            };
            return Ok(match session.authorized_state().await {
                Ok(state) => forward::handle_connect(
                    req,
                    state,
                    Some(Tunnel {
                        session,
                        _session_permit: permit,
                        _service_permit: global,
                    }),
                ),
                Err(status) => text(status, "session authorization failed"),
            });
        }
        if req.uri().authority().is_some() {
            return Ok(text(StatusCode::BAD_REQUEST, "use HTTPS CONNECT"));
        }
        Ok(
            match (req.method(), req.uri().path_and_query().map(|p| p.as_str())) {
                (&Method::POST, Some("/v1/sessions")) => self.register(req).await,
                (&Method::DELETE, Some("/v1/session")) => {
                    let session = bearer(req.headers())
                        .and_then(|p| self.sessions.lock().unwrap().remove(&password_digest(p)));
                    if let Some(session) = session.filter(|s| s.active()) {
                        session.revoked.send_replace(true);
                        Response::builder()
                            .status(StatusCode::NO_CONTENT)
                            .body(full(Bytes::new()))
                            .unwrap()
                    } else {
                        text(StatusCode::UNAUTHORIZED, "proxy session required")
                    }
                }
                _ => text(StatusCode::NOT_FOUND, "unknown endpoint"),
            },
        )
    }
}

fn password_digest(password: &str) -> [u8; 32] {
    Sha256::digest(password.as_bytes()).into()
}
fn single<'a>(headers: &'a HeaderMap, name: &str) -> Option<&'a HeaderValue> {
    let mut values = headers.get_all(name).iter();
    let first = values.next()?;
    values.next().is_none().then_some(first)
}
fn bearer(headers: &HeaderMap) -> Option<&str> {
    let (scheme, value) = single(headers, "authorization")?
        .to_str()
        .ok()?
        .split_once(' ')?;
    (scheme.eq_ignore_ascii_case("bearer") && !value.is_empty()).then_some(value)
}
fn busy() -> Response<Body> {
    text(
        StatusCode::TOO_MANY_REQUESTS,
        "hosted proxy capacity reached",
    )
}

/// The public port accepts only TLS. Both management calls and proxy Basic
/// authentication are inside this transport, including on the first CONNECT.
pub async fn serve(
    listener: TcpListener,
    tls: TlsAcceptor,
    proxy: Arc<HostedProxy>,
) -> std::io::Result<()> {
    let connections = Arc::new(Semaphore::new(512));
    loop {
        let permit = connections
            .clone()
            .acquire_owned()
            .await
            .expect("server semaphore stays open");
        let (tcp, _) = listener.accept().await?;
        let tls = tls.clone();
        let proxy = proxy.clone();
        tokio::spawn(async move {
            let _permit = permit;
            let Ok(Ok(stream)) = timeout(IO_TIMEOUT, tls.accept(tcp)).await else {
                return;
            };
            let svc = service_fn(move |req| proxy.clone().dispatch(req));
            let _ = http1::Builder::new()
                .timer(TokioTimer::new())
                .header_read_timeout(IO_TIMEOUT)
                .max_buf_size(32768)
                .serve_connection(TokioIo::new(stream), svc)
                .with_upgrades()
                .await;
        });
    }
}

#[cfg(test)]
mod tests;
