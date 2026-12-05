//! The forward-proxy + TLS-interception data plane (the `HTTPS_PROXY` model).
//!
//! A workload sets `HTTPS_PROXY=http://127.0.0.1:PORT` and trusts our CA. Then:
//!
//! - **HTTPS** arrives as `CONNECT host:443`. For a host with a rule we hijack
//!   the tunnel, terminate TLS with a leaf cert minted for that host (so we can
//!   read the plaintext request), substitute `{{seekrit:NAME}}`, and re-originate
//!   a real TLS request to the upstream. Hosts without a rule are blind-tunneled
//!   (default) or refused (`deny`) — we never MITM traffic we have no reason to.
//! - **HTTP** arrives as an absolute-form request (`GET http://host/…`). No TLS;
//!   we substitute (for ruled hosts) and forward.
//!
//! A rule names a host *and* the ports on it — HTTPS on 443 unless it lists
//! `https_ports` / `http_ports`. A ruled host on any other port (or over
//! cleartext, unless listed) is refused, never intercepted and never
//! blind-tunnelled: the same name on another port is another service, and
//! letting it through would turn the port number into a way around the rule.
//!
//! Every destination on this plane is chosen by the agent, so it is also the
//! plane that needs [`crate::egress`]: a rule permitting `evil.test` is a route
//! to the instance-metadata service the moment that name resolves there. The
//! address check runs on the `CONNECT` target, on an absolute-form host, and on
//! the far end of a blind tunnel.
//!
//! The substitution engine, secret store, allowlist, and response redaction are
//! shared with the reverse proxy; only the transport differs. Same default-deny
//! guarantee: a secret is only ever injected toward a host whose rule lists it,
//! and the same scrub on the way back, so an upstream that echoes a credential
//! cannot return it to the workload through either plane.

use std::collections::BTreeSet;
use std::convert::Infallible;
use std::sync::Arc;

use arc_swap::ArcSwap;
use bytes::Bytes;
use futures_util::StreamExt;
use http_body_util::combinators::BoxBody;
use http_body_util::{BodyExt, Full, Limited, StreamBody};
use hyper::body::{Frame, Incoming};
use hyper::header::{self, HeaderMap, HeaderName, HeaderValue};
use hyper::server::conn::http1;
use hyper::service::service_fn;
use hyper::upgrade::Upgraded;
use hyper::{Method, Request, Response, StatusCode};
use hyper_util::rt::TokioIo;
use tokio::net::{TcpListener, TcpStream};
use tokio_rustls::TlsAcceptor;
use tracing::{debug, info, warn};

use seekrit_core::policy::{Decision, Transport};

use crate::activity::{ActivityLog, Cell};
use crate::approval::{describe_refusal, ApprovalStore, Outcome};
use crate::config::{Config, UnmatchedPolicy};
use crate::policy::{now_secs, Gate, PolicyStore};
use crate::proxy::describe_operation;
use crate::ratchet::{RatchetStore, DEFAULT_SESSION};
use crate::secrets::SecretStore;
use crate::substitute::{substitute, substitute_header, Lookup, SubError};
use crate::tasks::SessionResolver;
use crate::telemetry::PLANE_FORWARD;
use crate::tickets::{ticket_from_headers, TICKET_HEADER};

type BoxError = Box<dyn std::error::Error + Send + Sync>;
pub(crate) type Body = BoxBody<Bytes, BoxError>;

/// Shared state for the forward listener. Cheap to clone.
#[derive(Clone)]
pub struct ForwardState {
    pub config: Arc<Config>,
    /// See [`crate::proxy::AppState::store`] — swapped in place on reconnect.
    pub store: Arc<ArcSwap<SecretStore>>,
    pub client: reqwest::Client,
    pub ca: Arc<crate::ca::Ca>,
    pub metrics: Arc<crate::telemetry::Metrics>,
    /// Server-delivered policy in `[policy] source = "server"` mode; `None` when
    /// the rules come from the config file.
    pub policy: Option<Arc<PolicyStore>>,
    /// Resolves whatever a request presented in `x-seekrit-ticket` — a local
    /// ticket or a task dispatched through the API.
    pub sessions: Arc<SessionResolver>,
    /// Trust ratchet, when `[ratchet]` is configured. Shared with the reverse
    /// plane: one run's state must not depend on which plane it used.
    pub ratchet: Option<Arc<RatchetStore>>,
    /// Aggregate decision counts, shared with the reverse plane — one ledger per
    /// proxy, so a review sees both planes' traffic together.
    pub activity: Option<Arc<ActivityLog>>,
    /// Which addresses this proxy may connect to. Also installed as
    /// [`Self::client`]'s DNS resolver, which is what pins a hostname's approved
    /// addresses to the ones actually dialled.
    pub egress: Arc<crate::egress::Egress>,
    /// Operations that stop for a human, when `[approval]` is configured. Shared
    /// with the reverse plane: an operator answers about an operation, not about
    /// whichever listener happened to carry it.
    pub approvals: Option<Arc<ApprovalStore>>,
}

impl ForwardState {
    /// Note one authorization outcome. Mirrors `note` in `proxy.rs`; kept as a
    /// method here because this plane's decisions all happen inside `authorize`.
    fn note(&self, host: &str, method: &str, decision: &'static str, rule_index: Option<usize>) {
        if let Some(log) = self.activity.as_ref() {
            log.record(
                Cell {
                    host: host.to_string(),
                    method: method.to_string(),
                    decision,
                    rule_index,
                },
                &[],
            );
        }
    }
}

/// Why the forward plane refused a request before it reached an upstream.
enum ForwardReject {
    /// The operation is not permitted (method, path, or no rule for this host).
    Operation(Decision),
    /// The host is ruled, but no rule covers the scheme and port the agent
    /// dialled. Separate from `Operation` so the refusal can name them — "this
    /// port" is useless in a log line that does not say which one.
    Port(Transport),
    /// Policy is configured but unusable: expired, or an unknown ticket/identity.
    NoPolicy(String),
    /// Withdrawn earlier in this run by the trust ratchet. Distinct from
    /// `Operation` because policy still permits it — the run does not.
    Ratchet(String),
}

impl ForwardReject {
    fn into_response(self, state: &ForwardState) -> Response<Body> {
        let (reason, message) = match self {
            ForwardReject::Operation(d) => (d.reason(), describe_operation(d)),
            ForwardReject::Port(t) => (Decision::PortNotAllowed.reason(), describe_port(t)),
            ForwardReject::NoPolicy(m) => ("policy_unavailable", m),
            ForwardReject::Ratchet(m) => ("ratchet_withdrawn", m),
        };
        warn!(reason, "denied: {message}");
        tracing::Span::current().record(seekrit_telemetry::attr::DENY_REASON, reason);
        state.metrics.record_request(PLANE_FORWARD, "denied");
        text(StatusCode::FORBIDDEN, &message)
    }
}

/// The 403 body for a scheme/port refusal: which one, and where the fix goes.
fn describe_port(transport: Transport) -> String {
    format!(
        "no rule for this host permits {transport} — a rule covers HTTPS on 443 unless its \
         https_ports / http_ports say otherwise"
    )
}

impl ForwardState {
    /// Does *anything* this deployment enforces mention this host? Decided at
    /// `CONNECT`, before a request (and so before its ticket) exists — see
    /// [`PolicyStore::covers_host_any`].
    fn intercepts(&self, host: &str) -> bool {
        match (self.fwd().rules.as_ref(), self.policy.as_ref()) {
            (Some(rules), _) => rules.covers_host(host),
            (None, Some(policy)) => policy.covers_host_any(host),
            (None, None) => false,
        }
    }

    /// Does any rule for this (ruled) host cover this scheme and port? Like
    /// [`Self::intercepts`], decided from the union of every configured agent,
    /// because a `CONNECT` carries no ticket; `authorize` then applies the
    /// specific agent's rules per request and can still refuse.
    fn permits_transport(&self, host: &str, transport: Transport) -> bool {
        match (self.fwd().rules.as_ref(), self.policy.as_ref()) {
            (Some(rules), _) => rules.permits_transport(host, transport),
            (None, Some(policy)) => policy.permits_transport_any(host, transport),
            (None, None) => false,
        }
    }

    /// Authorize one request on a ruled host, yielding the injection gate.
    ///
    /// Both planes ask the same question through the same evaluator; the
    /// differences are that here the path is the whole request path (there is no
    /// route prefix to strip), and the scheme and port are the agent's choice, so
    /// they are part of the question.
    async fn authorize(
        &self,
        host: &str,
        transport: Transport,
        method: &Method,
        path: &str,
        headers: &HeaderMap,
    ) -> Result<Gate, ForwardReject> {
        // Resolved before anything is borrowed from a policy snapshot, so the
        // one await here does not straddle a guard.
        let presented = ticket_from_headers(headers);
        let session = self.sessions.resolve(presented).await.map_err(|e| {
            self.note(host, method.as_str(), "policy_unavailable", None);
            ForwardReject::NoPolicy(e)
        })?;
        let scopes = session.as_ref().and_then(|s| s.scopes.as_ref());
        let session_key = presented.unwrap_or(DEFAULT_SESSION);
        let ratchet = self.ratchet.as_ref().map(|r| r.gate(session_key));

        // Hold the snapshot for as long as the rule borrowed from it is in use.
        let snapshot = match self.policy.as_ref() {
            Some(policy) => {
                let agent = session.as_ref().map(|s| s.agent.as_str());
                Some(policy.snapshot(agent).ok_or_else(|| {
                    self.note(host, method.as_str(), "policy_unavailable", None);
                    ForwardReject::NoPolicy(format!(
                        "no policy is loaded for agent {:?}",
                        agent.unwrap_or("<default>")
                    ))
                })?)
            }
            None => None,
        };
        let now = now_secs();
        let rules = match (self.fwd().rules.as_ref(), snapshot.as_ref()) {
            (Some(local), _) => local,
            (None, Some(snap)) => {
                let span = tracing::Span::current();
                span.record(seekrit_telemetry::attr::POLICY_VERSION, snap.version as i64);
                span.record(
                    seekrit_telemetry::attr::AGENT_IDENTITY,
                    snap.agent_id.as_str(),
                );
                snap.active_rules(now).ok_or_else(|| {
                    self.note(host, method.as_str(), "policy_unavailable", None);
                    ForwardReject::NoPolicy(format!(
                        "the policy published for this agent expired at {}; republish it",
                        snap.expires_at
                    ))
                })?
            }
            (None, None) => return Err(ForwardReject::NoPolicy("no policy is loaded".into())),
        };

        let rule = match rules.find(host, Some(transport), method.as_str(), path) {
            Some((index, rule)) => {
                tracing::Span::current().record(seekrit_telemetry::attr::POLICY_RULE, index as i64);
                rule
            }
            None => {
                let verdict = rules.evaluate(host, Some(transport), method.as_str(), path);
                self.note(
                    host,
                    method.as_str(),
                    verdict.decision.reason(),
                    verdict.rule_index,
                );
                if verdict.decision == Decision::PortNotAllowed {
                    return Err(ForwardReject::Port(transport));
                }
                return Err(ForwardReject::Operation(verdict.decision));
            }
        };

        // Policy permitted it; the ratchet may still have taken it away earlier
        // in this run. Overlay, applied after policy, only ever subtracting.
        if let Some(gate) = ratchet.as_ref() {
            tracing::Span::current()
                .record(seekrit_telemetry::attr::RATCHET_STATE, gate.state.as_str());
            if !gate.permits_host(host) {
                self.note(host, method.as_str(), "ratchet_withdrawn", None);
                return Err(ForwardReject::Ratchet(gate.describe_refusal(host)));
            }
        }
        let narrowed = ratchet.as_ref().map(|g| g.narrow(scopes));
        let effective = match narrowed.as_ref() {
            Some(inner) => inner.as_ref(),
            None => scopes,
        };
        let gate = Gate::new(rule, effective);

        // Permitted — so a declared protected event narrows the run now, before
        // the response exists. See the module comment in `ratchet.rs` for why
        // early rather than on response release.
        if let Some(store) = self.ratchet.as_ref() {
            if let Some(advance) = store.advance(session_key, host, method.as_str(), path) {
                tracing::info!(
                    state = %advance.state,
                    by = %advance.by,
                    "trust ratchet narrowed this run"
                );
            }
        }
        Ok(gate)
    }

    fn fwd(&self) -> &crate::config::ForwardConfig {
        self.config
            .forward
            .as_ref()
            .expect("forward listener started without [forward] config")
    }
}

/// Accept loop for the forward proxy. Runs until `shutdown` resolves.
pub async fn serve<F: std::future::Future<Output = ()>>(
    listener: TcpListener,
    state: ForwardState,
    shutdown: F,
) {
    let mut shutdown = std::pin::pin!(shutdown);
    loop {
        tokio::select! {
            _ = &mut shutdown => break,
            accepted = listener.accept() => {
                let (tcp, _peer) = match accepted {
                    Ok(x) => x,
                    Err(e) => { debug!("accept error: {e}"); continue; }
                };
                let st = state.clone();
                tokio::spawn(async move {
                    let io = TokioIo::new(tcp);
                    let svc = service_fn(move |req| outer(req, st.clone()));
                    if let Err(e) = http1::Builder::new()
                        .serve_connection(io, svc)
                        .with_upgrades()
                        .await
                    {
                        debug!("connection error: {e}");
                    }
                });
            }
        }
    }
}

/// First-hop dispatch: CONNECT (HTTPS) vs. absolute-form (HTTP).
async fn outer(req: Request<Incoming>, state: ForwardState) -> Result<Response<Body>, Infallible> {
    if req.method() == Method::CONNECT {
        Ok(handle_connect(req, state, None))
    } else {
        Ok(handle_absolute_http(req, state).await)
    }
}

/// Handle `CONNECT host:port`: establish the tunnel, then either MITM (ruled
/// host), blind-tunnel (unmatched + tunnel policy), or refuse (deny policy).
pub(crate) fn handle_connect(
    req: Request<Incoming>,
    state: ForwardState,
    hosted: Option<crate::hosted::Tunnel>,
) -> Response<Body> {
    let Some(authority) = req.uri().authority().cloned() else {
        return text(StatusCode::BAD_REQUEST, "CONNECT requires an authority");
    };
    let host = authority.host().to_ascii_lowercase();
    let port = authority.port_u16().unwrap_or(443);

    // A literal address never reaches a resolver, so this is the only place that
    // can catch `CONNECT 169.254.169.254:80`. A *hostname* passes here and is
    // enforced where it is resolved: the client's own resolver on the MITM path,
    // and `blind_tunnel` below. Both dial the addresses they approved, so there
    // is no second lookup for a rebind to land in.
    if let Err(e) = state.egress.check_literal(&host) {
        warn!(reason = "egress_blocked", "denied: {e}");
        state
            .metrics
            .record_request(PLANE_FORWARD, "egress_blocked");
        return text(StatusCode::FORBIDDEN, &e.to_string());
    }

    let is_ruled = state.intercepts(&host);
    if is_ruled {
        // A ruled host is ruled on the ports its rules name, not on every port
        // that answers to the name: `api.example.com:8443` is a different
        // service from `:443`, often an admin one. Refused here, with a reason,
        // rather than intercepted — a port that does not speak TLS would only
        // fail the handshake, and one that does would be refused per request
        // anyway. Never blind-tunnelled either: the host has rules, and a tunnel
        // past them would make the port the way around every one.
        let transport = Transport::https(port);
        if !state.permits_transport(&host, transport) {
            state.note(&host, "CONNECT", Decision::PortNotAllowed.reason(), None);
            return ForwardReject::Port(transport).into_response(&state);
        }
        // MITM: on upgrade, terminate TLS with a minted cert and serve.
        let st = state.clone();
        let host_c = host.clone();
        tokio::spawn(async move {
            match hyper::upgrade::on(req).await {
                Ok(upgraded) => {
                    if let Err(e) = mitm_serve(upgraded, host_c, port, st, hosted).await {
                        debug!("mitm connection ended: {e}");
                    }
                }
                Err(e) => debug!("CONNECT upgrade failed: {e}"),
            }
        });
        return established();
    }

    match state.fwd().unmatched {
        UnmatchedPolicy::Deny => text(
            StatusCode::FORBIDDEN,
            &format!("host {host:?} has no rule and unmatched_host_policy = deny"),
        ),
        UnmatchedPolicy::Tunnel => {
            // Blind-tunnel: never decrypt, just splice bytes to the real host.
            // Never decrypted is not never checked — an unruled host is exactly
            // where an agent would point a tunnel at something internal.
            let egress = state.egress.clone();
            tokio::spawn(async move {
                match hyper::upgrade::on(req).await {
                    Ok(upgraded) => {
                        if let Err(e) = blind_tunnel(upgraded, host, port, egress).await {
                            debug!("tunnel ended: {e}");
                        }
                    }
                    Err(e) => debug!("CONNECT upgrade failed: {e}"),
                }
            });
            established()
        }
    }
}

/// After the CONNECT tunnel is up: TLS-accept with the host's minted cert, then
/// serve HTTP over the decrypted stream, injecting into each request.
async fn mitm_serve(
    upgraded: Upgraded,
    host: String,
    port: u16,
    state: ForwardState,
    hosted: Option<crate::hosted::Tunnel>,
) -> Result<(), BoxError> {
    let server_config = state.ca.server_config(&host)?;
    let acceptor = TlsAcceptor::from(server_config);
    enum RequestState {
        Local(ForwardState),
        Hosted(Arc<crate::hosted::Session>),
    }
    let source = match &hosted {
        Some(tunnel) => RequestState::Hosted(tunnel.session.clone()),
        None => RequestState::Local(state),
    };
    let serve = async {
        let tls = acceptor.accept(TokioIo::new(upgraded)).await?;

        let host = Arc::new(host);
        let svc = service_fn(|req| {
            let host = host.clone();
            let source = &source;
            async move {
                let state = match source {
                    RequestState::Local(state) => state.clone(),
                    RequestState::Hosted(session) => match session.authorized_state().await {
                        Ok(current) => current,
                        Err(status) => {
                            return Ok::<_, Infallible>(text(
                                status,
                                "hosted session authorization failed",
                            ))
                        }
                    },
                };
                Ok(mitm_forward(
                    req,
                    host,
                    port,
                    state,
                    matches!(source, RequestState::Hosted(_)),
                )
                .await)
            }
        });
        http1::Builder::new()
            .serve_connection(TokioIo::new(tls), svc)
            .await?;
        Ok::<_, BoxError>(())
    };
    if let Some(tunnel) = hosted {
        tokio::select! { biased; () = tunnel.session.closed() => Ok(()), result = serve => result }
    } else {
        serve.await
    }
}

/// Splice an unmatched CONNECT tunnel straight to its destination, untouched.
///
/// The gate resolves the name and hands back the addresses it approved, and those
/// are what get dialled — resolving again here would hand a rebind exactly the
/// window this is meant to close.
async fn blind_tunnel(
    upgraded: Upgraded,
    host: String,
    port: u16,
    egress: Arc<crate::egress::Egress>,
) -> std::io::Result<()> {
    let addrs = egress
        .resolve(&host, port)
        .await
        .map_err(|e| std::io::Error::other(e.to_string()))?;
    let mut client = TokioIo::new(upgraded);
    let mut server = TcpStream::connect(&addrs[..]).await?;
    tokio::io::copy_bidirectional(&mut client, &mut server).await?;
    Ok(())
}

/// One decrypted HTTPS request on a MITM'd tunnel — inject and forward over TLS.
async fn mitm_forward(
    req: Request<Incoming>,
    host: Arc<String>,
    port: u16,
    state: ForwardState,
    hosted: bool,
) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let pq = parts
        .uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    // Only ruled hosts are intercepted, so policy must have something to say —
    // but *what* it says now depends on the method and path too, and on the
    // session ticket this request carries.
    let path = pq.split('?').next().unwrap_or("/");
    let gate = match state
        .authorize(
            host.as_str(),
            Transport::https(port),
            &parts.method,
            path,
            &parts.headers,
        )
        .await
    {
        Ok(gate) => gate,
        Err(rej) => return rej.into_response(&state),
    };

    let body_bytes = match read_limited(body, state.config.max_body).await {
        Ok(b) => b,
        Err(()) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    // Preserve a non-default port so non-443 HTTPS upstreams work.
    let base_url = if port == 443 {
        format!("https://{host}")
    } else {
        format!("https://{host}:{port}")
    };
    inject_and_forward(
        &state,
        parts.method,
        &base_url,
        &pq,
        &parts.headers,
        body_bytes,
        Some(&gate),
        host.as_str(),
        hosted,
    )
    .await
}

/// Handle an absolute-form HTTP proxy request (`GET http://host/…`).
async fn handle_absolute_http(req: Request<Incoming>, state: ForwardState) -> Response<Body> {
    let (parts, body) = req.into_parts();
    let uri = parts.uri.clone();

    let (Some(scheme), Some(host)) = (uri.scheme_str(), uri.host()) else {
        return text(
            StatusCode::BAD_REQUEST,
            "expected an absolute-form request — configure this as your HTTP proxy",
        );
    };
    if scheme != "http" {
        return text(
            StatusCode::BAD_REQUEST,
            "only http:// is handled here; https must arrive via CONNECT",
        );
    }
    let host = host.to_ascii_lowercase();
    // `GET http://169.254.169.254/latest/meta-data/` — the plainest form of the
    // attack, and one that consults no resolver at all.
    if let Err(e) = state.egress.check_literal(&host) {
        warn!(reason = "egress_blocked", "denied: {e}");
        state
            .metrics
            .record_request(PLANE_FORWARD, "egress_blocked");
        return text(StatusCode::FORBIDDEN, &e.to_string());
    }
    let authority = match uri.port_u16() {
        Some(p) => format!("{host}:{p}"),
        None => host.clone(),
    };
    let base_url = format!("http://{authority}");
    // Cleartext, so the port is only half of it: a ruled host reached over
    // `http://` puts whatever is substituted on the wire unencrypted, which is
    // why a rule covers no cleartext port unless it lists one in `http_ports`.
    let transport = Transport::http(uri.port_u16().unwrap_or(80));
    let pq = uri
        .path_and_query()
        .map(|p| p.as_str().to_string())
        .unwrap_or_else(|| "/".to_string());

    // Decide policy for this host. `gate = None` means blind pass-through.
    let gate: Option<Gate> = if state.intercepts(&host) {
        let path = pq.split('?').next().unwrap_or("/");
        match state
            .authorize(&host, transport, &parts.method, path, &parts.headers)
            .await
        {
            Ok(gate) => Some(gate),
            Err(rej) => return rej.into_response(&state),
        }
    } else {
        match state.fwd().unmatched {
            UnmatchedPolicy::Deny => {
                return text(
                    StatusCode::FORBIDDEN,
                    &format!("host {host:?} has no rule and unmatched_host_policy = deny"),
                )
            }
            UnmatchedPolicy::Tunnel => None,
        }
    };

    let body_bytes = match read_limited(body, state.config.max_body).await {
        Ok(b) => b,
        Err(()) => return text(StatusCode::PAYLOAD_TOO_LARGE, "request body too large"),
    };
    inject_and_forward(
        &state,
        parts.method,
        &base_url,
        &pq,
        &parts.headers,
        body_bytes,
        gate.as_ref(),
        &host,
        false,
    )
    .await
}

/// The shared inject-then-forward core. `gate = Some(..)` substitutes and audits;
/// `gate = None` forwards verbatim (blind pass-through of an unruled host).
#[allow(clippy::too_many_arguments)]
async fn inject_and_forward(
    state: &ForwardState,
    method: Method,
    base_url: &str,
    path_and_query: &str,
    in_headers: &HeaderMap,
    body: Bytes,
    gate: Option<&Gate>,
    audit_host: &str,
    hosted: bool,
) -> Response<Body> {
    // Continue the workload's trace when it sent one. On this plane the request
    // arrived through CONNECT + TLS interception, so `in_headers` are the real
    // decrypted request headers.
    let span = tracing::info_span!(
        "seekrit-proxy forward",
        "http.request.method" = %method,
        { seekrit_telemetry::attr::UPSTREAM_HOST } = %audit_host,
        { seekrit_telemetry::attr::SECRET_NAMES } = tracing::field::Empty,
        { seekrit_telemetry::attr::DENY_REASON } = tracing::field::Empty,
        { seekrit_telemetry::attr::REDACTION_COUNT } = tracing::field::Empty,
        "http.response.status_code" = tracing::field::Empty,
    );
    seekrit_telemetry::set_parent_context(&span, seekrit_telemetry::extract_context(in_headers));
    let _enter = span.enter();

    let store = state.store.load_full();
    let store = store.as_ref();
    let mut injected: BTreeSet<String> = BTreeSet::new();

    // 1. Path + query.
    let target_pq = match gate {
        Some(gate) => {
            let lookup = mk_lookup(gate, store);
            match substitute(path_and_query.as_bytes(), &lookup) {
                Ok(o) => {
                    injected.extend(o.names);
                    match String::from_utf8(o.bytes) {
                        Ok(s) => s,
                        Err(_) => {
                            return text(
                                StatusCode::BAD_REQUEST,
                                "path is not valid UTF-8 after substitution",
                            )
                        }
                    }
                }
                Err(e) => return deny(state, e),
            }
        }
        None => path_and_query.to_string(),
    };
    if !target_pq.starts_with('/') {
        return text(
            StatusCode::BAD_REQUEST,
            "an origin-form request path is required",
        );
    }
    let Ok(url) = reqwest::Url::parse(&format!("{base_url}{target_pq}")) else {
        return text(StatusCode::BAD_REQUEST, "invalid upstream URL");
    };
    // The HTTP client dials this parsed host. Check its canonical IP form even
    // when the CONNECT authority was originally spelled as a hostname.
    if let Err(e) = state
        .egress
        .check_literal(url.host_str().unwrap_or_default())
    {
        return text(StatusCode::FORBIDDEN, &e.to_string());
    }

    // 2. Headers.
    let mut fwd = HeaderMap::with_capacity(in_headers.len());
    for (name, value) in in_headers.iter() {
        if is_hop_by_hop(name) || *name == header::HOST || *name == header::CONTENT_LENGTH {
            continue;
        }
        // The session ticket is between the agent and this proxy.
        if name.as_str().eq_ignore_ascii_case(TICKET_HEADER) {
            continue;
        }
        let out = match gate {
            Some(gate) => {
                let lookup = mk_lookup(gate, store);
                match substitute_header(name.as_str(), value.as_bytes(), &lookup) {
                    Ok(o) => {
                        injected.extend(o.names);
                        o.bytes
                    }
                    Err(e) => return deny(state, e),
                }
            }
            None => value.as_bytes().to_vec(),
        };
        match HeaderValue::from_bytes(&out) {
            Ok(hv) => {
                fwd.insert(name.clone(), hv);
            }
            Err(_) => {
                return text(
                    StatusCode::BAD_REQUEST,
                    "a header became invalid after substitution",
                )
            }
        }
    }

    // 3. Body.
    let out_body = match gate {
        Some(gate) => {
            let lookup = mk_lookup(gate, store);
            match substitute(body.as_ref(), &lookup) {
                Ok(o) => {
                    injected.extend(o.names);
                    Bytes::from(o.bytes)
                }
                Err(e) => return deny(state, e),
            }
        }
        None => body,
    };

    if hosted && !crate::hosted::permits_target(state, &url, &method, &injected) {
        return text(
            StatusCode::FORBIDDEN,
            "published policy denies the resolved request",
        );
    }
    if !injected.is_empty() {
        info!(
            target: "seekrit_audit",
            %method,
            upstream = %audit_host,
            path = %path_and_query,
            secrets = ?injected,
            "injected secret(s) into request",
        );
        span.record(
            seekrit_telemetry::attr::SECRET_NAMES,
            injected.iter().cloned().collect::<Vec<_>>().join(","),
        );
        state.metrics.record_injections(audit_host, injected.len());
    }
    if let Some(log) = state.activity.as_ref() {
        // Outside the `injected.is_empty()` guard: a permitted request carrying no
        // placeholder still proves its rule is in use.
        //
        // `rule_index` is `None` on this plane because the matched index is not
        // threaded out of `authorize` — the review still sees the host and method,
        // and per-rule attribution for intercepted traffic is a follow-up.
        log.record(
            Cell {
                host: audit_host.to_string(),
                method: method.as_str().to_string(),
                decision: "allow",
                rule_index: None,
            },
            &injected.iter().cloned().collect::<Vec<_>>(),
        );
    }

    // Opt-in; see `Config::propagate_trace_upstream`. On the MITM plane the
    // upstream is whatever host the workload dialled, so the default-off
    // reasoning applies even more strongly here.
    if state.config.propagate_trace_upstream {
        seekrit_telemetry::inject_context(&seekrit_telemetry::current_context(), &mut fwd);
    }

    // The last moment before anything leaves this process — see the reverse
    // plane's copy of this block for why it sits after substitution.
    if let Some(approvals) = state.approvals.as_ref() {
        let path = path_and_query.split('?').next().unwrap_or("/");
        match approvals
            .gate(audit_host, method.as_str(), path, &injected)
            .await
        {
            Outcome::NotRequired => {}
            Outcome::Approved { waited, standing } => {
                info!(
                    target: "seekrit_audit",
                    %method,
                    upstream = %audit_host,
                    path = %path,
                    waited_ms = waited.as_millis() as u64,
                    standing,
                    "an operator approved a held request",
                );
            }
            refused => {
                let operation = approvals.describe(audit_host, method.as_str(), path);
                let message = describe_refusal(&refused, &operation);
                warn!(reason = "approval_refused", "denied: {message}");
                span.record(seekrit_telemetry::attr::DENY_REASON, "approval_refused");
                state
                    .metrics
                    .record_request(PLANE_FORWARD, "approval_refused");
                if let Some(log) = state.activity.as_ref() {
                    log.record(
                        Cell {
                            host: audit_host.to_string(),
                            method: method.as_str().to_string(),
                            decision: "approval_refused",
                            rule_index: None,
                        },
                        &[],
                    );
                }
                return text(StatusCode::FORBIDDEN, &message);
            }
        }
    }

    let started = std::time::Instant::now();
    let resp = match state
        .client
        .request(method, url)
        .headers(fwd)
        .body(out_body)
        .send()
        .await
    {
        Ok(r) => r,
        Err(e) => {
            state
                .metrics
                .record_request(PLANE_FORWARD, "upstream_error");
            return text(
                StatusCode::BAD_GATEWAY,
                &format!(
                    "upstream request failed: {}",
                    crate::describe_error(&e.without_url())
                ),
            );
        }
    };
    state
        .metrics
        .record_upstream_duration(audit_host, started.elapsed().as_secs_f64() * 1000.0);
    state.metrics.record_request(PLANE_FORWARD, "forwarded");
    span.record("http.response.status_code", resp.status().as_u16());

    let redactor = crate::redact::for_response(state.config.redaction.as_ref(), &injected, store);
    streaming_response(resp, redactor, state, audit_host, &span)
}

/// Build a lookup closure over the request's gate + the secret store
/// (default-deny).
fn mk_lookup<'a>(gate: &'a Gate, store: &'a SecretStore) -> impl Fn(&str) -> Lookup + 'a {
    move |name: &str| {
        if !gate.permits(name) {
            Lookup::Denied
        } else {
            match store.get(name) {
                Some(v) => Lookup::Value(v.to_string()),
                None => Lookup::Unknown,
            }
        }
    }
}

/// Stream a reqwest response back to the client (minus framing headers), scrubbed
/// of any credential this request injected.
///
/// `redactor = None` is the untouched path — no needles to look for, so the body
/// is forwarded exactly as it arrives.
fn streaming_response(
    resp: reqwest::Response,
    redactor: Option<Arc<crate::redact::Redactor>>,
    state: &ForwardState,
    audit_host: &str,
    span: &tracing::Span,
) -> Response<Body> {
    let status = resp.status();
    let resp_headers = resp.headers().clone();

    let mut headers = HeaderMap::with_capacity(resp_headers.len());
    for (name, value) in resp_headers.iter() {
        if is_hop_by_hop(name)
            || *name == header::CONTENT_LENGTH
            || *name == header::TRANSFER_ENCODING
        {
            continue;
        }
        headers.append(name.clone(), value.clone());
    }

    let body = match redactor {
        None => {
            let stream = resp
                .bytes_stream()
                .map(|r| r.map(Frame::data).map_err(|e| Box::new(e) as BoxError));
            BodyExt::boxed(StreamBody::new(stream))
        }
        Some(redactor) => {
            // Headers are scrubbed synchronously, while the span is still open —
            // the body's matches arrive after this function has returned, so they
            // report through the metric and the audit log instead.
            let header_hits = crate::redact::redact_headers(&redactor, &mut headers);
            if header_hits > 0 {
                span.record(seekrit_telemetry::attr::REDACTION_COUNT, header_hits as i64);
                state.metrics.record_redactions(audit_host, header_hits);
                crate::proxy::report_echo(audit_host, redactor.names());
            }
            let reporter = echo_reporter(
                state.metrics.clone(),
                audit_host.to_string(),
                redactor.as_ref(),
            );
            let stream =
                crate::redact::redacting_stream(resp.bytes_stream(), redactor.clone(), reporter)
                    .map(|r| r.map(Frame::data).map_err(|e| Box::new(e) as BoxError));
            BodyExt::boxed(StreamBody::new(stream))
        }
    };

    let mut out = Response::new(body);
    *out.status_mut() = status;
    *out.headers_mut() = headers;
    out
}

/// The `on_hit` callback for a streamed body on this plane. Mirrors the reverse
/// plane's: one audit line per response, a metric increment per match.
fn echo_reporter(
    metrics: Arc<crate::telemetry::Metrics>,
    host: String,
    redactor: &crate::redact::Redactor,
) -> impl Fn(usize) + Send + 'static {
    let names = redactor.names().to_vec();
    let reported = std::sync::atomic::AtomicBool::new(false);
    move |hits: usize| {
        metrics.record_redactions(&host, hits);
        if !reported.swap(true, std::sync::atomic::Ordering::Relaxed) {
            crate::proxy::report_echo(&host, &names);
        }
    }
}

async fn read_limited(body: Incoming, max: usize) -> Result<Bytes, ()> {
    match Limited::new(body, max).collect().await {
        Ok(c) => Ok(c.to_bytes()),
        Err(_) => Err(()),
    }
}

/// Refuse a request whose placeholder isn't allowed, recording it as a denial.
///
/// Denials are the security-significant event on this path: a workload asking
/// for a secret it has no claim to. They get a metric, a span field, and a log
/// line — the secret *name* in each, never the value.
fn deny(state: &ForwardState, e: SubError) -> Response<Body> {
    let reason = match e {
        SubError::Denied(_) => "not_allowed",
        SubError::Unknown(_) => "unknown_secret",
    };
    tracing::Span::current().record(seekrit_telemetry::attr::DENY_REASON, reason);
    state.metrics.record_request(PLANE_FORWARD, "denied");
    reject(e)
}

fn reject(e: SubError) -> Response<Body> {
    let (n, why) = match e {
        SubError::Denied(n) => (n, "is not allowed toward this upstream"),
        SubError::Unknown(n) => (n, "references a secret that is not available"),
    };
    warn!(secret = %n, "denied placeholder in forward request");
    text(
        StatusCode::FORBIDDEN,
        &format!("placeholder {{{{seekrit:{n}}}}} {why}"),
    )
}

/// `200 Connection Established` — the CONNECT tunnel is ready.
fn established() -> Response<Body> {
    Response::builder()
        .status(StatusCode::OK)
        .body(empty())
        .expect("valid response")
}

pub(crate) fn text(status: StatusCode, msg: &str) -> Response<Body> {
    Response::builder()
        .status(status)
        .body(full(Bytes::from(format!("seekrit-proxy: {msg}\n"))))
        .expect("valid response")
}

pub(crate) fn full(bytes: Bytes) -> Body {
    Full::new(bytes).map_err(|never| match never {}).boxed()
}

fn empty() -> Body {
    full(Bytes::new())
}

/// Hop-by-hop headers (RFC 7230 §6.1) must not be forwarded by a proxy.
fn is_hop_by_hop(name: &HeaderName) -> bool {
    matches!(
        name.as_str(),
        "connection"
            | "keep-alive"
            | "proxy-authenticate"
            | "proxy-authorization"
            | "te"
            | "trailer"
            | "transfer-encoding"
            | "upgrade"
    )
}
