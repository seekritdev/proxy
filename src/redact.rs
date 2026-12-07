//! Response redaction: the HTTP adapters over the shared core.
//!
//! The scanner itself — needles, encodings, the incremental hold-back that keeps
//! SSE flowing — is [`seekrit_proxy_core::redact`], the same code the hosted
//! proxy runs in WASM. What stays here is what touches this binary's transport:
//! an `axum::http::HeaderMap`, a `futures_util` body stream, and the
//! [`SecretStore`](crate::secrets::SecretStore) a redactor is built from. Read
//! the core module for why redaction works the way it does.

pub use seekrit_proxy_core::redact::*;

/// Build the redactor for one response, or `None` when there is nothing to scan
/// for.
///
/// The two data planes call this with the same arguments so a credential echo is
/// caught identically whether the workload reached the upstream through a route
/// prefix or through `HTTPS_PROXY`.
pub fn for_response(
    config: Option<&RedactionConfig>,
    injected: &std::collections::BTreeSet<String>,
    store: &crate::secrets::SecretStore,
) -> Option<std::sync::Arc<Redactor>> {
    let config = config?;
    let names = names_to_scan(config.scan, injected, store.names());
    Redactor::new(names, |n| store.get(n), config).map(std::sync::Arc::new)
}

/// Scrub response headers in place, returning how many values were replaced.
///
/// Headers matter as much as the body: a `Location:` redirect carrying the token
/// back as a query parameter, or a service that echoes the request's own
/// `Authorization` into a debug header, both land in the agent's context exactly
/// like a body would.
///
/// Rebuilt rather than patched in place so a multi-valued header (several
/// `Set-Cookie`s, say) keeps all of its values. A replacement that cannot be
/// expressed as a header value — only reachable through a custom `placeholder` —
/// drops the header rather than forwarding the echo.
pub fn redact_headers(redactor: &Redactor, headers: &mut axum::http::HeaderMap) -> usize {
    use axum::http::HeaderValue;

    let mut hits = 0;
    let mut changed = false;
    let mut rebuilt = axum::http::HeaderMap::with_capacity(headers.len());
    for (name, value) in headers.iter() {
        match scrub_header_value(redactor, value.as_bytes()) {
            HeaderScrub::Unchanged => {
                rebuilt.append(name.clone(), value.clone());
            }
            HeaderScrub::Replaced { bytes, hits: n } => {
                hits += n;
                changed = true;
                // The core only returns bytes it has checked are a legal value;
                // `from_bytes` failing here would be a disagreement between the
                // two rules, and dropping is the safe side of it.
                if let Ok(hv) = HeaderValue::from_bytes(&bytes) {
                    rebuilt.append(name.clone(), hv);
                }
            }
            HeaderScrub::Dropped { hits: n } => {
                hits += n;
                changed = true;
            }
        }
    }
    if changed {
        *headers = rebuilt;
    }
    hits
}

/// Wrap an upstream body stream so every chunk is scrubbed on its way out.
///
/// The redactor is shared (`Arc`) rather than borrowed because the stream
/// outlives the handler that built it: axum returns the response as soon as the
/// headers are ready and the body drains afterwards. That is also why `on_hit`
/// exists — by the time a body match happens, the request span has closed, so the
/// caller reports through a callback it captured rather than by recording a span
/// field that would go nowhere.
///
/// Errors from the upstream pass through untouched, and whatever the scanner is
/// holding at that moment is dropped with the stream: a truncated body that ends
/// mid-credential ends without it.
pub fn redacting_stream<S, E, F>(
    upstream: S,
    redactor: std::sync::Arc<Redactor>,
    on_hit: F,
) -> impl futures_util::Stream<Item = Result<bytes::Bytes, E>> + Send
where
    S: futures_util::Stream<Item = Result<bytes::Bytes, E>> + Send + 'static,
    E: Send + 'static,
    F: Fn(usize) + Send + 'static,
{
    use futures_util::StreamExt;

    // `done` distinguishes "upstream ended, still owe the carry" from "finished".
    struct State<S> {
        upstream: S,
        carry: Vec<u8>,
        done: bool,
    }

    futures_util::stream::unfold(
        (
            State {
                upstream: Box::pin(upstream),
                carry: Vec::new(),
                done: false,
            },
            redactor,
            on_hit,
        ),
        |(mut state, redactor, on_hit)| async move {
            loop {
                if state.done {
                    return None;
                }
                match state.upstream.next().await {
                    Some(Ok(chunk)) => {
                        let (out, hits) = redactor.push_into(&mut state.carry, &chunk);
                        if hits > 0 {
                            on_hit(hits);
                        }
                        // A chunk can scrub down to nothing (it was entirely a
                        // held prefix). Emitting an empty frame is legal but
                        // pointless, so pull again instead.
                        if out.is_empty() {
                            continue;
                        }
                        return Some((Ok(bytes::Bytes::from(out)), (state, redactor, on_hit)));
                    }
                    Some(Err(e)) => {
                        state.done = true;
                        return Some((Err(e), (state, redactor, on_hit)));
                    }
                    None => {
                        state.done = true;
                        let (out, hits) = redactor.finish_into(&mut state.carry);
                        if hits > 0 {
                            on_hit(hits);
                        }
                        if out.is_empty() {
                            return None;
                        }
                        return Some((Ok(bytes::Bytes::from(out)), (state, redactor, on_hit)));
                    }
                }
            }
        },
    )
}
