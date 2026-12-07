//! `seekrit-proxy-core`: every decision `seekrit-proxy` makes, with none of its I/O.
//!
//! The proxy swaps `{{seekrit:NAME}}` placeholders in a workload's outbound
//! requests for decrypted secrets, under a default-deny allowlist, and scrubs any
//! value the upstream echoes back. There are two proxies that must answer those
//! questions identically: the self-hosted binary (`apps/proxy`, tokio + hyper +
//! rustls) and the seekrit-hosted one, which runs this crate as WebAssembly
//! inside a Durable Object behind a TypeScript shell that owns the sockets. So
//! the answers live here, once:
//!
//! - [`substitute`] — finding and replacing placeholders, fail-closed;
//! - [`redact`] — the incremental response scanner;
//! - [`policy`] — rules and bundles (re-exported from `seekrit-core`, never
//!   forked), the injection [`policy::Gate`], and the host/port decisions;
//! - [`store`] — the zeroizing secret store;
//! - [`mint`] (feature `mint`) — the interception CA and per-host leaves, as DER.
//!
//! **What must stay out**: tokio, hyper, axum, reqwest, rustls, any socket, file
//! or clock, and `ring` (or anything else with a C build). Time arrives as an
//! argument; randomness only through `getrandom`, which the WASM embedder backs.
//! `crates/seekrit-proxy-wasm` builds this for `wasm32-unknown-unknown` in CI, so
//! a dependency that cannot cross that line fails there rather than in a
//! Durable Object.
//!
//! **Values never appear in errors or logs** — only names. Every error type here
//! carries a secret's name, a kind, or a parser's description of a non-secret
//! input (a bundle, a rule, a host).

pub mod policy;
pub mod redact;
pub mod store;
pub mod substitute;

#[cfg(feature = "mint")]
pub mod mint;
