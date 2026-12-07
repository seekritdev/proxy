//! The in-memory secret store and the startup loader.
//!
//! Plaintext lives only here, in this process — exactly the trust boundary
//! `apps/run` occupies, except the proxy is long-lived. Values are wrapped in
//! `Zeroizing<String>` so they are scrubbed from memory on drop. Loading is
//! **fail-closed**: if the token is bad, the API is unreachable, or any layer
//! fails to decrypt, startup errors out rather than serving a proxy that would
//! forward unsubstituted placeholders.
//!
//! The one exception is opt-in: with `[cache] enabled = true`, an unreachable
//! API falls back to the last-known-good response instead of refusing to start
//! (see `main.rs`). A *refused* resolve still fails closed.

use std::collections::BTreeMap;

use seekrit_core::crypto::{secret_aad, TokenKey};
use seekrit_core::interpolate::interpolate_secrets;
use zeroize::Zeroizing;

/// A fatal startup failure. Printed to stderr; the process then exits non-zero.
#[derive(Debug)]
pub enum StartupError {
    Token(String),
    Resolve(String),
    Decrypt(String),
    /// A `${OTHER_SECRET}` reference could not be expanded (a cycle, or an
    /// unbounded expansion) — fail closed rather than serve a wrong value.
    Reference(String),
}

impl std::fmt::Display for StartupError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            StartupError::Token(m) => write!(f, "invalid service token: {m}"),
            StartupError::Resolve(m) => write!(f, "could not resolve secrets: {m}"),
            StartupError::Decrypt(m) => write!(f, "could not decrypt secrets: {m}"),
            StartupError::Reference(m) => write!(f, "could not expand secret references: {m}"),
        }
    }
}

impl std::error::Error for StartupError {}

/// Resolved secret name → decrypted value (zeroized on drop). Defined in the
/// decision core so the hosted engine holds values in the same type.
pub use seekrit_proxy_core::store::SecretStore;

/// Fetch `/v1/resolve` and decrypt every layer into a [`SecretStore`], applying
/// the same precedence as `seekrit-run`: groups first, then the app env on top.
/// `${OTHER_SECRET}` references are expanded over the merged set afterwards, so
/// a placeholder never yields a half-resolved value.
pub async fn load(
    client: &reqwest::Client,
    api_url: &str,
    token: &str,
) -> Result<SecretStore, StartupError> {
    let body = crate::resolve::fetch_body(client, api_url, token).await?;
    decode(&body, token)
}

/// Decrypt a resolve response body into a [`SecretStore`]. Split out from
/// [`load`] so the same code path serves a live response and a cached one —
/// there is no second decryption path to keep in step.
pub fn decode(body: &str, token: &str) -> Result<SecretStore, StartupError> {
    // Recover the token's private key first (cheap, fails fast before network).
    let key = TokenKey::parse(token).map_err(|e| StartupError::Token(e.to_string()))?;

    let resolved = crate::resolve::parse(body)?;

    // Merged plaintext, before reference expansion. Held in plain `String`s only
    // for the length of this function (`decrypt_secret` returns one anyway);
    // everything that outlives it goes into the `Zeroizing` store below.
    let mut merged: BTreeMap<String, String> = BTreeMap::new();
    // Layers arrive lowest precedence first (groups → app); later writes win.
    for layer in &resolved.layers {
        let dek = key
            .open_layer(resolved.scope.org_id.as_deref(), layer)
            .map_err(|e| StartupError::Decrypt(e.to_string()))?;
        for secret in &layer.secrets {
            let aad = secret_aad(&layer.environment_id, &secret.name);
            let value = dek
                .decrypt_secret(&secret.ciphertext, &aad)
                .map_err(|e| StartupError::Decrypt(e.to_string()))?;
            merged.insert(secret.name.clone(), value);
        }
        // `dek` zeroizes itself as the loop iteration ends.
    }

    let expanded =
        interpolate_secrets(&merged).map_err(|e| StartupError::Reference(e.to_string()))?;
    Ok(SecretStore::from_zeroizing(
        expanded
            .values
            .into_iter()
            .map(|(name, value)| (name, Zeroizing::new(value))),
    ))
}
