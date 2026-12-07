//! The in-memory secret store: resolved name → decrypted value.
//!
//! Plaintext lives only here, in the process (or WASM instance) that will inject
//! it. Values are `Zeroizing<String>` so they are scrubbed from memory on drop,
//! and nothing here ever formats a value — the only things a store tells anyone
//! are names and counts.
//!
//! How a store is *filled* is the embedder's business: the self-hosted proxy
//! decrypts a `/v1/resolve` response (`apps/proxy/src/secrets.rs`), the hosted
//! engine receives values over its byte ABI. Both end up here.

use std::collections::HashMap;

use zeroize::Zeroizing;

/// Resolved secret name → decrypted value (zeroized on drop).
#[derive(Default)]
pub struct SecretStore {
    map: HashMap<String, Zeroizing<String>>,
}

impl SecretStore {
    /// Build a store from already-resolved name/value pairs, verbatim — no
    /// reference expansion. This is the seam integration tests construct
    /// through, and where any non-resolve source plugs in.
    pub fn from_values<I: IntoIterator<Item = (String, String)>>(pairs: I) -> Self {
        SecretStore {
            map: pairs
                .into_iter()
                .map(|(k, v)| (k, Zeroizing::new(v)))
                .collect(),
        }
    }

    /// Build a store from values that are already in zeroizing buffers, so no
    /// plain `String` copy exists on the way in.
    pub fn from_zeroizing<I: IntoIterator<Item = (String, Zeroizing<String>)>>(pairs: I) -> Self {
        SecretStore {
            map: pairs.into_iter().collect(),
        }
    }

    /// The decrypted value for `name`, if present.
    pub fn get(&self, name: &str) -> Option<&str> {
        self.map.get(name).map(|z| z.as_str())
    }

    pub fn len(&self) -> usize {
        self.map.len()
    }

    pub fn is_empty(&self) -> bool {
        self.map.is_empty()
    }

    /// The resolved names (for a startup summary log — never the values).
    pub fn names(&self) -> impl Iterator<Item = &str> {
        self.map.keys().map(String::as_str)
    }
}

/// Names only: a store that ends up in a `{:?}` must not print its contents.
impl std::fmt::Debug for SecretStore {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let mut names: Vec<&str> = self.names().collect();
        names.sort_unstable();
        f.debug_struct("SecretStore")
            .field("names", &names)
            .finish()
    }
}
