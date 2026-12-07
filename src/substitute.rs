//! The substitution engine — `{{seekrit:NAME}}` → value, fail-closed.
//!
//! Lives in [`seekrit_proxy_core::substitute`], the decision core this binary
//! shares with the hosted proxy (which runs it as WebAssembly), so the two can
//! never disagree on what a placeholder means. Re-exported here so the data
//! planes and the tests keep their `crate::substitute` paths.

pub use seekrit_proxy_core::substitute::*;
