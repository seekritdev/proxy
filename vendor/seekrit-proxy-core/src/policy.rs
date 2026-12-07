//! Every allow/deny decision the proxy makes, in one place.
//!
//! Rules, bundles and the evaluator are [`seekrit_core::policy`]'s and are
//! re-exported here rather than forked: that module is also what the dashboard's
//! simulator is pinned to (`apps/proxy/testdata/policy-vectors.json`), so there
//! is exactly one matcher. What this module adds is the part of the decision that
//! used to live in the proxy's request handlers:
//!
//! - [`Gate`] — a matched rule's allowlist narrowed by session scopes, and the
//!   [`Lookup`] a placeholder resolves to under it;
//! - [`PolicySnapshot`] / [`accept_bundle`] — whether a signed bundle may be
//!   acted on here, and when it stops being usable;
//! - [`decide_host`] — what the forward plane does with a host before any
//!   request exists (intercept, refuse the port, tunnel, or deny);
//! - [`authorize`] — the per-request rule match;
//! - the operator-facing refusal texts, so both proxies say the same thing.
//!
//! None of it does I/O or reads a clock: time arrives as an argument.

use std::collections::BTreeSet;

pub use seekrit_core::policy::*;
use serde::Deserialize;

use crate::substitute::Lookup;

// ---------------------------------------------------------------------------
// The injection gate
// ---------------------------------------------------------------------------

/// The effective injection permission for one request: the matched rule's
/// allowlist, narrowed by any session-ticket scopes.
///
/// `ticket.scopes ∩ rule.allow` is computed here and nowhere else, so the reverse
/// and forward planes — and the hosted proxy — cannot drift on what a ticket
/// means. A ticket can only ever *narrow*: an orchestrator that asks for a scope
/// the published policy does not grant gets the policy's answer, not its own.
///
/// Owned rather than borrowed (a handful of short names) so it can outlive the
/// policy snapshot guard it was derived from — the forward plane builds it in one
/// function and injects in another.
#[derive(Debug, Clone)]
pub struct Gate {
    allow: BTreeSet<String>,
    scopes: Option<BTreeSet<String>>,
}

impl Gate {
    pub fn new(rule: &Rule, scopes: Option<&BTreeSet<String>>) -> Gate {
        Gate {
            allow: rule.allow.clone(),
            scopes: scopes.cloned(),
        }
    }

    /// Whether `name` may be injected into this request.
    pub fn permits(&self, name: &str) -> bool {
        if let Some(scopes) = &self.scopes {
            if !scopes.contains(name) {
                return false;
            }
        }
        self.allow.contains(name)
    }

    /// The names this request could inject, for a startup/debug log. Never values.
    pub fn names(&self) -> Vec<&str> {
        self.allow
            .iter()
            .filter(|n| self.permits(n))
            .map(String::as_str)
            .collect()
    }

    /// What a placeholder naming `name` resolves to: default-deny first, then the
    /// store. `get` is only consulted for a permitted name, so a refused
    /// placeholder never touches a value.
    pub fn lookup<'a>(&self, name: &str, get: impl FnOnce(&str) -> Option<&'a str>) -> Lookup {
        if !self.permits(name) {
            return Lookup::Denied;
        }
        match get(name) {
            Some(v) => Lookup::Value(v.to_string()),
            None => Lookup::Unknown,
        }
    }
}

// ---------------------------------------------------------------------------
// Server-delivered policy
// ---------------------------------------------------------------------------

/// The policy in force for one agent identity, plus what it came from.
#[derive(Debug)]
pub struct PolicySnapshot {
    pub rules: RuleSet,
    /// Agent identity id from the bundle (not the configured alias).
    pub agent_id: String,
    pub agent_slug: Option<String>,
    pub version: u32,
    /// Unix seconds. After this the snapshot permits nothing (fail closed).
    pub expires_at: i64,
    /// Thumbprint of the key that signed it, for logs and `/healthz`-style
    /// introspection. Operator-facing, never a secret.
    pub signer: String,
}

impl PolicySnapshot {
    pub fn from_bundle(bundle: &Bundle) -> PolicySnapshot {
        PolicySnapshot {
            rules: bundle.rule_set(),
            agent_id: bundle.agent.clone(),
            agent_slug: bundle.agent_slug.clone(),
            version: bundle.policy_version,
            expires_at: bundle.expires_at,
            signer: bundle.signer.kid.clone(),
        }
    }

    /// True once the bundle's own expiry has passed. An expired snapshot is kept
    /// (so the refusal can say *why*) but permits nothing.
    pub fn is_expired(&self, now: i64) -> bool {
        now >= self.expires_at
    }

    /// The rules to evaluate, or `None` when this snapshot has expired.
    pub fn active_rules(&self, now: i64) -> Option<&RuleSet> {
        if self.is_expired(now) {
            None
        } else {
            Some(&self.rules)
        }
    }
}

/// Verify an envelope end to end and turn it into a snapshot.
///
/// Every check that decides whether a deployment may act on a bundle happens
/// here: pinned signature, org/agent binding, expiry, and the ceiling. The error
/// is operator-facing text naming the cause; a bundle carries no secret values.
pub fn accept_bundle(
    envelope: &str,
    signers: &[String],
    org: Option<&str>,
    agent: Option<&str>,
    now: i64,
    ceiling: Option<&Ceiling>,
) -> Result<PolicySnapshot, String> {
    let bundle = verify_bundle(envelope, signers).map_err(|e| e.to_string())?;
    bundle
        .check_context(org, agent, now)
        .map_err(|e| e.to_string())?;
    let snapshot = PolicySnapshot::from_bundle(&bundle);
    if let Some(ceiling) = ceiling {
        snapshot.rules.check_ceiling(ceiling)?;
    }
    Ok(snapshot)
}

// ---------------------------------------------------------------------------
// Host-level decisions (the forward plane, before a request exists)
// ---------------------------------------------------------------------------

/// What the forward proxy does with a request to a host that has no rule.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum UnmatchedPolicy {
    /// Blind-tunnel it through untouched (no interception, no injection) so the
    /// workload's other traffic keeps working. The default.
    #[default]
    Tunnel,
    /// Refuse it (HTTP `403`). Strict mode: only allowlisted hosts are reachable.
    Deny,
}

/// The forward plane's answer for a destination, decided before any request on
/// it — so before any session ticket — exists.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum HostDecision {
    /// Some rule names this host (and, if a transport was given, this scheme and
    /// port): terminate TLS and authorize each request inside.
    Intercept,
    /// Rules name this host, but none on this scheme and port. Refused — never
    /// intercepted and never blind-tunnelled: the same name on another port is
    /// another service, and a tunnel past the rules would make the port the way
    /// around every one of them.
    PortNotAllowed,
    /// No rule names this host, and `unmatched_host_policy = tunnel`.
    Tunnel,
    /// No rule names this host, and `unmatched_host_policy = deny`.
    Deny,
}

/// Decide a destination from the union of every rule set in force.
///
/// The union, because a `CONNECT` carries no ticket: interception has to be
/// decided before anyone knows which agent is asking, and a host nobody
/// intercepts is a host nothing can enforce on. Per-request [`authorize`] then
/// applies the specific agent's rules and can still refuse.
///
/// `transport` is the scheme and port to check now, or `None` to defer the port
/// question to [`authorize`] (an absolute-form `http://` request, which arrives
/// already carrying its method and path).
pub fn decide_host(
    rule_sets: &[&RuleSet],
    host: &str,
    transport: Option<Transport>,
    unmatched: UnmatchedPolicy,
) -> HostDecision {
    if rule_sets.iter().any(|r| r.covers_host(host)) {
        return match transport {
            Some(t) if !rule_sets.iter().any(|r| r.permits_transport(host, t)) => {
                HostDecision::PortNotAllowed
            }
            _ => HostDecision::Intercept,
        };
    }
    match unmatched {
        UnmatchedPolicy::Tunnel => HostDecision::Tunnel,
        UnmatchedPolicy::Deny => HostDecision::Deny,
    }
}

/// Authorize one request: the first rule covering it, with its index, or the
/// verdict naming the constraint that refused it.
///
/// `transport` is `None` where the operator fixed the destination (a
/// reverse-proxy route), which no port rule narrows; see [`Transport`].
pub fn authorize<'r>(
    rules: &'r RuleSet,
    host: &str,
    transport: Option<Transport>,
    method: &str,
    path: &str,
) -> Result<(usize, &'r Rule), Verdict> {
    match rules.find(host, transport, method, path) {
        Some(found) => Ok(found),
        None => Err(rules.evaluate(host, transport, method, path)),
    }
}

// ---------------------------------------------------------------------------
// Refusal texts
// ---------------------------------------------------------------------------

/// The 403 body for an operation refusal.
///
/// Names the constraint that decided rather than saying "denied": a default-deny
/// policy fails in exactly the confusing direction, and an agent's operator is
/// usually reading this line in a log at 1am.
pub fn describe_operation(decision: Decision) -> String {
    match decision {
        Decision::Allow => "permitted".to_string(),
        Decision::NoRule => "no policy rule covers this upstream".to_string(),
        Decision::PortNotAllowed => {
            "this scheme or port is not permitted toward this upstream".to_string()
        }
        Decision::MethodNotAllowed => {
            "this method is not permitted toward this upstream".to_string()
        }
        Decision::PathNotAllowed => "this path is not permitted toward this upstream".to_string(),
        Decision::SecretNotAllowed => {
            "that secret is not permitted toward this upstream".to_string()
        }
    }
}

/// The 403 body for a scheme/port refusal: which one, and where the fix goes.
pub fn describe_port(transport: Transport) -> String {
    format!(
        "no rule for this host permits {transport} — a rule covers HTTPS on 443 unless its \
         https_ports / http_ports say otherwise"
    )
}

/// The 403 body for an unruled host under `unmatched_host_policy = deny`.
pub fn describe_unmatched(host: &str) -> String {
    format!("host {host:?} has no rule and unmatched_host_policy = deny")
}

// ---------------------------------------------------------------------------
// Rules from data
// ---------------------------------------------------------------------------

/// One rule as data, in the shape a signed bundle carries it (`BundleRule`).
///
/// For an embedder that holds operator-written rules rather than a signed
/// bundle — the hosted engine's equivalent of `[[forward.host]]`. Unknown keys
/// are refused: these rules are hand-written, and a misspelt `allow` would
/// otherwise parse as a rule that injects nothing.
#[derive(Debug, Clone, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct RuleSpec {
    pub host: String,
    #[serde(default)]
    pub methods: Vec<String>,
    #[serde(default)]
    pub paths: Vec<String>,
    #[serde(default)]
    pub allow: Vec<String>,
    #[serde(default)]
    pub https_ports: Option<Vec<u16>>,
    #[serde(default)]
    pub http_ports: Option<Vec<u16>>,
    #[serde(default)]
    pub label: Option<String>,
}

impl RuleSpec {
    /// The rule this spec describes, built exactly as [`Bundle::rule_set`] builds
    /// a bundle's. Port `0` is refused, as both loaders refuse it.
    pub fn into_rule(self) -> Result<Rule, String> {
        let https = self.https_ports.unwrap_or_default();
        let http = self.http_ports.unwrap_or_default();
        if https.contains(&0) || http.contains(&0) {
            return Err(format!("rule for {} lists port 0", self.host.trim()));
        }
        if self.host.trim().is_empty() {
            return Err("a rule needs a host".into());
        }
        let mut rule = Rule::new(
            &self.host,
            MethodSet::new(self.methods),
            PathSet::new(self.paths),
            self.allow.into_iter().collect(),
        )
        .with_ports(PortSet::new(https, http));
        rule.label = self.label;
        Ok(rule)
    }
}

/// A rule set from specs, in order (first match wins).
pub fn rule_set_from_specs(specs: Vec<RuleSpec>) -> Result<RuleSet, String> {
    specs
        .into_iter()
        .map(RuleSpec::into_rule)
        .collect::<Result<Vec<_>, _>>()
        .map(RuleSet::new)
}

#[cfg(test)]
mod tests {
    use super::*;

    fn rule(allow: &[&str]) -> Rule {
        Rule::new(
            "api.test",
            MethodSet::Any,
            PathSet::Any,
            allow.iter().map(|s| s.to_string()).collect(),
        )
    }

    #[test]
    fn a_ticket_can_only_narrow() {
        let rule = rule(&["KEY", "OTHER"]);
        // No ticket: the rule decides.
        let open = Gate::new(&rule, None);
        assert!(open.permits("KEY"));
        assert!(!open.permits("ABSENT"));
        // A ticket narrows to its scopes.
        let scopes: BTreeSet<String> = ["KEY".to_string()].into_iter().collect();
        let narrowed = Gate::new(&rule, Some(&scopes));
        assert!(narrowed.permits("KEY"));
        assert!(!narrowed.permits("OTHER"));
        assert_eq!(narrowed.names(), vec!["KEY"]);
        // A ticket asking for more than the policy grants gets the policy's answer.
        let greedy: BTreeSet<String> = ["ABSENT".to_string()].into_iter().collect();
        assert!(!Gate::new(&rule, Some(&greedy)).permits("ABSENT"));
    }

    #[test]
    fn lookup_is_deny_first_and_never_reads_a_refused_value() {
        let gate = Gate::new(&rule(&["KEY"]), None);
        assert!(matches!(
            gate.lookup("OTHER", |_| panic!("a refused name must not be looked up")),
            Lookup::Denied
        ));
        assert!(matches!(gate.lookup("KEY", |_| None), Lookup::Unknown));
        assert!(matches!(
            gate.lookup("KEY", |_| Some("v")),
            Lookup::Value(v) if v == "v"
        ));
    }

    fn snapshot(expires_at: i64) -> PolicySnapshot {
        PolicySnapshot {
            rules: RuleSet::new(vec![rule(&["KEY"])]),
            agent_id: "agt_1".into(),
            agent_slug: Some("nova".into()),
            version: 4,
            expires_at,
            signer: "kNc8".into(),
        }
    }

    #[test]
    fn an_expired_snapshot_permits_nothing() {
        let snap = snapshot(1_000);
        assert!(snap.active_rules(999).is_some());
        assert!(snap.is_expired(1_000));
        assert!(snap.active_rules(1_001).is_none());
    }

    #[test]
    fn host_decisions_cover_all_four_outcomes() {
        let ruled = RuleSet::new(vec![rule(&["KEY"])]);
        let sets = [&ruled];
        let https = |p| Some(Transport::https(p));
        assert_eq!(
            decide_host(&sets, "API.test", https(443), UnmatchedPolicy::Deny),
            HostDecision::Intercept
        );
        assert_eq!(
            decide_host(&sets, "api.test", https(8443), UnmatchedPolicy::Tunnel),
            HostDecision::PortNotAllowed
        );
        // Deferred port question: intercept, and let `authorize` refuse.
        assert_eq!(
            decide_host(&sets, "api.test", None, UnmatchedPolicy::Tunnel),
            HostDecision::Intercept
        );
        assert_eq!(
            decide_host(&sets, "other.test", https(443), UnmatchedPolicy::Tunnel),
            HostDecision::Tunnel
        );
        assert_eq!(
            decide_host(&sets, "other.test", https(443), UnmatchedPolicy::Deny),
            HostDecision::Deny
        );
        // No rule sets at all (server mode before any policy): nothing intercepted.
        assert_eq!(
            decide_host(&[], "api.test", https(443), UnmatchedPolicy::Deny),
            HostDecision::Deny
        );
    }

    #[test]
    fn authorize_names_the_refusing_constraint() {
        let rules = RuleSet::new(vec![Rule::new(
            "api.test",
            MethodSet::new(["GET".to_string()]),
            PathSet::new(["/v1/*".to_string()]),
            BTreeSet::new(),
        )]);
        assert_eq!(
            authorize(&rules, "api.test", None, "GET", "/v1/x")
                .unwrap()
                .0,
            0
        );
        let verdict = authorize(&rules, "api.test", None, "POST", "/v1/x").unwrap_err();
        assert_eq!(verdict.decision, Decision::MethodNotAllowed);
        assert_eq!(verdict.rule_index, Some(0));
        let verdict = authorize(
            &rules,
            "api.test",
            Some(Transport::http(80)),
            "GET",
            "/v1/x",
        )
        .unwrap_err();
        assert_eq!(verdict.decision, Decision::PortNotAllowed);
    }

    #[test]
    fn specs_build_the_same_rule_a_bundle_would() {
        let rules = rule_set_from_specs(vec![RuleSpec {
            host: " API.Test ".into(),
            methods: vec!["post".into()],
            paths: vec!["/v1/*".into()],
            allow: vec!["KEY".into()],
            https_ports: None,
            http_ports: Some(vec![8080]),
            label: Some("l".into()),
        }])
        .unwrap();
        let r = &rules.rules[0];
        assert_eq!(r.host, "api.test");
        assert!(r.ports.permits(Transport::http(8080)));
        // Listing a cleartext port alone does not add the HTTPS default.
        assert!(!r.ports.permits(Transport::https(443)));
        assert!(r.covers("POST", "/v1/x"));
        assert!(rule_set_from_specs(vec![RuleSpec {
            host: "a.test".into(),
            methods: vec![],
            paths: vec![],
            allow: vec![],
            https_ports: Some(vec![0]),
            http_ports: None,
            label: None,
        }])
        .is_err());
    }

    #[test]
    fn refusal_texts_are_stable() {
        assert_eq!(
            describe_unmatched("evil.test"),
            "host \"evil.test\" has no rule and unmatched_host_policy = deny"
        );
        assert!(describe_port(Transport::https(8443)).contains("8443"));
        assert_eq!(
            describe_operation(Decision::NoRule),
            "no policy rule covers this upstream"
        );
    }
}
