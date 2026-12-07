//! The agent-policy vectors, through this crate's entry points.
//!
//! `apps/proxy/testdata/policy-vectors.json` is produced by the real
//! `@seekrit/core` signer and evaluator. `apps/proxy/tests/policy_vectors.rs`
//! pins `seekrit-core`'s verifier and matcher to it directly; this file pins the
//! path the engine actually takes — [`accept_bundle`] for whether a bundle may be
//! acted on, the re-exported `RuleSet::decide` for the simulator's question, and
//! [`authorize`] for the per-request match — and `packages/proxy-wasm` runs the
//! same file against the `.wasm`. Read in place, never copied.

use seekrit_proxy_core::policy::{accept_bundle, authorize, Decision, RuleSet, Transport};
use serde_json::Value;

fn vectors() -> Value {
    let raw = include_str!("../../../apps/proxy/testdata/policy-vectors.json");
    serde_json::from_str(raw).expect("policy-vectors.json is valid JSON")
}

fn pinned(v: &Value) -> Vec<String> {
    v["pinned_signers"]
        .as_array()
        .expect("pinned_signers")
        .iter()
        .map(|s| s.as_str().expect("thumbprint").to_string())
        .collect()
}

fn transport_of(case: &Value) -> Option<Transport> {
    let t = case.get("transport").filter(|t| !t.is_null())?;
    let port = t["port"].as_u64().expect("port") as u16;
    Some(match t["scheme"].as_str().expect("scheme") {
        "https" => Transport::https(port),
        "http" => Transport::http(port),
        other => panic!("unknown scheme {other}"),
    })
}

/// The expiry the bundle claims, read without trusting it: `accept_bundle` is
/// asked at `expires_at - 1` (must pass) and `expires_at + 1` (must not).
fn claimed_expiry(entry: &Value) -> Option<i64> {
    entry["expires_at"].as_i64()
}

#[test]
fn bundles_are_accepted_or_refused_as_the_signer_intended() {
    let v = vectors();
    let pinned = pinned(&v);
    let mut all: Vec<&Value> = v["bundles"].as_array().unwrap().iter().collect();
    all.extend(v["transport"]["bundles"].as_array().unwrap());
    assert!(all.len() >= 12);

    for entry in all {
        let label = entry["label"].as_str().unwrap_or("<unlabeled>");
        let envelope = entry["envelope"].as_str().expect("envelope");
        // A "now" inside the bundle's validity window. The verifier does not need
        // a clock, so a far-past instant is the neutral choice for bundles that do
        // not state an expiry.
        let now = claimed_expiry(entry).map(|e| e - 1).unwrap_or(0);
        let result = accept_bundle(envelope, &pinned, None, None, now, None);

        if entry["verifies"].as_bool().unwrap_or(false) {
            let snap = result.unwrap_or_else(|e| panic!("{label}: should be accepted, got {e}"));
            if let Some(agent) = entry["agent"].as_str() {
                assert_eq!(snap.agent_id, agent, "{label}: agent");
            }
            if let Some(count) = entry["rule_count"].as_u64() {
                assert_eq!(snap.rules.rules.len() as u64, count, "{label}: rule count");
            }
            if let Some(expires) = claimed_expiry(entry) {
                assert!(
                    accept_bundle(envelope, &pinned, None, None, expires + 1, None).is_err(),
                    "{label}: an expired bundle must be refused"
                );
            }
            continue;
        }
        let text = result
            .err()
            .unwrap_or_else(|| panic!("{label}: must be refused"));
        let expected = match entry["reject_reason"].as_str() {
            Some("unpinned_signer") => "not a pinned signer",
            Some("bad_signature") => "signature is not valid",
            Some("kid_mismatch") => "does not match its key",
            Some("malformed") if text.contains("not signed") => "not signed",
            Some("malformed") => "not a policy bundle",
            Some("v1_with_ports") => "need a v2 bundle",
            Some("invalid_port") => "port 0",
            Some("unsupported_version") => "unsupported policy bundle version",
            other => panic!("{label}: unknown reject_reason {other:?}"),
        };
        assert!(text.contains(expected), "{label}: {text}");
    }
}

#[test]
fn every_decision_matches_the_dashboard_simulator() {
    let v = vectors();
    let pinned = pinned(&v);
    let load = |envelope: &Value| -> RuleSet {
        let snap = accept_bundle(envelope.as_str().unwrap(), &pinned, None, None, 0, None)
            .expect("verifies");
        snap.rules
    };
    let primary = load(&v["bundles"][0]["envelope"]);
    let transport = load(&v["transport"]["bundles"][0]["envelope"]);

    let mut cases: Vec<(&RuleSet, &Value)> = v["decisions"]
        .as_array()
        .unwrap()
        .iter()
        .map(|c| (&primary, c))
        .collect();
    for c in v["transport"]["decisions"].as_array().unwrap() {
        let rules = match c["bundle"].as_str() {
            Some("primary") => &primary,
            Some("transport") => &transport,
            other => panic!("unknown bundle {other:?}"),
        };
        cases.push((rules, c));
    }
    assert!(cases.len() > 20);

    for (rules, case) in cases {
        let host = case["host"].as_str().unwrap();
        let method = case["method"].as_str().unwrap();
        let path = case["path"].as_str().unwrap();
        let secret = case["secret"].as_str();
        let at = transport_of(case);
        let want = case["decision"].as_str().unwrap();
        let want_index = case["rule_index"].as_u64().map(|i| i as usize);

        let verdict = rules.decide(host, at, method, path, secret);
        assert_eq!(verdict.decision.reason(), want, "{method} {host}{path}");
        assert_eq!(verdict.rule_index, want_index, "{method} {host}{path}");

        // `authorize` is the request half of the same question: it permits
        // exactly when the operation (secrets aside) is allowed, and its refusal
        // is the evaluator's verdict.
        match authorize(rules, host, at, method, path) {
            Ok((index, _)) => {
                assert!(
                    want == "allow" || want == "secret_not_allowed",
                    "{method} {host}{path}: authorized but simulator said {want}"
                );
                assert_eq!(Some(index), want_index);
            }
            Err(refusal) => {
                assert_eq!(refusal.decision.reason(), want, "{method} {host}{path}");
                assert_ne!(refusal.decision, Decision::Allow);
            }
        }
    }
}
