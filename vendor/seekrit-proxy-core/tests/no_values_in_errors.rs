//! The zero-knowledge rule for this crate's own output: no error, `Debug` or
//! `Display` string it produces may contain a secret value.
//!
//! In the style of `apps/proxy/tests/telemetry.rs`: a sentinel value goes into
//! the store, every refusal path is driven, and every string that comes back is
//! searched for it. The self-hosted proxy logs these strings; the hosted engine
//! returns them across the WASM boundary to a shell that logs them. Either way
//! the rule is the telemetry rule in CLAUDE.md — names and kinds, never values.
//! `packages/proxy-wasm` repeats this against the `.wasm`'s error surface.

use std::collections::BTreeSet;

use seekrit_proxy_core::policy::{
    accept_bundle, rule_set_from_specs, Gate, MethodSet, PathSet, Rule, RuleSpec,
};
use seekrit_proxy_core::redact::{RedactionConfig, Redactor};
use seekrit_proxy_core::store::SecretStore;
use seekrit_proxy_core::substitute::{substitute, substitute_header, SubError};

const SENTINEL: &str = "sk-SENTINEL-9f8e7d6c5b4a-do-not-log";

fn assert_clean(what: &str, text: &str) {
    assert!(
        !text.contains(SENTINEL),
        "{what} leaked the secret value: {text}"
    );
    // The value's distinctive middle, in case something truncates or encodes it.
    assert!(
        !text.contains("9f8e7d6c5b4a"),
        "{what} leaked part of the value: {text}"
    );
}

fn store() -> SecretStore {
    SecretStore::from_values([
        ("ALLOWED".to_string(), SENTINEL.to_string()),
        ("FORBIDDEN".to_string(), SENTINEL.to_string()),
    ])
}

fn gate() -> Gate {
    let allow: BTreeSet<String> = ["ALLOWED".to_string(), "MISSING".to_string()]
        .into_iter()
        .collect();
    Gate::new(
        &Rule::new("api.test", MethodSet::Any, PathSet::Any, allow),
        None,
    )
}

#[test]
fn substitution_refusals_name_the_secret_not_its_value() {
    let store = store();
    let gate = gate();
    let lookup = |n: &str| gate.lookup(n, |k| store.get(k));

    let inputs: [&[u8]; 4] = [
        b"{{seekrit:ALLOWED}} then {{seekrit:FORBIDDEN}}",
        b"{{seekrit:ALLOWED}} then {{seekrit:MISSING}}",
        b"{{seekrit:FORBIDDEN}}",
        b"x={{seekrit:ALLOWED}}&y={{seekrit:NOPE}}",
    ];
    for input in inputs {
        let err = match substitute(input, &lookup) {
            Ok(_) => panic!("expected a refusal"),
            Err(e) => e,
        };
        assert_clean("SubError Debug", &format!("{err:?}"));
        assert!(matches!(err, SubError::Denied(_) | SubError::Unknown(_)));
    }

    // Inside a Basic credential: decoded, substituted, refused — still by name.
    use std::io::Write;
    let mut basic = Vec::new();
    write!(basic, "Basic ").unwrap();
    // base64("user:{{seekrit:FORBIDDEN}}")
    basic.extend_from_slice(b"dXNlcjp7e3NlZWtyaXQ6Rk9SQklEREVOfX0=");
    let err = match substitute_header("Authorization", &basic, &lookup) {
        Ok(_) => panic!("expected a refusal"),
        Err(e) => e,
    };
    assert_eq!(err, SubError::Denied("FORBIDDEN".into()));
}

#[test]
fn debug_output_of_stores_and_redactors_is_names_only() {
    let store = store();
    assert_clean("SecretStore Debug", &format!("{store:?}"));
    let redactor = Redactor::new(["ALLOWED"], |n| store.get(n), &RedactionConfig::default())
        .expect("a redactor");
    assert_eq!(redactor.names(), ["ALLOWED"]);
    // Redactor has no Debug impl at all; its only outward strings are names.
    for name in redactor.names() {
        assert_clean("Redactor::names", name);
    }
}

#[test]
fn policy_and_rule_errors_carry_no_values() {
    // A bundle and a rule never contain secret values, but an error built from
    // one is formatted alongside requests that do — check the texts anyway.
    for envelope in ["", "ap1.", "ap1.e30.e30", SENTINEL] {
        if let Err(e) = accept_bundle(envelope, &[], None, None, 0, None) {
            // The input itself is echoed by no refusal.
            assert_clean("accept_bundle", &e);
        }
    }
    let err = rule_set_from_specs(vec![RuleSpec {
        host: "api.test".into(),
        methods: vec![],
        paths: vec![],
        allow: vec!["ALLOWED".into()],
        https_ports: Some(vec![0]),
        http_ports: None,
        label: None,
    }])
    .unwrap_err();
    assert_clean("RuleSpec", &err);
}

#[cfg(feature = "mint")]
#[test]
fn minting_errors_and_key_debug_carry_no_key_material() {
    use seekrit_proxy_core::mint::{CertificateAuthority, EcKey, CA_CURVE, LEAF_CURVE};

    let (ca, _) = CertificateAuthority::generate(CA_CURVE).unwrap();
    let key_pem = ca.key().to_pkcs8_pem().unwrap();
    let body: String = key_pem
        .lines()
        .filter(|l| !l.starts_with("-----"))
        .collect();
    for text in [
        format!("{ca:?}"),
        format!("{:?}", ca.key()),
        format!(
            "{:?}",
            ca.mint_leaf("b\u{e9}cher.test", LEAF_CURVE).unwrap_err()
        ),
        format!(
            "{:?}",
            EcKey::from_pkcs8_der(SENTINEL.as_bytes()).unwrap_err()
        ),
        format!("{:?}", EcKey::from_pkcs8_pem(SENTINEL).unwrap_err()),
    ] {
        assert_clean("mint", &text);
        assert!(!text.contains(&body[..32]), "key material in {text}");
    }
}
