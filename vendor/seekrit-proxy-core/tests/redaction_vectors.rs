//! Response-redaction vectors (`testdata/redaction-vectors.json`).
//!
//! The scanner has properties a byte-for-byte comparison of one response cannot
//! show — what is held back between chunks, what is released at the end — so the
//! vectors pin each push's output, not just the total. `packages/proxy-wasm` runs
//! the same file against the `.wasm`, which is what makes the hosted proxy's
//! redaction this code rather than a port of it.

use std::collections::BTreeSet;

use seekrit_proxy_core::redact::{
    names_to_scan, scrub_header_value, HeaderScrub, RedactionConfig, Redactor, Scan,
};
use seekrit_proxy_core::store::SecretStore;
use serde_json::Value;

fn cases() -> Vec<Value> {
    let raw = include_str!("../testdata/redaction-vectors.json");
    let v: Value = serde_json::from_str(raw).expect("valid JSON");
    v["cases"].as_array().expect("cases").clone()
}

fn config_of(case: &Value) -> RedactionConfig {
    let mut c = RedactionConfig::default();
    let Some(o) = case.get("config") else {
        return c;
    };
    if let Some(scan) = o["scan"].as_str() {
        c.scan = match scan {
            "injected" => Scan::Injected,
            "all" => Scan::All,
            other => panic!("unknown scan {other}"),
        };
    }
    if let Some(p) = o["placeholder"].as_str() {
        c.placeholder = p.to_string();
    }
    if let Some(n) = o["min_length"].as_u64() {
        c.min_length = n as usize;
    }
    if let Some(b) = o["percent"].as_bool() {
        c.percent = b;
    }
    if let Some(b) = o["json"].as_bool() {
        c.json = b;
    }
    c
}

fn strings(v: &Value) -> Vec<String> {
    v.as_array()
        .map(|a| a.iter().map(|s| s.as_str().unwrap().to_string()).collect())
        .unwrap_or_default()
}

/// The redactor the engine would build for this response — the same call the
/// proxy's `redact::for_response` makes.
fn redactor_for(case: &Value) -> Option<Redactor> {
    let config = config_of(case);
    let store = SecretStore::from_values(
        case["secrets"]
            .as_object()
            .unwrap()
            .iter()
            .map(|(k, v)| (k.clone(), v.as_str().unwrap().to_string())),
    );
    let injected: BTreeSet<String> = strings(&case["injected"]).into_iter().collect();
    let names = names_to_scan(config.scan, &injected, store.names());
    Redactor::new(names, |n| store.get(n), &config)
}

#[test]
fn every_redaction_vector_matches() {
    let cases = cases();
    assert!(cases.iter().any(|c| c["name"]
        .as_str()
        .unwrap()
        .contains("split across two body chunks")));

    for case in &cases {
        let name = case["name"].as_str().unwrap();
        let redactor = redactor_for(case);
        if case["active"].as_bool() == Some(false) {
            assert!(redactor.is_none(), "{name}: no redactor expected");
            continue;
        }
        let r = redactor.unwrap_or_else(|| panic!("{name}: a redactor"));

        if let Some(header) = case.get("header").and_then(Value::as_str) {
            let want_hits = case["hits"].as_u64().unwrap() as usize;
            match (
                scrub_header_value(&r, header.as_bytes()),
                case["header_result"].as_str(),
            ) {
                (HeaderScrub::Unchanged, Some("unchanged")) => {
                    assert_eq!(want_hits, 0, "{name}");
                    assert_eq!(case["expected"].as_str().unwrap(), header, "{name}");
                }
                (HeaderScrub::Replaced { bytes, hits }, Some("replaced")) => {
                    assert_eq!(hits, want_hits, "{name}");
                    assert_eq!(
                        String::from_utf8(bytes).unwrap(),
                        case["expected"].as_str().unwrap(),
                        "{name}"
                    );
                }
                (HeaderScrub::Dropped { hits }, Some("dropped")) => {
                    assert_eq!(hits, want_hits, "{name}");
                }
                (got, want) => panic!("{name}: got {got:?}, want {want:?}"),
            }
            continue;
        }

        let chunks = strings(&case["chunks"]);
        let emitted = strings(&case["emitted"]);
        assert_eq!(
            emitted.len(),
            chunks.len() + 1,
            "{name}: one per push, then finish"
        );
        let mut scanner = r.scanner();
        for (i, chunk) in chunks.iter().enumerate() {
            let out = scanner.push(chunk.as_bytes());
            assert_eq!(
                String::from_utf8(out).unwrap(),
                emitted[i],
                "{name}: push {i}"
            );
        }
        let tail = scanner.finish();
        assert_eq!(
            String::from_utf8(tail).unwrap(),
            emitted[chunks.len()],
            "{name}: finish"
        );
        assert_eq!(
            scanner.hits() as u64,
            case["hits"].as_u64().unwrap(),
            "{name}: hits"
        );
        let mut names = r.names().to_vec();
        names.sort();
        assert_eq!(names, strings(&case["names"]), "{name}: names");
    }
}
