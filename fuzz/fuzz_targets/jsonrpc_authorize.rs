//! Strict JSON-RPC parse plus authorization.
//!
//! Oracles:
//! - No duplicate keys: an accepted body has as many object members, counted
//!   in the raw input by an independent visitor, as its de-duplicated tree.
//!   So first-wins and last-wins upstreams read the same request (F35).
//! - Differential: plain `serde_json` (last-wins) reads the same `method` and
//!   `params.name` as the strict parser.
//! - Authorization: in secure mode, a permitted `tools/call` names a listed
//!   tool, and a permitted method is in the identity's method list.
#![no_main]

use std::sync::OnceLock;

use libfuzzer_sys::fuzz_target;
use q_sentinel::jsonrpc::parse_request;
use q_sentinel::policy::Policy;
use serde::de::{DeserializeSeed, Deserializer, IgnoredAny, MapAccess, SeqAccess, Visitor};

const KEY: &str = "1111111111111111111111111111111111111111111111111111111111111111";

fn policy() -> &'static Policy {
    static POLICY: OnceLock<Policy> = OnceLock::new();
    POLICY.get_or_init(|| {
        Policy::parse(&format!(
            "schema_version = 1\n\
             allow_classical_fallback = false\n\
             require_ml_dsa = true\n\
             replay_window_secs = 300\n\
             allowed_methods = [\"initialize\", \"ping\", \"tools/list\", \"tools/call\"]\n\
             replay_state_path = \"state/replay.jsonl\"\n\
             [[identity]]\n\
             name = \"fuzz\"\n\
             key_sha3 = \"{KEY}\"\n\
             allowed_methods = [\"ping\", \"tools/call\"]\n\
             allowed_tools = [\"safe\"]\n"
        ))
        .expect("fuzz policy is valid")
    })
}

/// Counts every object member in the input, duplicates included.
struct Members<'a>(&'a mut usize);

impl<'de> DeserializeSeed<'de> for Members<'_> {
    type Value = ();
    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Members<'_> {
    type Value = ();
    fn expecting(&self, f: &mut std::fmt::Formatter) -> std::fmt::Result {
        f.write_str("any JSON value")
    }
    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<(), A::Error> {
        while map.next_key::<IgnoredAny>()?.is_some() {
            *self.0 += 1;
            map.next_value_seed(Members(&mut *self.0))?;
        }
        Ok(())
    }
    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<(), A::Error> {
        while seq.next_element_seed(Members(&mut *self.0))?.is_some() {}
        Ok(())
    }
    fn visit_bool<E>(self, _: bool) -> Result<(), E> {
        Ok(())
    }
    fn visit_i64<E>(self, _: i64) -> Result<(), E> {
        Ok(())
    }
    fn visit_u64<E>(self, _: u64) -> Result<(), E> {
        Ok(())
    }
    fn visit_f64<E>(self, _: f64) -> Result<(), E> {
        Ok(())
    }
    fn visit_str<E>(self, _: &str) -> Result<(), E> {
        Ok(())
    }
    fn visit_unit<E>(self) -> Result<(), E> {
        Ok(())
    }
}

fn tree_members(value: &serde_json::Value) -> usize {
    match value {
        serde_json::Value::Object(map) => map.len() + map.values().map(tree_members).sum::<usize>(),
        serde_json::Value::Array(items) => items.iter().map(tree_members).sum(),
        _ => 0,
    }
}

fuzz_target!(|data: &[u8]| {
    let Ok(request) = parse_request(data) else {
        return;
    };
    let lenient: serde_json::Value =
        serde_json::from_slice(data).expect("strict parse accepted what serde_json rejects");
    let mut raw = 0;
    let mut deserializer = serde_json::Deserializer::from_slice(data);
    Members(&mut raw)
        .deserialize(&mut deserializer)
        .expect("member count");
    assert_eq!(
        raw,
        tree_members(&lenient),
        "accepted a body with duplicate keys"
    );
    assert_eq!(
        lenient["method"].as_str(),
        Some(request.method.as_str()),
        "method discrepancy"
    );
    if request.method == "tools/call" {
        assert_eq!(
            lenient["params"]["name"].as_str(),
            request.tool.as_deref(),
            "tool name discrepancy"
        );
    }

    let policy = policy();
    for fingerprint in [Some(KEY), None] {
        if policy
            .authorize(fingerprint, &request.method, request.tool.as_deref())
            .is_ok()
        {
            assert!(policy.allowed_methods().contains(&request.method));
            if request.method == "tools/call" {
                assert_eq!(
                    request.tool.as_deref(),
                    Some("safe"),
                    "unlisted tool permitted"
                );
            }
            if fingerprint.is_some() {
                assert!(matches!(request.method.as_str(), "ping" | "tools/call"));
            }
        }
    }
});
