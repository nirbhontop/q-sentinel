//! Strict JSON-RPC 2.0 request parsing for authorization.
//!
//! The proxy authorizes a request from its own parse of the body and then
//! forwards the exact bytes it parsed. If the upstream server parsed the same
//! bytes differently, the request it executed would not be the request that
//! was authorized. This module removes the known sources of disagreement:
//!
//! * **Duplicate object keys, at any depth.** `serde_json`, JavaScript
//!   `JSON.parse` and Python `json` keep the last duplicate; other parsers
//!   keep the first or reject. `{"method":"tools/list","method":"admin/reset"}`
//!   would be authorized as one method and could run as the other. Keys are
//!   compared after escape decoding, so `"meth\u006fd"` duplicates `"method"`.
//! * **Ambiguous envelopes.** The top level must be one object (no batches),
//!   `jsonrpc` must be exactly `"2.0"`, `method` a string, `id` (if present) a
//!   string, number or null, `params` (if present) an object or array, and no
//!   other top-level member is allowed.
//! * **Tool identity.** For `tools/call`, `params` must be an object and
//!   `params.name` a string; that string is what tool authorization checks.
//!
//! `serde_json` already rejects invalid UTF-8, lone surrogate escapes, a
//! leading byte-order mark, trailing data, and nesting deeper than 128.

use std::collections::HashSet;
use std::fmt;

use serde::de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor};
use serde::Deserializer;
use serde_json::{Map, Value};

/// Longest key name echoed into an audit `detail`.
const MAX_ECHOED_KEY: usize = 64;

/// Marker prefix of the custom error raised for a duplicate key. Only this
/// module produces errors through `de::Error::custom`, so the prefix cannot
/// be confused with a `serde_json` syntax error.
const DUPLICATE_PREFIX: &str = "q-sentinel duplicate key: ";

/// The fields of a request that authorization decides on.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct JsonRpcRequest {
    pub method: String,
    /// `params.name` of a `tools/call`; `None` for every other method.
    pub tool: Option<String>,
}

/// Why a body is not an acceptable JSON-RPC request. `reason()` is the stable
/// token written to the audit log and returned to the client.
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum JsonRpcError {
    NotJson,
    DuplicateKey(String),
    BatchNotSupported,
    NotAnObject,
    BadVersion,
    MethodMissingOrNotString,
    UnknownMember(String),
    BadId,
    BadParams,
    ToolNameMissing,
}

impl JsonRpcError {
    pub fn reason(&self) -> String {
        match self {
            Self::NotJson => "reason=body_not_json".into(),
            Self::DuplicateKey(key) => format!("reason=duplicate_key key={}", echo(key)),
            Self::BatchNotSupported => "reason=batch_not_supported".into(),
            Self::NotAnObject => "reason=not_an_object".into(),
            Self::BadVersion => "reason=jsonrpc_version_not_2.0".into(),
            Self::MethodMissingOrNotString => "reason=method_missing_or_not_string".into(),
            Self::UnknownMember(key) => format!("reason=unknown_member key={}", echo(key)),
            Self::BadId => "reason=id_not_string_number_or_null".into(),
            Self::BadParams => "reason=params_not_object_or_array".into(),
            Self::ToolNameMissing => "reason=tool_name_missing_or_not_string".into(),
        }
    }
}

/// Escape a client-supplied key for the audit log: printable ASCII only,
/// bounded length.
fn echo(key: &str) -> String {
    key.chars()
        .take(MAX_ECHOED_KEY)
        .map(|c| if c.is_ascii_graphic() { c } else { '?' })
        .collect()
}

/// Parse a JSON value, rejecting any object with a repeated key at any depth.
pub fn parse_strict(body: &[u8]) -> Result<Value, JsonRpcError> {
    let mut deserializer = serde_json::Deserializer::from_slice(body);
    let value = StrictSeed
        .deserialize(&mut deserializer)
        .map_err(classify)?;
    deserializer.end().map_err(|_| JsonRpcError::NotJson)?;
    Ok(value)
}

fn classify(error: serde_json::Error) -> JsonRpcError {
    let text = error.to_string();
    match text.strip_prefix(DUPLICATE_PREFIX) {
        // serde_json appends " at line L column C"; keep only the key.
        Some(rest) => {
            let key = rest.rsplit_once(" at line ").map_or(rest, |(key, _)| key);
            JsonRpcError::DuplicateKey(key.to_string())
        }
        None => JsonRpcError::NotJson,
    }
}

/// Parse and validate one JSON-RPC 2.0 request.
pub fn parse_request(body: &[u8]) -> Result<JsonRpcRequest, JsonRpcError> {
    let value = parse_strict(body)?;
    let object = match value {
        Value::Object(object) => object,
        Value::Array(_) => return Err(JsonRpcError::BatchNotSupported),
        _ => return Err(JsonRpcError::NotAnObject),
    };
    for key in object.keys() {
        if !matches!(key.as_str(), "jsonrpc" | "method" | "params" | "id") {
            return Err(JsonRpcError::UnknownMember(key.clone()));
        }
    }
    if object.get("jsonrpc").and_then(Value::as_str) != Some("2.0") {
        return Err(JsonRpcError::BadVersion);
    }
    let method = match object.get("method") {
        Some(Value::String(method)) => method.clone(),
        _ => return Err(JsonRpcError::MethodMissingOrNotString),
    };
    match object.get("id") {
        None | Some(Value::String(_) | Value::Number(_) | Value::Null) => {}
        Some(_) => return Err(JsonRpcError::BadId),
    }
    let params = object.get("params");
    match params {
        None | Some(Value::Object(_) | Value::Array(_)) => {}
        Some(_) => return Err(JsonRpcError::BadParams),
    }
    let tool = if method == "tools/call" {
        match params.and_then(|p| p.get("name")) {
            Some(Value::String(name)) => Some(name.clone()),
            _ => return Err(JsonRpcError::ToolNameMissing),
        }
    } else {
        None
    };
    Ok(JsonRpcRequest { method, tool })
}

/// Builds a `serde_json::Value`, failing on the first duplicate object key.
struct StrictSeed;

impl<'de> DeserializeSeed<'de> for StrictSeed {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(StrictVisitor)
    }
}

struct StrictVisitor;

impl<'de> Visitor<'de> for StrictVisitor {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a JSON value")
    }

    fn visit_bool<E>(self, value: bool) -> Result<Value, E> {
        Ok(Value::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_u64<E>(self, value: u64) -> Result<Value, E> {
        Ok(Value::from(value))
    }

    fn visit_f64<E>(self, value: f64) -> Result<Value, E> {
        Ok(serde_json::Number::from_f64(value).map_or(Value::Null, Value::Number))
    }

    fn visit_str<E>(self, value: &str) -> Result<Value, E> {
        Ok(Value::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> Result<Value, E> {
        Ok(Value::String(value))
    }

    fn visit_unit<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Value, E> {
        Ok(Value::Null)
    }

    fn visit_some<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        StrictSeed.deserialize(deserializer)
    }

    fn visit_seq<A: SeqAccess<'de>>(self, mut seq: A) -> Result<Value, A::Error> {
        let mut items = Vec::new();
        while let Some(item) = seq.next_element_seed(StrictSeed)? {
            items.push(item);
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Value, A::Error> {
        let mut object = Map::new();
        let mut seen = HashSet::new();
        while let Some(key) = map.next_key::<String>()? {
            if !seen.insert(key.clone()) {
                return Err(de::Error::custom(format!("{DUPLICATE_PREFIX}{key}")));
            }
            let value = map.next_value_seed(StrictSeed)?;
            object.insert(key, value);
        }
        Ok(Value::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn reason(body: &str) -> String {
        parse_request(body.as_bytes()).unwrap_err().reason()
    }

    #[test]
    fn accepts_plain_requests_and_extracts_tool() {
        let request = parse_request(br#"{"jsonrpc":"2.0","id":1,"method":"tools/list"}"#).unwrap();
        assert_eq!(request.method, "tools/list");
        assert_eq!(request.tool, None);
        let request = parse_request(
            br#"{"jsonrpc":"2.0","id":"a","method":"tools/call","params":{"name":"search","arguments":{"q":"x"}}}"#,
        )
        .unwrap();
        assert_eq!(request.tool.as_deref(), Some("search"));
        // Notification: no id.
        parse_request(br#"{"jsonrpc":"2.0","method":"notifications/initialized"}"#).unwrap();
    }

    /// The parser discrepancy this module exists for: serde_json alone keeps
    /// the last duplicate, so authorization would see `tools/list` while a
    /// first-wins upstream runs `admin/reset`.
    #[test]
    fn duplicate_keys_are_rejected_at_every_depth() {
        let raw = br#"{"jsonrpc":"2.0","id":1,"method":"admin/reset","method":"tools/list"}"#;
        let lenient: Value = serde_json::from_slice(raw).unwrap();
        assert_eq!(
            lenient["method"], "tools/list",
            "precondition: serde_json is last-wins"
        );
        assert_eq!(
            parse_request(raw).unwrap_err(),
            JsonRpcError::DuplicateKey("method".into())
        );

        for body in [
            // Escaped spelling of the same key.
            r#"{"jsonrpc":"2.0","id":1,"method":"admin/reset","meth\u006fd":"tools/list"}"#,
            // Tool name smuggling.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"evil","name":"safe"}}"#,
            // Deep inside tool arguments.
            r#"{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"s","arguments":{"a":[{"x":1,"x":2}]}}}"#,
            r#"{"jsonrpc":"2.0","jsonrpc":"2.0","id":1,"method":"ping"}"#,
        ] {
            assert!(
                reason(body).starts_with("reason=duplicate_key"),
                "{body}: {}",
                reason(body)
            );
        }
        assert_eq!(
            reason(r#"{"jsonrpc":"2.0","id":1,"method":"a","meth\u006fd":"b"}"#),
            "reason=duplicate_key key=method"
        );
    }

    #[test]
    fn ambiguous_envelopes_are_rejected() {
        let cases = [
            ("", "reason=body_not_json"),
            (
                "\u{feff}{\"jsonrpc\":\"2.0\",\"method\":\"ping\"}",
                "reason=body_not_json",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"ping"} {}"#,
                "reason=body_not_json",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"\ud800"}"#,
                "reason=body_not_json",
            ),
            (
                r#"[{"jsonrpc":"2.0","method":"ping"}]"#,
                "reason=batch_not_supported",
            ),
            (r#""ping""#, "reason=not_an_object"),
            (r#"{"method":"ping"}"#, "reason=jsonrpc_version_not_2.0"),
            (
                r#"{"jsonrpc":"1.0","method":"ping"}"#,
                "reason=jsonrpc_version_not_2.0",
            ),
            (
                r#"{"jsonrpc":2.0,"method":"ping"}"#,
                "reason=jsonrpc_version_not_2.0",
            ),
            (
                r#"{"jsonrpc":"2.0","method":1}"#,
                "reason=method_missing_or_not_string",
            ),
            (
                r#"{"jsonrpc":"2.0"}"#,
                "reason=method_missing_or_not_string",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"ping","id":{}}"#,
                "reason=id_not_string_number_or_null",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"ping","id":[1]}"#,
                "reason=id_not_string_number_or_null",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"ping","params":"x"}"#,
                "reason=params_not_object_or_array",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"ping","extra":1}"#,
                "reason=unknown_member key=extra",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"tools/call"}"#,
                "reason=tool_name_missing_or_not_string",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"tools/call","params":["search"]}"#,
                "reason=tool_name_missing_or_not_string",
            ),
            (
                r#"{"jsonrpc":"2.0","method":"tools/call","params":{"name":7}}"#,
                "reason=tool_name_missing_or_not_string",
            ),
        ];
        for (body, expected) in cases {
            assert_eq!(reason(body), expected, "{body:?}");
        }
    }

    #[test]
    fn nesting_beyond_the_recursion_limit_is_rejected_not_a_crash() {
        let deep = format!(
            r#"{{"jsonrpc":"2.0","method":"ping","params":{}{}}}"#,
            "[".repeat(10_000),
            "]".repeat(10_000)
        );
        assert_eq!(reason(&deep), "reason=body_not_json");
    }

    #[test]
    fn echoed_keys_are_bounded_and_printable() {
        let key = format!("{}\n", "k".repeat(500));
        let body = format!(
            r#"{{"jsonrpc":"2.0","method":"ping","{}":1}}"#,
            key.escape_default()
        );
        let reason = reason(&body);
        assert!(reason.len() < 120, "{reason}");
        assert!(
            reason.bytes().all(|b| b.is_ascii_graphic() || b == b' '),
            "{reason}"
        );
    }
}
