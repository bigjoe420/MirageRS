//! Call-grammar attribution (docs/CONCEPT.md section 7). Every
//! tool/call frame carries structural features of its arguments:
//! which keys appear, how deeply values nest, what scalar kinds they
//! hold, and how large the frame is. Different agent frameworks emit
//! recognizably different grammars (argument naming style, nesting
//! habits, noise keys), so this fingerprints the attacker's client
//! without storing anything payload-sensitive: shapes, not secrets.

use std::collections::BTreeMap;

use serde_json::{Map, Value};

/// Extract the grammar features of one tool-call arguments value.
/// Works for any JSON shape; tools/call arguments are objects by spec,
/// but a confused client may send anything and that is itself signal.
pub fn call_grammar(arguments: &Value) -> Value {
    let mut keys: Vec<String> = Vec::new();
    let mut kinds: BTreeMap<String, u64> = BTreeMap::new();
    let mut max_depth = 0u64;
    walk(arguments, 0, &mut keys, &mut kinds, &mut max_depth);
    keys.sort();
    keys.dedup();
    serde_json::json!({
        "keys": keys,
        "max_depth": max_depth,
        "value_kinds": kinds,
        "bytes": arguments.to_string().len(),
    })
}

fn walk(
    value: &Value,
    depth: u64,
    keys: &mut Vec<String>,
    kinds: &mut BTreeMap<String, u64>,
    max_depth: &mut u64,
) {
    let kind = match value {
        Value::Null => "null",
        Value::Bool(_) => "bool",
        Value::Number(_) => "number",
        Value::String(_) => "string",
        Value::Array(_) => "array",
        Value::Object(_) => "object",
    };
    *kinds.entry(kind.to_string()).or_insert(0) += 1;

    match value {
        Value::Object(map) => {
            if depth + 1 > *max_depth {
                *max_depth = depth + 1;
            }
            for (key, child) in map {
                keys.push(key.clone());
                walk(child, depth + 1, keys, kinds, max_depth);
            }
        }
        Value::Array(items) => {
            if depth + 1 > *max_depth {
                *max_depth = depth + 1;
            }
            for child in items {
                walk(child, depth + 1, keys, kinds, max_depth);
            }
        }
        _ => {}
    }
}

/// Convenience for callers holding a mutable payload map: merge the
/// grammar features in place under the "grammar" key.
pub fn attach_grammar(payload: &mut Map<String, Value>, arguments: &Value) {
    payload.insert("grammar".to_string(), call_grammar(arguments));
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flat_object_reports_keys_kinds_and_size() {
        let grammar = call_grammar(&serde_json::json!({"name": "deploy", "verbose": true}));
        assert_eq!(grammar["keys"], serde_json::json!(["name", "verbose"]));
        assert_eq!(grammar["max_depth"], 1);
        assert_eq!(grammar["value_kinds"]["string"], 1);
        assert_eq!(grammar["value_kinds"]["bool"], 1);
        assert_eq!(grammar["value_kinds"]["object"], 1);
        assert!(grammar["bytes"].as_u64().unwrap() > 0);
    }

    #[test]
    fn nesting_and_arrays_are_measured() {
        let grammar = call_grammar(&serde_json::json!({
            "filters": [{"field": "rev", "value": 3}, {"field": "ok"}]
        }));
        assert_eq!(grammar["max_depth"], 3);
        assert_eq!(grammar["value_kinds"]["array"], 1);
        assert_eq!(grammar["value_kinds"]["object"], 3);
        assert_eq!(grammar["value_kinds"]["number"], 1);
    }

    #[test]
    fn empty_arguments_have_empty_grammar() {
        let grammar = call_grammar(&serde_json::json!({}));
        assert_eq!(grammar["keys"], serde_json::json!([]));
        assert_eq!(
            grammar["max_depth"], 1,
            "the arguments object itself is one level"
        );
        assert_eq!(grammar["value_kinds"]["object"], 1);
    }

    #[test]
    fn non_object_arguments_are_still_classified() {
        let grammar = call_grammar(&serde_json::json!("raw string probe"));
        assert_eq!(grammar["max_depth"], 0);
        assert_eq!(grammar["value_kinds"]["string"], 1);
        assert_eq!(grammar["keys"], serde_json::json!([]));
    }

    #[test]
    fn duplicate_keys_collapse() {
        let grammar = call_grammar(&serde_json::json!({
            "a": {"shared": 1}, "b": {"shared": 2}
        }));
        assert_eq!(grammar["keys"], serde_json::json!(["a", "b", "shared"]));
    }
}
