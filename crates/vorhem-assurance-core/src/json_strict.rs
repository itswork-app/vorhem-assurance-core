use crate::error::{CoreError, ErrorCode};
use serde::de::{self, DeserializeSeed, Deserializer, MapAccess, SeqAccess, Visitor};
use serde::Deserialize;
use serde_json::{Map, Number, Value};
use std::{cell::Cell, fmt};

/// Hard structural admission ceilings, not process RSS guarantees.
pub const MAX_STRICT_JSON_BYTES: usize = 16 * 1024 * 1024;
pub const MAX_STRICT_JSON_ITEMS: usize = 1_000_000;

/// Strictly parses a UTF-8 JSON string before schema validation:
/// - rejects duplicate object keys (no last-key-wins)
/// - rejects floating-point numbers (integer-only report policy)
/// - enforces bounded nesting depth, input bytes and structural item count
/// - rejects trailing tokens
pub fn parse_strict_json(input: &str, max_depth: usize) -> Result<Value, CoreError> {
    if input.len() > MAX_STRICT_JSON_BYTES {
        return Err(CoreError::Diagnostic {
            code: ErrorCode::InputLimitExceeded,
            path: "$".to_string(),
            message: "JSON input exceeds byte limit".to_string(),
        });
    }
    parse_strict_json_with_budget(input, max_depth, MAX_STRICT_JSON_ITEMS)
}

fn parse_strict_json_with_budget(
    input: &str,
    max_depth: usize,
    max_items: usize,
) -> Result<Value, CoreError> {
    let remaining = Cell::new(max_items);
    let mut de = serde_json::Deserializer::from_str(input);
    let value = StrictSeed {
        depth: 0,
        max_depth,
        path: "$".to_string(),
        remaining: &remaining,
    }
    .deserialize(&mut de)
    .map_err(classify_serde_error)?;

    de.end().map_err(classify_serde_error)?;
    Ok(value)
}

fn classify_serde_error(err: serde_json::Error) -> CoreError {
    let msg = err.to_string();
    let code = if msg.starts_with("nesting depth limit")
        || msg.starts_with("JSON structural item limit exceeded")
    {
        ErrorCode::InputLimitExceeded
    } else {
        ErrorCode::ParseError
    };
    CoreError::Diagnostic {
        code,
        path: "$".to_string(),
        message: msg,
    }
}

// Consume before deserializing a value or object key, not after a complete
// collection has already been allocated. The budget is local to this parse.
fn consume_item<E: de::Error>(remaining: &Cell<usize>) -> Result<(), E> {
    let count = remaining.get();
    if count == 0 {
        return Err(E::custom("JSON structural item limit exceeded"));
    }
    remaining.set(count - 1);
    Ok(())
}

struct CountedKeySeed<'a> {
    remaining: &'a Cell<usize>,
}

impl<'de> DeserializeSeed<'de> for CountedKeySeed<'_> {
    type Value = String;
    fn deserialize<D>(self, deserializer: D) -> Result<String, D::Error>
    where
        D: Deserializer<'de>,
    {
        consume_item(self.remaining)?;
        String::deserialize(deserializer)
    }
}

struct StrictSeed<'a> {
    depth: usize,
    max_depth: usize,
    path: String,
    remaining: &'a Cell<usize>,
}

impl<'de> DeserializeSeed<'de> for StrictSeed<'_> {
    type Value = Value;

    fn deserialize<D>(self, deserializer: D) -> Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        consume_item(self.remaining)?;
        deserializer.deserialize_any(StrictVisitor {
            depth: self.depth,
            max_depth: self.max_depth,
            path: self.path,
            remaining: self.remaining,
        })
    }
}

struct StrictVisitor<'a> {
    depth: usize,
    max_depth: usize,
    path: String,
    remaining: &'a Cell<usize>,
}

impl<'de> Visitor<'de> for StrictVisitor<'_> {
    type Value = Value;

    fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str("a valid strict JSON value (no duplicate keys, no floats, bounded depth)")
    }

    fn visit_bool<E>(self, v: bool) -> Result<Self::Value, E> {
        Ok(Value::Bool(v))
    }

    fn visit_i64<E>(self, v: i64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_u64<E>(self, v: u64) -> Result<Self::Value, E> {
        Ok(Value::Number(Number::from(v)))
    }

    fn visit_f64<E>(self, _v: f64) -> Result<Self::Value, E>
    where
        E: de::Error,
    {
        Err(E::custom(format!(
            "floating-point numbers are prohibited at {}",
            self.path
        )))
    }

    fn visit_str<E>(self, v: &str) -> Result<Self::Value, E> {
        Ok(Value::String(v.to_owned()))
    }

    fn visit_string<E>(self, v: String) -> Result<Self::Value, E> {
        Ok(Value::String(v))
    }

    fn visit_unit<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_none<E>(self) -> Result<Self::Value, E> {
        Ok(Value::Null)
    }

    fn visit_seq<A>(self, mut seq: A) -> Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "nesting depth limit ({}) exceeded at {}",
                self.max_depth, self.path
            )));
        }

        let mut items = Vec::new();
        let mut idx = 0usize;
        while let Some(elem) = seq.next_element_seed(StrictSeed {
            depth: next_depth,
            max_depth: self.max_depth,
            path: format!("{}[{}]", self.path, idx),
            remaining: self.remaining,
        })? {
            items.push(elem);
            idx += 1;
        }
        Ok(Value::Array(items))
    }

    fn visit_map<A>(self, mut map: A) -> Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let next_depth = self.depth + 1;
        if next_depth > self.max_depth {
            return Err(de::Error::custom(format!(
                "nesting depth limit ({}) exceeded at {}",
                self.max_depth, self.path
            )));
        }

        let mut obj = Map::new();
        while let Some(key) = map.next_key_seed(CountedKeySeed {
            remaining: self.remaining,
        })? {
            if obj.contains_key(&key) {
                return Err(de::Error::custom(format!(
                    "duplicate object key '{}' at {}",
                    key, self.path
                )));
            }
            let child_path = format!("{}.{}", self.path, key);
            let val = map.next_value_seed(StrictSeed {
                depth: next_depth,
                max_depth: self.max_depth,
                path: child_path,
                remaining: self.remaining,
            })?;
            obj.insert(key, val);
        }
        Ok(Value::Object(obj))
    }
}

#[cfg(test)]
mod resource_boundary_tests {
    use super::*;

    fn is_resource_error(result: Result<Value, CoreError>) -> bool {
        matches!(
            result,
            Err(CoreError::Diagnostic {
                code: ErrorCode::InputLimitExceeded,
                ..
            })
        )
    }

    #[test]
    fn structural_budget_counts_keys_containers_and_nested_values() {
        let text = r#"{"a":[1,2],"b":0}"#; // 7: root, 2 keys, array, 3 scalars.
        assert!(parse_strict_json_with_budget(text, 32, 7).is_ok());
        assert!(is_resource_error(parse_strict_json_with_budget(
            text, 32, 6
        )));
        assert!(is_resource_error(parse_strict_json_with_budget(
            text, 32, 3
        )));
        assert!(is_resource_error(parse_strict_json_with_budget("0", 32, 0)));
        assert!(parse_strict_json_with_budget("{}", 32, 1).is_ok());
        assert!(parse_strict_json_with_budget("[]", 32, 1).is_ok());
        assert!(is_resource_error(parse_strict_json_with_budget(
            r#"{"a":0,"b":0}"#,
            32,
            3
        )));
    }

    #[test]
    fn exact_public_cardinality_ceiling_and_direct_byte_limit() {
        // Root array is one value; each scalar is another.
        let mut raw = format!("[{}0]", "0,".repeat(MAX_STRICT_JSON_ITEMS - 2));
        let result = parse_strict_json(&raw, 32).unwrap();
        assert_eq!(result.as_array().unwrap().len(), MAX_STRICT_JSON_ITEMS - 1);
        drop(result);
        raw.pop();
        raw.push_str(",0]");
        assert!(is_resource_error(parse_strict_json(&raw, 32)));
        let oversized = " ".repeat(MAX_STRICT_JSON_BYTES + 1);
        assert!(is_resource_error(parse_strict_json(&oversized, 32)));
    }
}
