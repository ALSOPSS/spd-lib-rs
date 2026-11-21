//! Value serialization (SPEC.md §8). Values travel as a type-tagged UTF-8
//! string; this mirrors the JavaScript type set closely enough that files
//! round-trip between the two implementations.

use crate::error::{Error, Result};

#[derive(Clone, Debug, PartialEq)]
pub enum Value {
    Null,
    Str(String),
    Num(f64),
    Bool(bool),
    /// A JSON object (`dataType: object`) or array (`dataType: Array`).
    Json(serde_json::Value),
    /// `Uint8Array`.
    Bytes(Vec<u8>),
    /// `Date`, kept as its ISO-8601 text.
    Date(String),
    /// Any other JavaScript type (Map, Set, Float64Array, …): the raw stored
    /// text and its `dataType`, preserved verbatim for the TypeScript side.
    Other {
        data_type: String,
        raw: String,
    },
}

impl From<&str> for Value {
    fn from(s: &str) -> Self {
        Value::Str(s.to_owned())
    }
}
impl From<String> for Value {
    fn from(s: String) -> Self {
        Value::Str(s)
    }
}
impl From<f64> for Value {
    fn from(n: f64) -> Self {
        Value::Num(n)
    }
}
impl From<i64> for Value {
    fn from(n: i64) -> Self {
        Value::Num(n as f64)
    }
}
impl From<bool> for Value {
    fn from(b: bool) -> Self {
        Value::Bool(b)
    }
}
impl From<Vec<u8>> for Value {
    fn from(b: Vec<u8>) -> Self {
        Value::Bytes(b)
    }
}
impl From<serde_json::Value> for Value {
    fn from(v: serde_json::Value) -> Self {
        Value::Json(v)
    }
}

/// JavaScript `String(number)` for the cases that matter: integers print
/// without a fraction, non-finite values by name.
fn js_number(n: f64) -> String {
    if n.is_nan() {
        return "NaN".into();
    }
    if n.is_infinite() {
        return if n > 0.0 { "Infinity" } else { "-Infinity" }.into();
    }
    if n.fract() == 0.0 && n.abs() < 1e21 {
        return format!("{}", n as i128);
    }
    format!("{n}")
}

/// `(serialized, dataType)`.
pub fn serialize(v: &Value) -> Result<(String, String)> {
    Ok(match v {
        Value::Null => ("null".into(), "object".into()),
        Value::Str(s) => (s.clone(), "string".into()),
        Value::Num(n) => (js_number(*n), "number".into()),
        Value::Bool(b) => (b.to_string(), "boolean".into()),
        Value::Json(j) => {
            let t = if j.is_array() {
                "Array"
            } else if j.is_object() {
                "object"
            } else {
                return Err(Error::InvalidParam(
                    "Value::Json must be an object or array".into(),
                ));
            };
            (j.to_string(), t.into())
        }
        Value::Bytes(b) => (
            serde_json::Value::from(b.clone()).to_string(),
            "Uint8Array".into(),
        ),
        Value::Date(d) => (d.clone(), "Date".into()),
        Value::Other { data_type, raw } => (raw.clone(), data_type.clone()),
    })
}

pub fn deserialize(s: &str, data_type: &str) -> Result<Value> {
    let bad = || Error::AuthenticationFailed;
    Ok(match data_type {
        "string" => Value::Str(s.to_owned()),
        "number" => Value::Num(match s {
            "NaN" => f64::NAN,
            "Infinity" => f64::INFINITY,
            "-Infinity" => f64::NEG_INFINITY,
            _ => s.parse::<f64>().map_err(|_| bad())?,
        }),
        "boolean" => match s {
            "true" => Value::Bool(true),
            "false" => Value::Bool(false),
            _ => return Err(bad()),
        },
        "object" => {
            let j: serde_json::Value = serde_json::from_str(s).map_err(|_| bad())?;
            if j.is_null() {
                Value::Null
            } else if j.is_object() {
                Value::Json(j)
            } else {
                return Err(bad());
            }
        }
        "Array" => {
            let j: serde_json::Value = serde_json::from_str(s).map_err(|_| bad())?;
            if j.is_array() {
                Value::Json(j)
            } else {
                return Err(bad());
            }
        }
        "Uint8Array" => {
            let j: Vec<u64> = serde_json::from_str(s).map_err(|_| bad())?;
            Value::Bytes(
                j.into_iter()
                    .map(|x| u8::try_from(x).map_err(|_| bad()))
                    .collect::<Result<_>>()?,
            )
        }
        "Date" => Value::Date(s.to_owned()),
        other => Value::Other {
            data_type: other.to_owned(),
            raw: s.to_owned(),
        },
    })
}
