use std::{collections::BTreeMap, fmt};

use serde::{
    de::{self, DeserializeSeed, MapAccess, SeqAccess, Visitor},
    ser::{SerializeMap, SerializeSeq},
    Deserializer, Serialize, Serializer,
};

use crate::{AginixError, Result};

const SERDE_JSON_NUMBER_TOKEN: &str = "$serde_json::private::Number";

#[derive(Debug, Clone, PartialEq)]
pub(crate) enum JsonValue {
    Null,
    Bool(bool),
    Number(String),
    String(String),
    Array(Vec<JsonValue>),
    Object(BTreeMap<String, JsonValue>),
}

impl JsonValue {
    pub(crate) fn as_object(&self) -> Option<&BTreeMap<String, JsonValue>> {
        match self {
            Self::Object(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_array(&self) -> Option<&[JsonValue]> {
        match self {
            Self::Array(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_string(&self) -> Option<&str> {
        match self {
            Self::String(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn as_usize(&self) -> Option<usize> {
        self.number_token()?.parse().ok()
    }

    pub(crate) fn number_token(&self) -> Option<&str> {
        match self {
            Self::Number(value) => Some(value),
            _ => None,
        }
    }

    pub(crate) fn is_number(&self) -> bool {
        self.number_token().is_some()
    }

    pub(crate) fn as_u64(&self) -> Option<u64> {
        self.number_token()?.parse().ok()
    }

    pub(crate) fn as_f32(&self) -> Option<f32> {
        self.number_token()?
            .parse::<f32>()
            .ok()
            .filter(|value| value.is_finite())
    }

    pub(crate) fn to_json(&self) -> String {
        serde_json::to_string(self).unwrap_or_else(|_| "null".into())
    }
}

impl Serialize for JsonValue {
    fn serialize<S>(&self, serializer: S) -> std::result::Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        match self {
            Self::Null => serializer.serialize_unit(),
            Self::Bool(value) => serializer.serialize_bool(*value),
            Self::Number(token) => {
                let number: serde_json::Number =
                    token.parse().map_err(serde::ser::Error::custom)?;
                number.serialize(serializer)
            }
            Self::String(value) => serializer.serialize_str(value),
            Self::Array(values) => {
                let mut seq = serializer.serialize_seq(Some(values.len()))?;
                for value in values {
                    seq.serialize_element(value)?;
                }
                seq.end()
            }
            Self::Object(values) => {
                let mut map = serializer.serialize_map(Some(values.len()))?;
                for (key, value) in values {
                    map.serialize_entry(key, value)?;
                }
                map.end()
            }
        }
    }
}

pub(crate) fn parse_json(input: &[u8], max_depth: usize) -> Result<JsonValue> {
    let text = std::str::from_utf8(input)
        .map_err(|_| AginixError::InvalidRequest("invalid UTF-8 in JSON".into()))?;
    let mut deserializer = serde_json::Deserializer::from_str(text);
    let seed = StrictJsonSeed {
        remaining_depth: max_depth,
    };
    let value = seed.deserialize(&mut deserializer).map_err(|err| {
        let msg = err.to_string();
        if msg.contains("duplicate JSON key") {
            AginixError::InvalidRequest("duplicate JSON key".into())
        } else if msg.contains("nesting is too deep") || msg.contains("recursion limit exceeded") {
            AginixError::InvalidRequest("JSON nesting is too deep".into())
        } else {
            AginixError::InvalidRequest("malformed JSON".into())
        }
    })?;
    deserializer
        .end()
        .map_err(|_| AginixError::InvalidRequest("JSON has trailing data".into()))?;
    Ok(value)
}

pub(crate) fn json_escape(value: &str) -> String {
    serde_json::to_string(value).unwrap_or_else(|_| "\"\"".into())
}

#[derive(Clone, Copy)]
struct StrictJsonSeed {
    remaining_depth: usize,
}

impl<'de> DeserializeSeed<'de> for StrictJsonSeed {
    type Value = JsonValue;

    fn deserialize<D>(self, deserializer: D) -> std::result::Result<Self::Value, D::Error>
    where
        D: Deserializer<'de>,
    {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for StrictJsonSeed {
    type Value = JsonValue;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("a valid JSON value")
    }

    fn visit_unit<E>(self) -> std::result::Result<Self::Value, E> {
        Ok(JsonValue::Null)
    }

    fn visit_bool<E>(self, value: bool) -> std::result::Result<Self::Value, E> {
        Ok(JsonValue::Bool(value))
    }

    fn visit_i64<E>(self, value: i64) -> std::result::Result<Self::Value, E> {
        Ok(JsonValue::Number(value.to_string()))
    }

    fn visit_u64<E>(self, value: u64) -> std::result::Result<Self::Value, E> {
        Ok(JsonValue::Number(value.to_string()))
    }

    fn visit_f64<E>(self, value: f64) -> std::result::Result<Self::Value, E>
    where
        E: de::Error,
    {
        if !value.is_finite() {
            return Err(E::custom("non-finite JSON number"));
        }
        Ok(JsonValue::Number(value.to_string()))
    }

    fn visit_str<E>(self, value: &str) -> std::result::Result<Self::Value, E> {
        Ok(JsonValue::String(value.to_owned()))
    }

    fn visit_string<E>(self, value: String) -> std::result::Result<Self::Value, E> {
        Ok(JsonValue::String(value))
    }

    fn visit_seq<A>(self, mut seq: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: SeqAccess<'de>,
    {
        let Some(next_depth) = self.remaining_depth.checked_sub(1) else {
            return Err(de::Error::custom("JSON nesting is too deep"));
        };
        let mut values = Vec::new();
        while let Some(value) = seq.next_element_seed(StrictJsonSeed {
            remaining_depth: next_depth,
        })? {
            values.push(value);
        }
        Ok(JsonValue::Array(values))
    }

    fn visit_map<A>(self, mut map: A) -> std::result::Result<Self::Value, A::Error>
    where
        A: MapAccess<'de>,
    {
        let Some(first_key) = map.next_key::<String>()? else {
            if self.remaining_depth == 0 {
                return Err(de::Error::custom("JSON nesting is too deep"));
            }
            return Ok(JsonValue::Object(BTreeMap::new()));
        };
        if first_key == SERDE_JSON_NUMBER_TOKEN {
            let token: String = map.next_value()?;
            token
                .parse::<serde_json::Number>()
                .map_err(de::Error::custom)?;
            if map.next_key::<de::IgnoredAny>()?.is_some() {
                return Err(de::Error::custom("unexpected extra keys in JSON number"));
            }
            return Ok(JsonValue::Number(token));
        }
        let Some(next_depth) = self.remaining_depth.checked_sub(1) else {
            return Err(de::Error::custom("JSON nesting is too deep"));
        };
        let child_seed = StrictJsonSeed {
            remaining_depth: next_depth,
        };
        let mut object = BTreeMap::new();
        let first_value = map.next_value_seed(child_seed)?;
        object.insert(first_key, first_value);
        while let Some(key) = map.next_key::<String>()? {
            if object.contains_key(&key) {
                return Err(de::Error::custom("duplicate JSON key"));
            }
            let value = map.next_value_seed(child_seed)?;
            object.insert(key, value);
        }
        Ok(JsonValue::Object(object))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn parser_rejects_duplicate_object_keys() {
        assert!(parse_json(br#"{"id":1,"id":2}"#, 8).is_err());
    }

    #[test]
    fn parser_rejects_excessive_nesting_depth() {
        assert!(parse_json(br#"[[[]]]"#, 2).is_err());
        assert!(parse_json(br#"{"a":{"b":{"c":1}}}"#, 2).is_err());
        assert!(parse_json(br#"{"a":{"b":1}}"#, 2).is_ok());
    }

    #[test]
    fn parser_accepts_standard_number_tokens() {
        for token in ["-1", "0", "1.25", "-0.25e+2", "18446744073709551616"] {
            let value = parse_json(token.as_bytes(), 1).expect("valid JSON number");
            assert_eq!(value.number_token(), Some(token));
            assert!(matches!(value, JsonValue::Number(_)));
        }
        let neg_zero = parse_json(b"-0", 1).expect("valid JSON -0");
        assert!(matches!(neg_zero, JsonValue::Number(_)));
        assert_eq!(neg_zero.as_f32(), Some(0.0));
    }

    #[test]
    fn parser_rejects_malformed_number_tokens() {
        for token in ["01", "-01", "-.1", "1.", "1e", "1e+", "+1"] {
            assert!(parse_json(token.as_bytes(), 1).is_err(), "accepted {token}");
        }
    }

    #[test]
    fn parser_decodes_supplementary_unicode() {
        assert_eq!(
            parse_json(br#""\uD83D\uDE00""#, 1).unwrap(),
            JsonValue::String("😀".into())
        );
    }

    #[test]
    fn parser_rejects_invalid_utf8_before_string_scanning() {
        assert!(parse_json(b"{\"value\":\xc3}", 8).is_err());
    }

    #[test]
    fn parser_rejects_invalid_surrogates() {
        for input in [
            &br#""\uD83D""#[..],
            &br#""\uDE00""#[..],
            &br#""\uDE00\uD83D""#[..],
        ] {
            assert!(parse_json(input, 1).is_err());
        }
    }

    #[test]
    fn parser_rejects_spoofed_serde_number_token_objects() {
        assert!(
            parse_json(br#"{"$serde_json::private::Number":"not-a-number"}"#, 4).is_err(),
            "spoofed non-number token must be rejected"
        );
        assert!(
            parse_json(br#"{"$serde_json::private::Number":"123","extra":456}"#, 4).is_err(),
            "spoofed number object with extra keys must be rejected"
        );
    }
}
