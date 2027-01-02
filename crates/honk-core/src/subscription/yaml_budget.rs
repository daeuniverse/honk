//! Rejects YAML `%TAG` directives and bounds alias expansion while building `Value` in one pass.

use std::fmt;

use serde::de::{
    DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess, VariantAccess, Visitor,
};
use serde_yaml::{
    Mapping, Sequence, Value,
    mapping::Entry,
    value::{Tag, TaggedValue},
};

/// Hard ceiling on estimated in-memory `Value` size, independent of comments or whitespace.
const MAX_YAML_BYTES: usize = 64 * 1024 * 1024;
const VALUE_COST: usize = size_of::<Value>();
const MAP_ENTRY_OVERHEAD: usize = size_of::<u64>() * 2;

#[derive(Debug, thiserror::Error)]
pub(super) enum YamlError {
    #[error("{0}")]
    Limit(&'static str),
    #[error(transparent)]
    Syntax(#[from] serde_yaml::Error),
}

impl YamlError {
    pub(super) fn is_limit(&self) -> bool {
        matches!(self, Self::Limit(_))
    }
}

/// Rejects `%TAG` directives before `libyaml` runs and deserializes `Value` in one bounded pass.
pub(super) fn parse_yaml(content: &str) -> Result<Value, YamlError> {
    if has_tag_directive(content) {
        return Err(YamlError::Limit(
            "subscription YAML uses disallowed %TAG directive",
        ));
    }
    let mut left = Some(MAX_YAML_BYTES);
    let value = Bounded(&mut left).deserialize(serde_yaml::Deserializer::from_str(content));
    if left.is_none() {
        return Err(YamlError::Limit(
            "subscription YAML expands past the size limit",
        ));
    }
    value.map_err(YamlError::Syntax)
}

fn has_tag_directive(content: &str) -> bool {
    content
        .split(['\n', '\r', '\u{0085}', '\u{2028}', '\u{2029}'])
        .any(|line| {
            line.trim_start_matches('\u{feff}')
                .strip_prefix("%TAG")
                .is_some_and(|rest| {
                    rest.starts_with([' ', '\t'])
                        && rest.trim_start_matches([' ', '\t']).starts_with('!')
                })
        })
}

struct Bounded<'a>(&'a mut Option<usize>);

impl Bounded<'_> {
    fn charge<E: Error>(&mut self, bytes: usize) -> Result<(), E> {
        *self.0 = self.0.and_then(|left| left.checked_sub(bytes));
        self.0
            .map(|_| ())
            .ok_or_else(|| E::custom("YAML budget exhausted"))
    }
    fn leaf<E: Error>(&mut self, value: Value) -> Result<Value, E> {
        self.charge(VALUE_COST)?;
        Ok(value)
    }
}

impl<'de> DeserializeSeed<'de> for Bounded<'_> {
    type Value = Value;

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<Value, D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Bounded<'_> {
    type Value = Value;

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any YAML value")
    }
    fn visit_unit<E: Error>(mut self) -> Result<Value, E> {
        self.leaf(Value::Null)
    }
    fn visit_none<E: Error>(mut self) -> Result<Value, E> {
        self.leaf(Value::Null)
    }
    fn visit_bool<E: Error>(mut self, v: bool) -> Result<Value, E> {
        self.leaf(Value::Bool(v))
    }
    fn visit_i64<E: Error>(mut self, v: i64) -> Result<Value, E> {
        self.leaf(Value::Number(v.into()))
    }
    fn visit_u64<E: Error>(mut self, v: u64) -> Result<Value, E> {
        self.leaf(Value::Number(v.into()))
    }
    fn visit_f64<E: Error>(mut self, v: f64) -> Result<Value, E> {
        self.leaf(Value::Number(v.into()))
    }
    fn visit_str<E: Error>(mut self, text: &str) -> Result<Value, E> {
        self.charge(VALUE_COST.saturating_add(text.len()))?;
        Ok(Value::String(text.to_owned()))
    }
    fn visit_seq<A: SeqAccess<'de>>(mut self, mut items: A) -> Result<Value, A::Error> {
        self.charge(VALUE_COST)?;
        let mut seq = Sequence::new();
        while let Some(item) = items.next_element_seed(Bounded(self.0))? {
            if seq.is_empty() {
                self.charge(3 * VALUE_COST)?;
            }
            seq.push(item);
        }
        Ok(Value::Sequence(seq))
    }
    fn visit_map<A: MapAccess<'de>>(mut self, mut entries: A) -> Result<Value, A::Error> {
        self.charge(VALUE_COST)?;
        let mut map = Mapping::new();
        while let Some(key) = entries.next_key_seed(Bounded(self.0))? {
            let extra = if map.is_empty() {
                6 * VALUE_COST + MAP_ENTRY_OVERHEAD
            } else {
                MAP_ENTRY_OVERHEAD
            };
            self.charge(extra)?;
            match map.entry(key) {
                Entry::Occupied(_) => return Err(Error::custom("duplicate entry in YAML map")),
                Entry::Vacant(slot) => {
                    slot.insert(entries.next_value_seed(Bounded(self.0))?);
                }
            }
        }
        Ok(Value::Mapping(map))
    }
    fn visit_enum<A: EnumAccess<'de>>(mut self, tagged: A) -> Result<Value, A::Error> {
        let (Value::String(tag), payload) = tagged.variant_seed(Bounded(self.0))? else {
            return Err(Error::custom("expected YAML tag"));
        };
        if tag.is_empty() {
            return Err(Error::custom("empty YAML tag"));
        }
        self.charge(size_of::<Tag>())?;
        let value = payload.newtype_variant_seed(Bounded(self.0))?;
        Ok(Value::Tagged(Box::new(TaggedValue {
            tag: Tag::new(tag),
            value,
        })))
    }
}
