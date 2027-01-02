//! Bounds what YAML aliases and tag prefixes can expand to before a document is built in memory.

use std::fmt;

use serde::de::{
    DeserializeSeed, Deserializer, EnumAccess, Error, MapAccess, SeqAccess, VariantAccess, Visitor,
};

/// Charged for every scalar, sequence and mapping, on top of its text.
const VALUE_COST: usize = 16;
/// Without aliases or tag prefixes, no document costs more than this for each of its bytes.
const COST_PER_BYTE: usize = 32;

/// Walks the document without storing it and refuses one that expands past the
/// budget. A syntax error is left to the parser.
pub(super) fn check(content: &str) -> anyhow::Result<()> {
    if !content.contains('*') && !content.contains("%TAG") {
        return Ok(());
    }
    let limit = content
        .len()
        .saturating_mul(COST_PER_BYTE)
        .max(super::MAX_SUBSCRIPTION_BYTES);
    let mut left = Some(limit);
    let _ = Walk(&mut left).deserialize(serde_yaml::Deserializer::from_str(content));
    anyhow::ensure!(
        left.is_some(),
        "subscription YAML expands past the size limit"
    );
    Ok(())
}

/// The remaining budget; `None` once it is exhausted.
struct Walk<'a>(&'a mut Option<usize>);

impl Walk<'_> {
    fn charge<E: Error>(&mut self, text: usize) -> Result<(), E> {
        *self.0 = self.0.and_then(|left| left.checked_sub(VALUE_COST + text));
        match self.0 {
            Some(_) => Ok(()),
            None => Err(E::custom("YAML budget exhausted")),
        }
    }
}

impl<'de> DeserializeSeed<'de> for Walk<'_> {
    type Value = ();

    fn deserialize<D: Deserializer<'de>>(self, deserializer: D) -> Result<(), D::Error> {
        deserializer.deserialize_any(self)
    }
}

impl<'de> Visitor<'de> for Walk<'_> {
    type Value = ();

    fn expecting(&self, formatter: &mut fmt::Formatter) -> fmt::Result {
        formatter.write_str("any YAML value")
    }

    fn visit_unit<E: Error>(mut self) -> Result<(), E> {
        self.charge(0)
    }

    fn visit_bool<E: Error>(mut self, _: bool) -> Result<(), E> {
        self.charge(0)
    }

    fn visit_i64<E: Error>(mut self, _: i64) -> Result<(), E> {
        self.charge(0)
    }

    fn visit_u64<E: Error>(mut self, _: u64) -> Result<(), E> {
        self.charge(0)
    }

    fn visit_f64<E: Error>(mut self, _: f64) -> Result<(), E> {
        self.charge(0)
    }

    fn visit_str<E: Error>(mut self, text: &str) -> Result<(), E> {
        self.charge(text.len())
    }

    fn visit_seq<A: SeqAccess<'de>>(mut self, mut items: A) -> Result<(), A::Error> {
        self.charge(0)?;
        while items.next_element_seed(Walk(self.0))?.is_some() {}
        Ok(())
    }

    fn visit_map<A: MapAccess<'de>>(mut self, mut entries: A) -> Result<(), A::Error> {
        self.charge(0)?;
        while entries.next_key_seed(Walk(self.0))?.is_some() {
            entries.next_value_seed(Walk(self.0))?;
        }
        Ok(())
    }

    /// A tagged value: the tag, then its payload.
    fn visit_enum<A: EnumAccess<'de>>(self, tagged: A) -> Result<(), A::Error> {
        let ((), payload) = tagged.variant_seed(Walk(self.0))?;
        payload.newtype_variant_seed(Walk(self.0))
    }
}
