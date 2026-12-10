use std::fmt;

use serde::de::{MapAccess, Visitor};
use serde::ser::SerializeMap;
use serde::{Deserialize, Deserializer, Serialize, Serializer};

use super::{Resolvers, RuleTable, StageExpr};
use crate::dns::{
    DnsCacheConfig, DnsRequestRouting, DnsResponseRouting, DnsRouting, DnsRule, default_fallback,
};

pub(in crate::dns) fn ascii_name<'de, D: Deserializer<'de>>(d: D) -> Result<String, D::Error> {
    let mut name = String::deserialize(d)?;
    name.make_ascii_lowercase();
    Ok(name)
}

impl Serialize for Resolvers {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        s.collect_map(self.0.iter().map(|(key, value)| (key, value)))
    }
}

impl<'de> Deserialize<'de> for Resolvers {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        struct Names;

        impl<'de> Visitor<'de> for Names {
            type Value = Resolvers;

            fn expecting(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
                f.write_str("a map of DNS resolver declarations")
            }

            fn visit_map<A: MapAccess<'de>>(self, mut map: A) -> Result<Resolvers, A::Error> {
                let mut names = Vec::new();
                while let Some((mut name, chain)) = map.next_entry::<String, Vec<StageExpr>>()? {
                    name.make_ascii_lowercase();
                    names.push((name, chain));
                }
                Ok(Resolvers(names))
            }
        }

        d.deserialize_map(Names)
    }
}

impl Serialize for DnsRouting {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(table) = &self.flat {
            map.serialize_entry("flat", table)?;
        } else {
            if !self.request.is_default() {
                map.serialize_entry("request", &self.request)?;
            }
            if !self.response.is_default() {
                map.serialize_entry("response", &self.response)?;
            }
            map.serialize_entry("rules", &self.rules)?;
            map.serialize_entry("fallback", &self.fallback)?;
        }
        map.end()
    }
}

impl<'de> Deserialize<'de> for DnsRouting {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize)]
        #[serde(deny_unknown_fields)]
        struct Legacy {
            #[serde(default)]
            request: DnsRequestRouting,
            #[serde(default)]
            response: DnsResponseRouting,
            #[serde(default)]
            rules: Vec<DnsRule>,
            #[serde(default = "default_fallback", deserialize_with = "ascii_name")]
            fallback: String,
        }

        #[derive(Deserialize)]
        #[serde(untagged, deny_unknown_fields)]
        enum Input {
            Legacy(Legacy),
            Explicit { flat: RuleTable },
            Flat(RuleTable),
        }

        Ok(match Input::deserialize(d)? {
            Input::Legacy(v) => Self {
                request: v.request,
                response: v.response,
                rules: v.rules,
                fallback: v.fallback,
                flat: None,
            },
            Input::Flat(t) | Input::Explicit { flat: t } => Self {
                flat: Some(t),
                ..Self::default()
            },
        })
    }
}

impl Serialize for DnsCacheConfig {
    fn serialize<S: Serializer>(&self, s: S) -> Result<S::Ok, S::Error> {
        let mut map = s.serialize_map(None)?;
        if let Some(policy) = self.policy {
            map.serialize_entry("size", &self.max_size)?;
            map.serialize_entry("stale_ttl", &self.stale_reply_ttl)?;
            map.serialize_entry("stale_retention", &policy.stale_retention)?;
            map.serialize_entry("neg_ttl", &policy.neg_ttl)?;
            map.serialize_entry("persist", &policy.persist)?;
        } else {
            map.serialize_entry("enabled", &self.enabled)?;
            map.serialize_entry("stale_reply_ttl", &self.stale_reply_ttl)?;
            map.serialize_entry("max_size", &self.max_size)?;
        }
        map.serialize_entry("ttl", &self.ttl)?;
        map.end()
    }
}

impl<'de> Deserialize<'de> for DnsCacheConfig {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Deserialize, Default)]
        #[serde(default, deny_unknown_fields)]
        struct Fields {
            enabled: Option<bool>,
            max_size: Option<usize>,
            stale_reply_ttl: Option<u32>,
            ttl: Option<u64>,
            size: Option<usize>,
            stale_ttl: Option<u32>,
            neg_ttl: Option<u32>,
            stale_retention: Option<u32>,
            persist: Option<bool>,
        }

        let f = Fields::deserialize(d)?;
        let mut cfg = if f.enabled.is_some() || f.max_size.is_some() || f.stale_reply_ttl.is_some()
        {
            if f.size.is_some()
                || f.stale_ttl.is_some()
                || f.neg_ttl.is_some()
                || f.stale_retention.is_some()
                || f.persist.is_some()
            {
                return Err(serde::de::Error::custom(
                    "legacy and flat DNS cache settings cannot be combined",
                ));
            }
            let c = Self::default();
            Self {
                enabled: f.enabled.unwrap_or(c.enabled),
                max_size: f.max_size.unwrap_or(c.max_size),
                stale_reply_ttl: f.stale_reply_ttl.unwrap_or(c.stale_reply_ttl),
                ..c
            }
        } else {
            let mut c = Self::flat();
            let p = c.policy.as_mut().unwrap();
            p.neg_ttl = f.neg_ttl.unwrap_or(p.neg_ttl);
            p.stale_retention = f.stale_retention.unwrap_or(p.stale_retention);
            p.persist = f.persist.unwrap_or(p.persist);
            c.max_size = f.size.unwrap_or(c.max_size);
            c.stale_reply_ttl = f.stale_ttl.unwrap_or(c.stale_reply_ttl);
            c
        };
        cfg.ttl = f.ttl.unwrap_or(cfg.ttl);
        Ok(cfg)
    }
}

pub(super) fn ascii_names<'de, D: Deserializer<'de>>(d: D) -> Result<Vec<String>, D::Error> {
    let mut names = Vec::<String>::deserialize(d)?;
    names.iter_mut().for_each(|n| n.make_ascii_lowercase());
    Ok(names)
}

impl<'de> Deserialize<'de> for super::Sources {
    fn deserialize<D: Deserializer<'de>>(d: D) -> Result<Self, D::Error> {
        #[derive(Default, Deserialize)]
        #[serde(default)]
        struct Legacy {
            optimistic_cache: Option<serde::de::IgnoredAny>,
            optimistic_cache_ttl: Option<serde::de::IgnoredAny>,
            optimistic_stale_reply_ttl: Option<serde::de::IgnoredAny>,
            max_cache_size: Option<serde::de::IgnoredAny>,
        }
        let claims = Legacy::deserialize(d)?;
        Ok(Self {
            legacy_cache: claims.optimistic_cache.is_some()
                || claims.optimistic_cache_ttl.is_some()
                || claims.optimistic_stale_reply_ttl.is_some()
                || claims.max_cache_size.is_some(),
            ..Self::default()
        })
    }
}
