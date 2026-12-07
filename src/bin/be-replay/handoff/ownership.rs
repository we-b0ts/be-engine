//! Load recorded sequence ownership only when a workflow operation needs it.

use std::{borrow::Cow, collections::BTreeMap, fmt, sync::OnceLock};

use anyhow::{Context, Result};
use serde::{
    Deserialize, Deserializer, Serialize, Serializer,
    de::{IgnoredAny, MapAccess, Visitor},
};
use serde_json::value::RawValue;

use super::Ownership;

type OwnerMap = BTreeMap<String, Ownership>;

#[derive(Debug, Default)]
pub(super) struct Owners {
    stored: Option<Box<RawValue>>,
    decoded: OnceLock<serde_json::Result<OwnerMap>>,
    looked_up: OnceLock<(u64, Option<Ownership>)>,
}

impl Owners {
    pub(super) fn read(&self) -> Result<&OwnerMap> {
        self.decoded
            .get_or_init(|| match &self.stored {
                Some(raw) => serde_json::from_str(raw.get()),
                None => Ok(OwnerMap::new()),
            })
            .as_ref()
            .map_err(|error| anyhow::anyhow!("decode sequence ownership: {error}"))
    }

    pub(super) fn edit(&mut self) -> Result<&mut OwnerMap> {
        self.read()?;
        self.stored = None;
        Ok(self
            .decoded
            .get_mut()
            .expect("initialized owner map")
            .as_mut()
            .expect("decoded owner map"))
    }

    pub(super) fn find(&self, seq: u64) -> Result<Option<Cow<'_, Ownership>>> {
        let key = seq.to_string();
        if self.decoded.get().is_some() {
            return Ok(self.read()?.get(&key).map(Cow::Borrowed));
        }
        if let Some((previous, owner)) = self.looked_up.get()
            && *previous == seq
        {
            return Ok(owner.as_ref().map(Cow::Borrowed));
        }
        let Some(raw) = &self.stored else {
            return Ok(None);
        };
        let mut deserializer = serde_json::Deserializer::from_str(raw.get());
        let owner = deserializer
            .deserialize_map(FindOwner(&key))
            .context("read ownership for the requested Source sequence")?;
        if self.looked_up.get().is_none() {
            let _ = self.looked_up.set((seq, owner.clone()));
        }
        Ok(owner.map(Cow::Owned))
    }
}

impl<'de> Deserialize<'de> for Owners {
    fn deserialize<D: Deserializer<'de>>(deserializer: D) -> Result<Self, D::Error> {
        let raw = Box::<RawValue>::deserialize(deserializer)?;
        if !raw.get().trim_start().starts_with('{') {
            return Err(serde::de::Error::custom("sequence ownership must be a map"));
        }
        Ok(Self {
            stored: Some(raw),
            ..Self::default()
        })
    }
}

impl Serialize for Owners {
    fn serialize<S: Serializer>(&self, serializer: S) -> Result<S::Ok, S::Error> {
        if let Some(raw) = &self.stored {
            return raw.serialize(serializer);
        }
        self.read()
            .map_err(serde::ser::Error::custom)?
            .serialize(serializer)
    }
}

#[derive(Deserialize)]
struct OwnerKey<'a>(#[serde(borrow)] Cow<'a, str>);

struct FindOwner<'a>(&'a str);

impl<'de> Visitor<'de> for FindOwner<'_> {
    type Value = Option<Ownership>;

    fn expecting(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str("sequence ownership by Source sequence")
    }

    fn visit_map<M: MapAccess<'de>>(self, mut map: M) -> Result<Self::Value, M::Error> {
        let mut owner = None;
        while let Some(OwnerKey(key)) = map.next_key()? {
            if key == self.0 {
                owner = Some(map.next_value()?);
            } else {
                map.next_value::<IgnoredAny>()?;
            }
        }
        Ok(owner)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn an_owner_lookup_keeps_the_rest_of_the_table_encoded() -> Result<()> {
        let input = r#"{"9":{"seq":9,"scope":"startup","group":"startup"},"10":{"seq":10,"scope":"api:/accounts","group":"accounts"}}"#;
        let mut owners: Owners = serde_json::from_str(input)?;
        assert_eq!(owners.find(10)?.context("missing owner")?.group, "accounts");
        assert!(matches!(owners.find(10)?, Some(Cow::Borrowed(_))));
        assert!(owners.find(11)?.is_none());
        assert!(owners.decoded.get().is_none());
        assert_eq!(serde_json::to_string(&owners)?, input);

        owners.edit()?.remove("10");
        assert!(owners.find(10)?.is_none());
        assert!(owners.find(9)?.is_some());
        Ok(())
    }
}
