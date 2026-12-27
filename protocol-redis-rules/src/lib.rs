//! Redis declarations shared by policy compilation and the RESP provider.
use serde::{Deserialize, Serialize};

pub mod keys;
pub use keys::KeySelector;
mod publish;
pub use publish::{RedisPublishPredicate, validate_publish};
pub mod script;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RedisContainer {
    String,
    Hash,
    List,
}

#[cfg(test)]
mod tests;
