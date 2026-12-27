//! Byte-preserving Redis key selectors.
use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum KeySelector {
    Exact {
        value: String,
    },
    Affix {
        prefix: String,
        #[serde(default)]
        suffix: String,
    },
    Numeric {
        prefix: String,
        #[serde(default)]
        suffix: String,
    },
}

impl KeySelector {
    pub fn exact(&self) -> Option<&str> {
        match self {
            Self::Exact { value } => Some(value),
            _ => None,
        }
    }

    pub fn matches(&self, key: &[u8]) -> bool {
        match self {
            Self::Exact { value } => key == value.as_bytes(),
            Self::Affix { prefix, suffix } => {
                matches_redis_key(key, prefix.as_bytes(), suffix.as_bytes())
            }
            Self::Numeric { prefix, suffix } => {
                matches_redis_numeric_key_pattern(key, prefix.as_bytes(), suffix.as_bytes())
            }
        }
    }

    pub fn validate(&self) -> Result<()> {
        match self {
            Self::Exact { value } => {
                ensure!(
                    !value.trim().is_empty()
                        && value.len() <= 1024
                        && !value.contains(['\r', '\n', '\0']),
                    "exact key must be a bounded nonempty single line"
                );
                Ok(())
            }
            Self::Affix { prefix, suffix } | Self::Numeric { prefix, suffix } => {
                ensure!(
                    !prefix.is_empty() || !suffix.is_empty(),
                    "key selector requires fixed affixes"
                );
                ensure!(
                    prefix.len() <= 1024
                        && suffix.len() <= 1024
                        && !prefix.contains(['\r', '\n', '\0'])
                        && !suffix.contains(['\r', '\n', '\0']),
                    "invalid key affixes"
                );
                Ok(())
            }
        }
    }

    /// Conservatively retain potential conflicts between two unbounded patterns.
    /// An exact key can always be checked using the same byte matcher as capture.
    pub fn may_overlap(&self, other: &Self) -> bool {
        match (self, other) {
            (Self::Exact { value }, other) | (other, Self::Exact { value }) => {
                other.matches(value.as_bytes())
            }
            (
                Self::Affix {
                    prefix: a,
                    suffix: b,
                }
                | Self::Numeric {
                    prefix: a,
                    suffix: b,
                },
                Self::Affix {
                    prefix: c,
                    suffix: d,
                }
                | Self::Numeric {
                    prefix: c,
                    suffix: d,
                },
            ) => (a.starts_with(c) || c.starts_with(a)) && (b.ends_with(d) || d.ends_with(b)),
        }
    }
}

pub fn matches_redis_key(key: &[u8], prefix: &[u8], suffix: &[u8]) -> bool {
    key.starts_with(prefix) && key.ends_with(suffix)
}

pub fn matches_redis_numeric_key_pattern(key: &[u8], prefix: &[u8], suffix: &[u8]) -> bool {
    let Some(middle) = key
        .strip_prefix(prefix)
        .and_then(|value| value.strip_suffix(suffix))
    else {
        return false;
    };
    !middle.is_empty() && middle.iter().all(u8::is_ascii_digit)
}
