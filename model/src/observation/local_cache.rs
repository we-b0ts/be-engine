//! Source cache metadata and the Target-only Replay control protocol.

use anyhow::{Result, ensure};
use serde::{Deserialize, Serialize};
use uuid::Uuid;

pub const SOURCE_OBSERVATIONS: &str = "source-observations.jsonl";
pub const TARGET_SOCKET: &str = "/traffic-e2e/replay/cache.sock";
pub const TARGET_SOCKET_ENV: &str = "BRZ_REPLAY_CACHE_SOCKET";

#[derive(Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct LocalCacheEvent {
    pub name: String,
    pub instance_id: Uuid,
    pub key_sha256: String,
    pub operation: CacheOperation,
}

impl LocalCacheEvent {
    pub fn validate(&self) -> Result<()> {
        validate_key(&self.name, &self.key_sha256)?;
        ensure!(!self.instance_id.is_nil(), "empty LocalCache instance ID");
        Ok(())
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheOperation {
    Hit {},
    Miss { joined_inflight: bool },
    Write { ttl_ms: u64 },
    Invalidate {},
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheRequestOperation {
    Lookup {},
    Write { ttl_ms: u64 },
    Invalidate {},
}

impl CacheOperation {
    pub fn request(&self) -> CacheRequestOperation {
        match *self {
            Self::Hit {} | Self::Miss { .. } => CacheRequestOperation::Lookup {},
            Self::Write { ttl_ms } => CacheRequestOperation::Write { ttl_ms },
            Self::Invalidate {} => CacheRequestOperation::Invalidate {},
        }
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheRequest {
    pub case_id: Option<Uuid>,
    pub name: String,
    pub key_sha256: String,
    pub operation: CacheRequestOperation,
}

impl CacheRequest {
    pub fn validate(&self) -> Result<()> {
        validate_key(&self.name, &self.key_sha256)?;
        ensure!(
            self.case_id.is_none_or(|id| !id.is_nil()),
            "empty LocalCache request case ID"
        );
        Ok(())
    }
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum CacheReply {
    Granted { operation: CacheOperation },
    Rejected { reason: String },
}

#[derive(Debug, Deserialize, Serialize)]
#[serde(deny_unknown_fields)]
pub struct CacheReceipt {
    pub applied: bool,
}

fn validate_key(name: &str, digest: &str) -> Result<()> {
    ensure!(
        (1..=64).contains(&name.len())
            && name
                .bytes()
                .all(|byte| byte.is_ascii_alphanumeric() || b"._-".contains(&byte)),
        "invalid LocalCache name"
    );
    ensure!(
        digest.len() == 64
            && digest
                .bytes()
                .all(|byte| byte.is_ascii_digit() || (b'a'..=b'f').contains(&byte)),
        "invalid LocalCache key digest"
    );
    Ok(())
}
