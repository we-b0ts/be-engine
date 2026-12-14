//! A reply-free prefix understood on intercepted RESP2 connections.
use anyhow::{Context, Result, ensure};
use traffic_model::observation::{RequestObservation, RequestScope};
use uuid::Uuid;

use crate::RedisCommand;

const COMMAND: &str = "REPLAY.META";

pub(crate) fn require_resp2(command: &RedisCommand, version: u8) -> Result<()> {
    let upgrades = command.name == "HELLO"
        && command
            .args
            .first()
            .and_then(|arg| std::str::from_utf8(arg).ok())
            .and_then(|arg| arg.parse::<u8>().ok())
            == Some(3);
    ensure!(
        version == 2 && !upgrades && !crate::builtins::redis_is_unsupported(command),
        "Redis REPLAY.META requires a supported RESP2 command"
    );
    Ok(())
}

/// Write these bytes and the original command as one item on the same socket.
/// Only the original command has a reply.
pub fn encode_prefix(observation: &RequestObservation) -> Vec<u8> {
    let case = match observation.scope {
        RequestScope::Case { case_id } => case_id.to_string(),
        RequestScope::Process => "-".to_owned(),
    };
    crate::encode_array(&[
        COMMAND.as_bytes(),
        case.as_bytes(),
        observation.task_id.to_string().as_bytes(),
        observation.operation_id.to_string().as_bytes(),
    ])
}

/// Connection-local state shared by the recorder and the native Replay reader.
#[derive(Default)]
pub(crate) struct Prefix(Option<RequestObservation>, bool);

impl Prefix {
    pub(crate) fn consume(&mut self, command: &RedisCommand) -> Result<bool> {
        if command.name != COMMAND {
            return Ok(false);
        }
        ensure!(
            self.0.is_none(),
            "Redis REPLAY.META already awaits a command"
        );
        self.1 = matches!(command.args.as_slice(), [_,_,_,tag] if tag==b"scheduler");
        let fields = if self.1 {
            &command.args[..3]
        } else {
            &command.args
        };
        self.0 = Some(decode_prefix(fields)?);
        Ok(true)
    }

    pub(crate) fn scheduler(&self) -> bool {
        self.1
    }

    pub(crate) fn take(&mut self) -> Option<RequestObservation> {
        self.1 = false;
        self.0.take()
    }

    pub(crate) fn finish(&self) -> Result<()> {
        ensure!(
            self.0.is_none(),
            "Redis REPLAY.META has no following command"
        );
        Ok(())
    }
}

fn decode_prefix(args: &[Vec<u8>]) -> Result<RequestObservation> {
    let [case, task_id, operation_id] = args else {
        anyhow::bail!("Redis REPLAY.META requires a scope, task UUID and operation UUID");
    };
    let id = |value: &[u8]| -> Result<Uuid> {
        ensure!(value.len() == 36, "invalid Redis REPLAY.META UUID length");
        let id = Uuid::try_parse_ascii(value).context("invalid Redis REPLAY.META UUID")?;
        ensure!(!id.is_nil(), "Redis REPLAY.META UUID cannot be nil");
        Ok(id)
    };
    let scope = if case == b"-" {
        RequestScope::Process
    } else {
        RequestScope::Case { case_id: id(case)? }
    };
    Ok(RequestObservation {
        scope,
        task_id: id(task_id)?,
        operation_id: id(operation_id)?,
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use bytes::Bytes;

    #[test]
    fn prefix_requires_one_complete_scope_task_operation_tuple_per_command() -> Result<()> {
        let observation = RequestObservation {
            scope: RequestScope::Process,
            task_id: Uuid::new_v4(),
            operation_id: Uuid::new_v4(),
        };
        let encoded = encode_prefix(&observation);
        let marker = crate::redis_command(&Bytes::from(encoded))?;
        let mut prefix = Prefix::default();
        assert!(prefix.consume(&marker)?);
        assert!(prefix.finish().is_err());
        assert!(prefix.consume(&marker).is_err());
        assert_eq!(prefix.take(), Some(observation));
        assert!(prefix.take().is_none());
        prefix.finish()?;
        let mut tagged = marker;
        tagged.args.push(b"scheduler".to_vec());
        assert!(prefix.consume(&tagged)?);
        assert!(prefix.scheduler());
        assert_eq!(prefix.take(), Some(observation));
        assert!(!prefix.scheduler());
        tagged.args[3] = b"unknown".to_vec();
        assert!(prefix.consume(&tagged).is_err());
        let invalid = RedisCommand {
            name: COMMAND.into(),
            args: vec![b"invalid".to_vec()],
        };
        assert!(prefix.consume(&invalid).is_err());
        Ok(())
    }
}
