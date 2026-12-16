//! Strip the Source driver's private observation comment before capture and forwarding.
use anyhow::{Context, Result, ensure};
use traffic_model::observation::{RequestObservation, RequestScope};
use uuid::Uuid;

use crate::{MysqlPacket, continuation::MAX_PACKET_PAYLOAD_LEN};

const PREFIX: &[u8] = b"/*REPLAY.META ";
const SUFFIX: &[u8] = b"*/ ";
const MAX_FIELDS_BYTES: usize = 3 * 36 + 2;

pub(crate) fn is_sql_command(packet: &MysqlPacket) -> bool {
    packet.sequence_id == 0 && matches!(packet.payload.first(), Some(0x03 | 0x16))
}

pub(crate) fn take(packet: &mut MysqlPacket) -> Result<Option<RequestObservation>> {
    if !is_sql_command(packet) {
        return Ok(None);
    }
    let Some((observation, rest)) = parse_sql(&packet.payload[1..])? else {
        return Ok(None);
    };
    let sql_start = packet.payload.len() - rest.len();
    if packet.payload.len() == MAX_PACKET_PAYLOAD_LEN {
        // A full packet indicates continuation. Keep its physical size so
        // the upstream and client agree on the subsequent packet sequence.
        packet.payload[1..sql_start].fill(b' ');
    } else {
        packet.payload.drain(1..sql_start);
    }
    Ok(Some(observation))
}

pub(crate) fn parse_sql(sql: &[u8]) -> Result<Option<(RequestObservation, &[u8])>> {
    let Some(fields_and_sql) = sql.strip_prefix(PREFIX) else {
        ensure!(
            !sql.starts_with(b"/*REPLAY.META"),
            "malformed MySQL REPLAY.META comment"
        );
        return Ok(None);
    };
    let end = fields_and_sql
        .windows(SUFFIX.len())
        .take(MAX_FIELDS_BYTES + 1)
        .position(|window| window == SUFFIX)
        .context("unterminated MySQL REPLAY.META comment")?;
    let mut fields = fields_and_sql[..end].split(|&byte| byte == b' ');
    let case = fields
        .next()
        .context("MySQL REPLAY.META is missing Case ID")?;
    let scope = if case == b"-" {
        RequestScope::Process
    } else {
        RequestScope::Case { case_id: id(case)? }
    };
    let task_id = id(fields
        .next()
        .context("MySQL REPLAY.META is missing Task ID")?)?;
    let operation_id = id(fields
        .next()
        .context("MySQL REPLAY.META is missing operation ID")?)?;
    ensure!(
        fields.next().is_none(),
        "MySQL REPLAY.META requires three fields"
    );
    let rest = &fields_and_sql[end + SUFFIX.len()..];
    ensure!(
        !rest.starts_with(b"/*REPLAY.META"),
        "duplicate MySQL REPLAY.META comment"
    );
    Ok(Some((
        RequestObservation {
            scope,
            task_id,
            operation_id,
        },
        rest,
    )))
}

/// Connection controls are already owned by the native session proof.
pub(crate) fn is_application_sql(sql: &str) -> bool {
    if crate::savepoint::parse(sql).is_some() {
        return false;
    }
    use crate::sql::{Token, tokens_shared};
    let Some(tokens) = tokens_shared(sql) else {
        return true;
    };
    let Some(Token::Word(keyword)) = tokens.first() else {
        return true;
    };
    !matches!(
        keyword.as_str(),
        "set" | "use" | "begin" | "start" | "commit" | "rollback" | "savepoint" | "release"
    ) && !is_database_observation(sql)
}

pub(crate) fn is_database_observation(sql: &str) -> bool {
    !["/*", "--", "#"].iter().any(|marker| sql.contains(marker))
        && crate::values::normalize_sql(sql) == "select database()"
}

fn id(value: &[u8]) -> Result<Uuid> {
    ensure!(value.len() == 36, "invalid MySQL REPLAY.META UUID length");
    let id = Uuid::try_parse_ascii(value).context("invalid MySQL REPLAY.META UUID")?;
    ensure!(!id.is_nil(), "MySQL REPLAY.META UUID cannot be nil");
    Ok(id)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn invalid_prefix_is_rejected_and_ordinary_sql_is_unchanged() -> Result<()> {
        for payload in [
            b"\x03/*REPLAY.META incomplete*/ SELECT 1".as_slice(),
            b"\x03/*REPLAY.META -",
        ] {
            let mut packet = MysqlPacket {
                sequence_id: 0,
                payload: payload.to_vec(),
            };
            assert!(take(&mut packet).is_err());
        }
        let mut packet = MysqlPacket {
            sequence_id: 0,
            payload: b"\x03/* application */ SELECT 1".to_vec(),
        };
        let original = packet.clone();
        assert_eq!(take(&mut packet)?, None);
        assert_eq!(packet, original);
        Ok(())
    }
}
