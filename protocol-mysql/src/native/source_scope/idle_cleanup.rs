//! Attest an idle pool rollback immediately after a proven transaction end.
use std::collections::{BTreeMap, BTreeSet};

use traffic_model::recording::ProtocolRef;
use traffic_protocol::connection::{DriverPrelude, ReplaySessionStep};
use uuid::Uuid;

use super::ScopeRecord;
use crate::{
    recorded::RecordedMysqlExchange, session_control, session_identity,
    types::SERVER_QUERY_INDEX_FLAGS,
};

const SERVER_STATUS_IN_TRANS: u16 = 1;
const SERVER_QUERY_WAS_SLOW: u16 = 1 << 11;
const QUERY_DIAGNOSTICS: u16 = SERVER_QUERY_INDEX_FLAGS | SERVER_QUERY_WAS_SLOW;

pub(super) fn prove(
    records: &BTreeMap<usize, &ScopeRecord>,
    steps: &BTreeMap<usize, ReplaySessionStep>,
    exclusions: &BTreeMap<usize, DriverPrelude>,
    sealed_ends: Option<&BTreeSet<usize>>,
    conflict_ends: &BTreeSet<usize>,
) -> BTreeMap<usize, DriverPrelude> {
    let mut wire_order = BTreeMap::<(Uuid, u64), Option<(usize, &ScopeRecord)>>::new();
    for (&position, &record) in records {
        let (Some(connection), Some(sequence)) = (
            record.exchange.connection_id,
            record.exchange.query_sequence,
        ) else {
            continue;
        };
        wire_order
            .entry((connection, sequence))
            .and_modify(|entry| *entry = None)
            .or_insert(Some((position, record)));
    }

    let mut excluded = BTreeMap::new();
    for (&(connection, sequence), cleanup) in &wire_order {
        let Some((position, cleanup)) = *cleanup else {
            continue;
        };
        if cleanup.exchange.command != "COM_QUERY"
            || !idle(cleanup.exchange.server_status_before)
            || !cleanup.exchange.sql.as_deref().is_some_and(|sql| {
                let sql = sql.trim();
                sql.strip_suffix(';')
                    .unwrap_or(sql)
                    .trim_end()
                    .eq_ignore_ascii_case("rollback")
            })
        {
            continue;
        }
        let Some((end_position, end)) = sequence
            .checked_sub(1)
            .and_then(|prior| wire_order.get(&(connection, prior)).copied().flatten())
        else {
            continue;
        };
        let proved_end = sealed_ends.is_some_and(|ends| ends.contains(&end_position))
            || matches!(
                steps.get(&end_position),
                Some(
                    ReplaySessionStep::Continue { end: true, .. }
                        | ReplaySessionStep::ReadOnlyEnd { .. }
                        | ReplaySessionStep::AutocommitCommit { .. }
                )
            )
            || exclusions.get(&end_position) == Some(&DriverPrelude::MysqlReadOnlyTransactionEnd);
        if !proved_end || !end.complete || !cleanup.complete {
            continue;
        }
        // ERR has no status flags. The transaction scanner already verified the
        // uninterrupted transaction through its successful rollback.
        let after_error = end.exchange.server_status_before.is_none()
            && session_control::successful_end(&end.exchange, &["rollback"])
            && (exclusions.get(&end_position) == Some(&DriverPrelude::MysqlReadOnlyTransactionEnd)
                || conflict_ends.contains(&end_position));
        if idle_rollback_after(&end.exchange, &cleanup.exchange, after_error) {
            excluded.insert(position, DriverPrelude::MysqlPostTransactionIdleRollback);
        }
    }
    excluded
}

// A slow COMMIT itself can set SERVER_QUERY_WAS_SLOW on its OK packet.
// Keep the exact wire continuity check in addition to proving idle state.
fn idle(status: Option<u16>) -> bool {
    status.is_some_and(|flags| flags & !QUERY_DIAGNOSTICS == 0)
}

fn idle_rollback_after(
    end: &RecordedMysqlExchange,
    cleanup: &RecordedMysqlExchange,
    after_error: bool,
) -> bool {
    let identity = session_identity::identity_from_exchange(end);
    // The prior query's index and latency diagnostics can still be set on entry to
    // COMMIT or ROLLBACK. They do not change the transaction state.
    (after_error
        || end
            .server_status_before
            .is_some_and(|flags| flags & !QUERY_DIAGNOSTICS == SERVER_STATUS_IN_TRANS))
        && idle(end.response.server_status)
        && cleanup.server_status_before == end.response.server_status
        && idle(cleanup.response.server_status)
        && identity.is_some()
        && session_identity::identity_from_exchange(cleanup) == identity
        && session_control::successful_end(end, &["commit", "rollback"])
        && session_control::successful_end(cleanup, &["rollback"])
        && captured_clean_control(end)
        && captured_clean_control(cleanup)
        && end
            .capture
            .as_ref()
            .zip(cleanup.capture.as_ref())
            .is_some_and(|(end, cleanup)| {
                end.process_epoch == cleanup.process_epoch && end.sequence < cleanup.sequence
            })
}

fn captured_clean_control(record: &RecordedMysqlExchange) -> bool {
    !record.lifecycle_cleanup
        && record.params.is_none()
        && record.response.wire_prefix.is_empty()
        && record.capture.as_ref().is_some_and(|capture| {
            capture.semantic_required
                && capture.sequence > 0
                && capture.effect_index == 0
                && capture.transformations.is_empty()
                && record.connection_id.zip(record.query_sequence).is_some_and(
                    |(connection, sequence)| {
                        capture.protocol_ref
                            == ProtocolRef::connection("mysql", connection, sequence)
                    },
                )
        })
}
