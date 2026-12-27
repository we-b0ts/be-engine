//! Prove the SQLAlchemy/PyMySQL prelude on each physical connection.
use std::collections::{BTreeMap, BTreeSet};

use traffic_model::recording::ProtocolRef;
use traffic_protocol::connection::DriverPrelude;
use uuid::Uuid;

use crate::{isolation, recorded::RecordedMysqlExchange, session_control, session_identity};

use super::{ScopeRecord, missing_table_metadata_read, opens_implicit_read_transaction};

// Include the first operation following the startup commands on each tape.
pub(crate) const SETUP_PREFIX_RECORDS: usize = STARTUP_COMMANDS.len() + 1;
const CONNECTION_COMMAND_COUNT: usize = 6;
const MAX_POOLED_PREFIX: usize = 16;
const STARTUP_COMMANDS: [&str; 12] = [
    "set names",
    "set time_zone",
    "set autocommit = 0",
    "set names",
    "set session transaction isolation level read committed",
    "commit",
    "select version()",
    "select database()",
    "select @@transaction_isolation",
    "select @@sql_mode",
    "select @@lower_case_table_names",
    "rollback",
];

type WireEntry<'a> = (u64, usize, &'a ScopeRecord);

pub(super) fn prove(
    records: &BTreeMap<usize, ScopeRecord>,
    independent_tail: &mut BTreeSet<usize>,
) -> BTreeMap<usize, DriverPrelude> {
    let mut connections = BTreeMap::<Uuid, Vec<WireEntry<'_>>>::new();
    for (&position, record) in records {
        let event = &record.exchange;
        let (Some(connection), Some(sequence)) = (event.connection_id, event.query_sequence) else {
            continue;
        };
        connections
            .entry(connection)
            .or_default()
            .push((sequence, position, record));
    }
    let mut excluded = BTreeMap::new();
    for mut wire in connections.into_values() {
        wire.sort_unstable_by_key(|(sequence, _, _)| *sequence);
        let command_count = if valid(&wire, STARTUP_COMMANDS.len()) {
            prove_reused_scan(&wire[CONNECTION_COMMAND_COUNT..], independent_tail);
            STARTUP_COMMANDS.len()
        } else if let Some(pooled) = pooled_command_count(&wire) {
            prove_read_tail(&wire[pooled..], independent_tail);
            prove_reused_scan(&wire[pooled..], independent_tail);
            pooled
        } else {
            continue;
        };
        for &(_, position, record) in &wire[..command_count] {
            if record
                .exchange
                .capture
                .as_ref()
                .is_some_and(|capture| capture.semantic_required)
            {
                excluded.insert(position, DriverPrelude::MysqlSqlalchemyPymysql);
            }
        }
        let mut tail = command_count;
        if command_count == STARTUP_COMMANDS.len()
            && let Some([(_, _, probe), (sequence, position, cleanup)]) =
                wire.get(command_count..command_count + 2)
            && *sequence == command_count as u64 + 2
            && idle_metadata_rollback(&probe.exchange, &cleanup.exchange)
        {
            excluded.insert(*position, DriverPrelude::MysqlIdleMetadataRollback);
            if probe.complete && cleanup.complete {
                tail += 2;
            }
        }
        prove_checkouts(
            &wire[tail..],
            &wire[tail - 1].2.exchange,
            &BTreeSet::new(),
            &mut excluded,
        );
    }
    excluded
}

/// Replay evidence can omit nonsemantic charset setup. Start from an
/// already sealed idle isolation/commit pair, never infer a pool from SQL alone.
pub(super) fn resume_sealed_checkouts(
    records: &BTreeMap<usize, ScopeRecord>,
    anchors: &super::TransactionReproofAnchors,
    excluded: &mut BTreeMap<usize, DriverPrelude>,
    independent_tail: &mut BTreeSet<usize>,
) {
    let mut connections = BTreeMap::<Uuid, Vec<WireEntry<'_>>>::new();
    for (&position, record) in records {
        if let (Some(connection), Some(sequence)) = (
            record.exchange.connection_id,
            record.exchange.query_sequence,
        ) {
            connections
                .entry(connection)
                .or_default()
                .push((sequence, position, record));
        }
    }
    for mut wire in connections.into_values() {
        wire.sort_unstable_by_key(|entry| entry.0);
        if wire.windows(2).any(|pair| pair[0].0 == pair[1].0) {
            continue;
        }
        if let Some(stop) = anchors.prefix_end {
            let end = wire.partition_point(|entry| (entry.1 as u64) < stop);
            let prefix = &wire[..end];
            prove_diagnostic_tail(prefix, independent_tail);
            // The upstream can fail before the recording itself is interrupted.
            // Leave the partial result unverified, but preserve the usable scan
            // up to that admission for diagnosis.
            if let Some(at) =
                prefix.iter().position(|(_, _, row)| {
                    row.exchange.response.status == "error"
                        && row.exchange.parse_warnings.iter().any(|warning| {
                            warning == "unsupported partial MySQL result before error"
                        })
                })
            {
                prove_diagnostic_tail(&prefix[..at], independent_tail);
            }
        }
        // Old schedules can retain a locking transaction start while failing
        // to classify the preceding driver controls. Reprove only those controls.
        if let Some(count) = pooled_command_count(&wire)
            && anchors.transaction_starts.contains(&(wire[count].1 as u64))
            && wire[..count]
                .iter()
                .all(|entry| !anchors.sealed.contains(&(entry.1 as u64)))
        {
            for &(_, position, record) in &wire[..count] {
                if record
                    .exchange
                    .capture
                    .as_ref()
                    .is_some_and(|c| c.semantic_required)
                {
                    excluded.insert(position, DriverPrelude::MysqlSqlalchemyPymysql);
                }
            }
            prove_checkouts(
                &wire[count..],
                &wire[count - 1].2.exchange,
                &anchors.sealed,
                excluded,
            );
            continue;
        }
        for (index, pair) in wire.windows(2).enumerate() {
            let [mode, commit] = pair else { continue };
            if !pair
                .iter()
                .all(|entry| anchors.pool_setup.contains(&(entry.1 as u64)))
            {
                continue;
            }
            let event = &mode.2.exchange;
            if let Some(identity) = session_identity::identity_from_exchange(event)
                && let Some(capture) = event.capture.as_ref()
                && idle_checkout(mode, commit, &identity, capture.process_epoch)
            {
                let tail = &wire[index + 2..];
                if let Some((sequence, position, first)) = tail.first()
                    && commit.0.checked_add(1) == Some(*sequence)
                    && commit.1 < *position
                    && session_identity::identity_from_exchange(&first.exchange).as_ref()
                        == Some(&identity)
                    && first
                        .exchange
                        .capture
                        .as_ref()
                        .is_some_and(|c| c.process_epoch == capture.process_epoch)
                    && opens_implicit_read_transaction(&first.exchange)
                {
                    prove_read_tail(tail, independent_tail);
                }
                if commit.0.checked_add(1) == tail.first().map(|e| e.0)
                    && tail.first().is_some_and(|(_, pos, first)| {
                        *pos > commit.1
                            && session_identity::identity_from_exchange(&first.exchange).as_ref()
                                == Some(&identity)
                            && first
                                .exchange
                                .capture
                                .as_ref()
                                .is_some_and(|c| c.process_epoch == capture.process_epoch)
                    })
                {
                    prove_reused_scan(tail, independent_tail);
                }
                prove_checkouts(tail, &commit.2.exchange, &anchors.sealed, excluded);
                break;
            }
        }
    }
}

pub(super) fn continue_after_metadata_rollback(
    records: &BTreeMap<usize, ScopeRecord>,
    anchor: usize,
    retained_requests: &BTreeSet<u64>,
) -> BTreeMap<usize, DriverPrelude> {
    let mut excluded = BTreeMap::new();
    let Some(rollback) = records.get(&anchor).filter(|record| {
        record.complete
            && record.exchange.query_sequence == Some(STARTUP_COMMANDS.len() as u64 + 2)
            && matches_command(&record.exchange, 11, "rollback", None)
    }) else {
        return excluded;
    };
    let mut wire: Vec<_> = records
        .range((
            std::ops::Bound::Excluded(anchor),
            std::ops::Bound::Unbounded,
        ))
        .filter_map(|(&position, record)| Some((record.exchange.query_sequence?, position, record)))
        .collect();
    wire.sort_unstable_by_key(|(sequence, _, _)| *sequence);
    prove_checkouts(&wire, &rollback.exchange, retained_requests, &mut excluded);
    excluded
}

fn idle_metadata_rollback(probe: &RecordedMysqlExchange, cleanup: &RecordedMysqlExchange) -> bool {
    let identity = session_identity::identity_from_exchange(probe);
    missing_table_metadata_read(probe)
        && probe.server_status_before.map(transaction_flags) == Some(0)
        && identity.is_some()
        && session_identity::identity_from_exchange(cleanup) == identity
        && cleanup.parse_warnings.is_empty()
        && matches_command(cleanup, 11, "rollback", None)
}

fn pooled_command_count(wire: &[WireEntry<'_>]) -> Option<usize> {
    if !valid(wire, CONNECTION_COMMAND_COUNT) {
        return None;
    }
    let identity = session_identity::identity_from_exchange(&wire[0].2.exchange)?;
    let epoch = wire[0].2.exchange.capture.as_ref()?.process_epoch;
    let mut count = CONNECTION_COMMAND_COUNT;
    while count < MAX_POOLED_PREFIX
        && let Some([mode, commit]) = wire.get(count..count + 2)
        && idle_checkout(mode, commit, &identity, epoch)
    {
        count += 2;
    }
    let prefix = wire.get(..=count)?;
    let first_app = &prefix[count].2.exchange;
    (prefix
        .iter()
        .zip(1..)
        .all(|((sequence, _, record), expected)| *sequence == expected && record.complete)
        && session_identity::identity_from_exchange(first_app).as_ref() == Some(&identity)
        && first_app
            .capture
            .as_ref()
            .is_some_and(|capture| capture.semantic_required && capture.process_epoch == epoch)
        && opens_implicit_read_transaction(first_app)
        && first_app.sql.as_deref().is_some_and(|sql| {
            session_control::read::classify(sql) == session_control::read::Effect::ReadOnly
                || crate::sql::bounds::statement_shared(sql).is_some_and(|tokens| {
                    tokens.first().is_some_and(|t| t.is("select"))
                        && tokens
                            .windows(2)
                            .any(|pair| pair[0].is("for") && pair[1].is("update"))
                })
        }))
    .then_some(count)
}

/// Carry a proven READ COMMITTED checkout across completed read-only uses
/// of the same wire. A rollback separates owners. Never reclassify the prior
/// transactions or the interrupted request itself.
fn prove_reused_scan(wire: &[WireEntry<'_>], independent: &mut BTreeSet<usize>) {
    let Some((_, _, last)) = wire.last() else {
        return;
    };
    if !client_interrupted_read(&last.exchange) {
        return;
    }
    let Some(boundary) = wire.iter().rposition(|(_, _, row)| {
        row.exchange
            .sql
            .as_deref()
            .is_some_and(|s| s.trim().eq_ignore_ascii_case("rollback"))
    }) else {
        return;
    };
    let (prefix, scan) = wire.split_at(boundary + 1);
    let first = &wire[0].2.exchange;
    let Some(identity) = session_identity::identity_from_exchange(first) else {
        return;
    };
    let Some(epoch) = first.capture.as_ref().map(|c| c.process_epoch) else {
        return;
    };
    let mut active = false;
    for (i, &(seq, pos, row)) in prefix.iter().enumerate() {
        let event = &row.exchange;
        let (next, next_pos, next_row) = wire[i + 1];
        if !row.complete
            || seq.checked_add(1) != Some(next)
            || pos >= next_pos
            || session_identity::identity_from_exchange(&next_row.exchange).as_ref()
                != Some(&identity)
            || next_row
                .exchange
                .capture
                .as_ref()
                .is_none_or(|c| c.process_epoch != epoch)
            || event.command != "COM_QUERY"
            || event.capture.as_ref().is_none_or(|c| {
                !c.semantic_required || !c.transformations.is_empty() || c.effect_index != 0
            })
        {
            return;
        }
        if !active && i < 5 && matches_command(event, 6 + i, STARTUP_COMMANDS[6 + i], Some(0)) {
            continue;
        }
        if matches_command(event, 11, "rollback", Some(u16::from(active))) {
            active = false;
        } else if event.server_status_before.map(transaction_flags) == Some(u16::from(active))
            && event
                .response
                .server_status
                .map(transaction_flags)
                .is_some_and(|flags| flags <= 1)
            && session_control::complete_read(event)
            && event.sql.as_deref().is_some_and(|sql| {
                session_control::read::classify(sql) == session_control::read::Effect::ReadOnly
            })
        {
            active = event.response.server_status.map(transaction_flags) == Some(1);
        } else {
            return;
        }
    }
    if !active {
        prove_read_tail(scan, independent);
    }
}

/// A diagnostic cut may exclude the rollback after the last ordinary read.
/// Require the physical READ COMMITTED checkout and continuity through this scan.
fn prove_diagnostic_tail(wire: &[WireEntry<'_>], independent: &mut BTreeSet<usize>) {
    let Some(start) = wire
        .iter()
        .rposition(|entry| opens_implicit_read_transaction(&entry.2.exchange))
    else {
        return;
    };
    let first = &wire[start];
    let Some(identity) = session_identity::identity_from_exchange(&first.2.exchange) else {
        return;
    };
    let Some(capture) = first.2.exchange.capture.as_ref() else {
        return;
    };
    // Pool reuse is safe only when every intervening command is present
    // and none changed the connection's isolation level.
    for i in (1..start).rev() {
        let (mode, commit, next) = (&wire[i - 1], &wire[i], &wire[i + 1]);
        if commit.0.checked_add(1) != Some(next.0) || commit.1 >= next.1 {
            return;
        }
        if idle_checkout(mode, commit, &identity, capture.process_epoch) {
            prove_read_tail(&wire[start..], independent);
            return;
        }
        let row = &commit.2.exchange;
        if !commit.2.complete
            || row.command != "COM_QUERY"
            || row
                .capture
                .as_ref()
                .is_none_or(|c| c.process_epoch != capture.process_epoch)
            || session_identity::identity_from_exchange(row).as_ref() != Some(&identity)
            || row.sql.as_deref().is_none_or(isolation::changes_isolation)
        {
            return;
        }
    }
}

/// READ COMMITTED gives each ordinary SELECT its own snapshot. Require
/// uninterrupted evidence from the implicit first read to the wire boundary.
/// A final client disconnect can bound the scan but never proves a response.
fn prove_read_tail(wire: &[WireEntry<'_>], independent: &mut BTreeSet<usize>) {
    let [(first_sequence, _, first), _, ..] = wire else {
        return;
    };
    let Some(owner) = first.exchange.observation else {
        return;
    };
    let identity = session_identity::identity_from_exchange(&first.exchange);
    let epoch = first.exchange.capture.as_ref().map(|c| c.process_epoch);
    let mut end = wire.len();
    for (offset, (sequence, _, row)) in wire.iter().enumerate() {
        let read = &row.exchange;
        if !(first_sequence.checked_add(offset as u64) == Some(*sequence)
            && row.complete
            && !read.lifecycle_cleanup
            && read.command == "COM_QUERY"
            && read.capture.as_ref().is_some_and(|c| {
                c.semantic_required
                    && Some(c.process_epoch) == epoch
                    && c.effect_index == 0
                    && c.transformations.is_empty()
                    && read.connection_id.is_some_and(|id| {
                        c.protocol_ref == ProtocolRef::connection("mysql", id, *sequence)
                    })
            })
            && read
                .observation
                .is_some_and(|obs| obs.scope == owner.scope && obs.task_id == owner.task_id)
            && session_identity::identity_from_exchange(read) == identity
            && read.sql.as_deref().is_some_and(|sql| {
                session_control::read::classify(sql) == session_control::read::Effect::ReadOnly
            }))
        {
            return;
        }
        if offset + 1 == wire.len() && client_interrupted_read(read) {
            end = offset;
        } else if read.server_status_before.map(transaction_flags) != Some(u16::from(offset != 0))
            || read.response.server_status.map(transaction_flags) != Some(1)
            || !read.response.wire_prefix.is_empty()
            || !session_control::complete_read(read)
        {
            return;
        }
    }
    independent.extend(wire[1..end].iter().map(|entry| entry.1));
}

/// This terminal is never projected or excluded. Only transport diagnostics
/// are admissible here, and the original request and wire prefix stay intact.
fn client_interrupted_read(read: &RecordedMysqlExchange) -> bool {
    use traffic_model::{TerminationScope, TerminationSide};
    let response = &read.response;
    read.outcome.termination().is_some_and(|end| {
        end.side == TerminationSide::Client && end.scope != TerminationScope::Stream
    }) && read.outcome.validate().is_ok()
        && read
            .server_status_before
            .is_none_or(|s| transaction_flags(s) == 1)
        && response.status == "client_terminated"
        && response.server_status.is_none()
        && response.error_code.is_none()
        && response.error_message.is_none()
        && response.affected_rows.is_none()
        && response.last_insert_id.is_none()
        && !response.rows_truncated
        && response.columns.is_empty()
        && response.row_shape == Some((0, true))
        && response
            .wire_prefix
            .iter()
            .all(|part| !part.packet.truncated)
        && read.parse_warnings.iter().all(|warning| {
            matches!(
                warning.as_str(),
                "bidirectional half-close sequence requires multiple termination observations"
                    | "MySQL response write failed after an unknown delivery prefix"
            )
        })
}

fn idle_checkout(
    mode: &WireEntry<'_>,
    commit: &WireEntry<'_>,
    identity: &session_identity::DependencyIdentity,
    epoch: Uuid,
) -> bool {
    mode.0.checked_add(1) == Some(commit.0)
        && mode.1 < commit.1
        && [mode, commit].into_iter().all(|(_, _, record)| {
            record.complete
                && session_identity::identity_from_exchange(&record.exchange).as_ref()
                    == Some(identity)
                && record
                    .exchange
                    .capture
                    .as_ref()
                    .is_some_and(|capture| capture.process_epoch == epoch)
        })
        && matches_command(&mode.2.exchange, 4, STARTUP_COMMANDS[4], Some(0))
        && matches_command(&commit.2.exchange, 5, STARTUP_COMMANDS[5], Some(0))
}

fn prove_checkouts(
    mut wire: &[WireEntry<'_>],
    prior: &RecordedMysqlExchange,
    retained_requests: &BTreeSet<u64>,
    excluded: &mut BTreeMap<usize, DriverPrelude>,
) {
    let (Some(identity), Some(capture), Some(mut previous)) = (
        session_identity::identity_from_exchange(prior),
        prior.capture.as_ref(),
        prior.query_sequence,
    ) else {
        return;
    };
    while let [first, rest @ ..] = wire {
        let (sequence, _, record) = first;
        let exchange = &record.exchange;
        if previous.checked_add(1) != Some(*sequence)
            || !record.complete
            || session_identity::identity_from_exchange(exchange).as_ref() != Some(&identity)
            || exchange
                .capture
                .as_ref()
                .is_none_or(|event| event.process_epoch != capture.process_epoch)
        {
            break;
        }
        if let [second, after @ ..] = rest
            && idle_checkout(first, second, &identity, capture.process_epoch)
        {
            let pair = [first.1, second.1];
            if !pair
                .iter()
                .any(|&position| retained_requests.contains(&(position as u64)))
            {
                for position in pair {
                    excluded.insert(position, DriverPrelude::MysqlSqlalchemyPymysql);
                }
            }
            previous = second.0;
            wire = after;
            continue;
        }
        // ERR has no status flags. A successful adjacent rollback restores
        // evidence of an idle connection. Retain both exchanges for replay.
        if let [cleanup, after @ ..] = rest
            && exchange.command == "COM_QUERY"
            && exchange.response.status == "error"
            && exchange.response.server_status.is_none()
            && exchange
                .server_status_before
                .map(transaction_flags)
                .is_some_and(|flags| flags <= 1)
            && exchange.sql.as_deref().is_some_and(|sql| {
                session_control::read::classify(sql) == session_control::read::Effect::ReadOnly
                    || (exchange.response.error_code == Some(1205)
                        && exchange.server_status_before.map(transaction_flags) == Some(1)
                        && crate::transaction_source::failed_dml(exchange))
                    || (exchange.response.error_code == Some(3572)
                        && crate::transaction_source::locking_read::transaction_local(sql))
            })
            && sequence.checked_add(1) == Some(cleanup.0)
            && first.1 < cleanup.1
            && cleanup.2.complete
            && session_identity::identity_from_exchange(&cleanup.2.exchange).as_ref()
                == Some(&identity)
            && cleanup
                .2
                .exchange
                .capture
                .as_ref()
                .is_some_and(|c| c.process_epoch == capture.process_epoch)
            && matches_command(&cleanup.2.exchange, 11, "rollback", None)
        {
            previous = cleanup.0;
            wire = after;
            continue;
        }
        if exchange.command != "COM_QUERY"
            || exchange
                .sql
                .as_deref()
                .is_none_or(isolation::changes_isolation)
            || exchange
                .server_status_before
                .zip(exchange.response.server_status)
                .is_none_or(|(before, after)| before & 2 != 0 || after & 2 != 0)
        {
            break;
        }
        previous = *sequence;
        wire = rest;
    }
}

fn valid(prefix: &[WireEntry<'_>], command_count: usize) -> bool {
    let Some(prefix) = prefix.get(..=command_count) else {
        return false;
    };
    if prefix
        .iter()
        .zip(1..)
        .any(|((sequence, _, _), expected)| *sequence != expected)
    {
        return false;
    }
    let first_app = &prefix[command_count].2.exchange;
    let Some(identity) = session_identity::identity_from_exchange(first_app) else {
        return false;
    };
    if first_app
        .capture
        .as_ref()
        .is_none_or(|metadata| !metadata.semantic_required)
        || first_app.server_status_before.map(transaction_flags) != Some(0)
    {
        return false;
    }
    // Drivers with a configured init_command can set the timezone and issue
    // an idle commit instead of setting the charset before that command.
    let init_commit = prefix[1]
        .2
        .exchange
        .sql
        .as_deref()
        .is_some_and(|sql| sql.trim().eq_ignore_ascii_case("commit"));
    for (index, ((_, _, event), expected)) in prefix[..command_count]
        .iter()
        .zip(STARTUP_COMMANDS)
        .enumerate()
    {
        let expected = match (init_commit, index) {
            (true, 0) => "set time_zone",
            (true, 1) => "commit",
            _ => expected,
        };
        if init_commit && !event.complete {
            return false;
        }
        let record = &event.exchange;
        let expected_before = match index {
            0 if record.server_status_before.is_none() => None,
            0..=2 => Some(2),
            _ => Some(0),
        };
        if session_identity::identity_from_exchange(record).as_ref() != Some(&identity)
            || !matches_command(record, index, expected, expected_before)
        {
            return false;
        }
    }
    true
}

fn matches_command(
    record: &RecordedMysqlExchange,
    index: usize,
    expected: &str,
    expected_before: Option<u16>,
) -> bool {
    let Some(sql) = record.sql.as_deref() else {
        return false;
    };
    if ["/*", "--", "#"].iter().any(|marker| sql.contains(marker)) {
        return false;
    }
    let Some(capture) = &record.capture else {
        return false;
    };
    let Some(tokens) = crate::sql::tokens(sql) else {
        return false;
    };
    let expected_tokens = crate::sql::tokens(expected).expect("known driver statement tokenizes");
    let setup = matches!(index, 0 | 3) || (index == 1 && expected == "set time_zone");
    let syntax_matches = tokens.get(..expected_tokens.len()).is_some_and(|prefix| {
        prefix
            .iter()
            .zip(&expected_tokens)
            .all(|(actual, expected)| match (actual, expected) {
                (crate::sql::Token::Word(actual), crate::sql::Token::Word(expected)) => {
                    actual.eq_ignore_ascii_case(expected)
                }
                (actual, expected) => actual == expected,
            })
    }) && if setup {
        crate::session_setup::is_mysql_session_setup_sql(sql)
    } else {
        tokens.len() == expected_tokens.len()
    };
    let flags_match = record.server_status_before.map(transaction_flags) == expected_before
        && record.response.server_status.map(transaction_flags)
            == Some(if index < 2 { 2 } else { 0 });
    let result_matches = if (6..=10).contains(&index) {
        session_control::complete_read(record)
            && record.result_row_count() == Some(1)
            && record.response.columns.len() == 1
    } else {
        session_control::successful_control(record)
    };
    syntax_matches
        && flags_match
        && result_matches
        && !record.lifecycle_cleanup
        && record.command == "COM_QUERY"
        && record.params.as_ref().is_none_or(Vec::is_empty)
        && record.response.wire_prefix.is_empty()
        && capture.effect_index == 0
        && capture.transformations.is_empty()
        && capture.semantic_required != setup
        && record
            .connection_id
            .zip(record.query_sequence)
            .is_some_and(|(connection, sequence)| {
                capture.protocol_ref == ProtocolRef::connection("mysql", connection, sequence)
            })
}

fn transaction_flags(status: u16) -> u16 {
    // Autocommit, active/read-only transaction and more-results state.
    status & 0x200b
}
