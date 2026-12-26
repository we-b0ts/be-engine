//! Prove transaction lifetimes within one executable Source scope.
use std::collections::{BTreeMap, BTreeSet};

use anyhow::Result;
use serde::Deserialize;
use serde_json::Value;
use traffic_model::{attribution::DependencyScope, recording::ProtocolRef};
use traffic_protocol::connection::{EventSessionPreparation, ReplaySessionStep};
use traffic_protocol::evidence::TransactionReproofAnchors;

use crate::{recorded::RecordedMysqlExchange, session_control, transaction_source};

mod driver_prelude;
mod facts;
mod idle_cleanup;
mod semantic;
pub(crate) use driver_prelude::SETUP_PREFIX_RECORDS;
pub(crate) use facts::ScopeFacts;
use facts::ScopeRecord;
pub(super) use semantic::proves_legacy_autocommit_pair;

pub(super) fn prepare_event_session(
    records: &[(usize, &Value)],
) -> Result<EventSessionPreparation> {
    let records = records
        .iter()
        .copied()
        .filter(|(_, event)| event["event_type"] == "mysql_exchange")
        .map(|(position, event)| Ok((position, ScopeRecord::capture(event)?)))
        .collect::<Result<BTreeMap<_, _>>>()?;
    prepare_session_facts(&records, None)
}

fn prepare_session_facts(
    records: &BTreeMap<usize, ScopeRecord>,
    mut reproof: Option<&mut TransactionReproof<'_>>,
) -> Result<EventSessionPreparation> {
    let mut independent_tail = BTreeSet::new();
    let mut driver_prelude = driver_prelude::prove(records, &mut independent_tail);
    let mandatory: BTreeMap<_, _> = records
        .iter()
        .filter(|(position, _)| !driver_prelude.contains_key(position))
        .map(|(&position, record)| (position, record))
        .collect();
    let complete_session = reproof.is_none();
    let semantic = semantic::Scope::new(&mandatory, complete_session);
    let mut conflict_ends = BTreeSet::new();
    let mut plan = prepare_exchanges(
        DependencyScope::Startup,
        mandatory
            .iter()
            .map(|(&position, record)| (position, &record.exchange))
            .collect(),
        true,
        Some(&semantic),
        reproof.as_deref_mut(),
        &mut conflict_ends,
    )?;
    if let Some(proof) = reproof.as_ref() {
        // Older recordings can omit nonsemantic connection setup. Only a
        // sealed isolation/commit pair can establish the missing pool context.
        driver_prelude.clear();
        driver_prelude::resume_sealed_checkouts(
            records,
            proof.anchors,
            &mut driver_prelude,
            &mut independent_tail,
        );
    }
    // Prove only ordinary reads. Never drop SQL or create a synthetic end.
    for index in independent_tail {
        if plan.steps.get(&index) == Some(&ReplaySessionStep::InTransaction) {
            plan.steps.remove(&index);
        }
        if let Some(proof) = reproof.as_mut()
            && (!proof.anchors.sealed.contains(&(index as u64))
                || proof.anchors.in_transaction.contains(&(index as u64)))
        {
            proof.independent_reads.insert(index);
        }
    }
    let cleanup = idle_cleanup::prove(
        &mandatory,
        &plan.steps,
        &plan.driver_prelude,
        reproof.as_ref().map(|proof| &proof.sealed_ends),
        &conflict_ends,
    );
    plan.steps
        .retain(|position, _| !cleanup.contains_key(position));
    driver_prelude.extend(cleanup);
    driver_prelude.extend(plan.driver_prelude);
    Ok(EventSessionPreparation {
        steps: plan.steps,
        driver_prelude,
    })
}

pub(super) fn prepare(
    scope: DependencyScope,
    records: &[(usize, &Value)],
    event_session: bool,
) -> Result<BTreeMap<usize, ReplaySessionStep>> {
    let mut exchanges = BTreeMap::new();
    for &(index, event) in records {
        if event["event_type"] != "mysql_exchange" {
            continue;
        }
        let mut record = RecordedMysqlExchange::deserialize(event)?;
        record.response.detach(());
        exchanges.insert(index, record);
    }
    prepare_exchanges(
        scope,
        exchanges
            .iter()
            .map(|(&position, record)| (position, record))
            .collect(),
        event_session,
        None,
        None,
        &mut BTreeSet::new(),
    )
    .map(|plan| plan.steps)
}

struct TransactionReproof<'a> {
    records: &'a BTreeMap<usize, ScopeRecord>,
    anchors: &'a TransactionReproofAnchors,
    covered: BTreeSet<usize>,
    independent_reads: BTreeSet<usize>,
    sealed_ends: BTreeSet<usize>,
}

impl TransactionReproof<'_> {
    fn starts_at_sealed_boundary(&self, segment: &transaction_source::Segment) -> bool {
        self.anchors
            .transaction_starts
            .contains(&(segment.members[0] as u64))
            && self.complete(&segment.members)
    }

    // A schedule can already have released ordinary reads before its first
    // lock or write. Only attest the terminal for idle cleanup here; never
    // move the sealed start or change any of the transaction members.
    fn has_sealed_tail(&self, segment: &transaction_source::Segment) -> bool {
        self.starts_at_sealed_boundary(segment)
            || (self.complete(&segment.members)
                && segment.members.split_last().is_some_and(|(end, prior)| {
                    self.anchors.sealed.contains(&(*end as u64))
                        && prior
                            .iter()
                            .any(|i| self.anchors.transaction_starts.contains(&(*i as u64)))
                }))
    }

    fn include(&mut self, members: &[usize]) -> bool {
        if !members
            .iter()
            .any(|&index| self.anchors.unverified.contains(&(index as u64)))
            || !self.complete(members)
        {
            return false;
        }
        self.covered.extend(members);
        true
    }

    fn read_only_candidate(&self, segment: &transaction_source::Segment) -> bool {
        !segment.explicit
            && !segment.strict
            && segment.first_write.is_none()
            && self.starts_at_sealed_boundary(segment)
            && self.records[segment.members.last().expect("proved terminal")]
                .exchange
                .sql
                .as_deref()
                .is_some_and(|sql| sql.trim_ascii().eq_ignore_ascii_case("rollback"))
            && segment.members.iter().any(|index| {
                self.records[index]
                    .exchange
                    .sql
                    .as_deref()
                    .is_some_and(|sql| crate::sql::without_read_hint(sql).is_some())
            })
    }

    fn complete(&self, members: &[usize]) -> bool {
        members.iter().all(|index| {
            let record = &self.records[index];
            record.complete
                && record
                    .exchange
                    .capture
                    .as_ref()
                    .is_some_and(|capture| capture.semantic_required)
        })
    }
}

fn prepare_exchanges(
    scope: DependencyScope,
    exchanges: BTreeMap<usize, &RecordedMysqlExchange>,
    event_session: bool,
    semantic: Option<&semantic::Scope<'_>>,
    mut reproof: Option<&mut TransactionReproof<'_>>,
    conflict_ends: &mut BTreeSet<usize>,
) -> Result<EventSessionPreparation> {
    let mut snapshot_constraints = BTreeMap::new();
    for record in exchanges.values() {
        if event_session
            && record
                .sql
                .as_deref()
                .is_some_and(session_control::changes_snapshot_contract)
            && let Some(connection) = record.connection_id
        {
            let sequence = record.query_sequence.unwrap_or_default();
            snapshot_constraints
                .entry(connection)
                .and_modify(|first: &mut u64| *first = (*first).min(sequence))
                .or_insert(sequence);
        }
    }
    let (controls, plans) = session_control::prepare_source_transactions(
        exchanges.iter().map(|(&index, &record)| (index, record)),
        scope,
        &transaction_source::GlobalReads::default(),
    );
    let mut projection = EventSessionPreparation::default();
    for (&index, record) in &exchanges {
        if !event_session && controls.contains_key(&index) {
            projection.steps.insert(index, ReplaySessionStep::Optional);
        } else if in_transaction(record.server_status_before)
            || in_transaction(record.response.server_status)
            || record.response.server_status.is_none()
                && record
                    .server_status_before
                    .is_some_and(|before| before & 2 == 0)
        {
            // Unclosed and cross-owner spans cannot authorize a write or end
            // using an unrelated Target transaction.
            projection
                .steps
                .insert(index, ReplaySessionStep::Unverified);
        }
    }
    for plan in plans {
        for end in plan.failed_ends {
            if (event_session || !controls.contains_key(&end.index))
                && exchanges[&end.index].response.status == "ok"
            {
                projection
                    .steps
                    .insert(end.index, ReplaySessionStep::Unverified);
            }
        }
        for segment in plan.transactions {
            // A sealed transaction may already have correct steps. Preserve
            // those steps and retain its proven terminal solely for checking
            // the next wire command for redundant pool cleanup.
            if let Some(proof) = reproof.as_mut()
                && proof.has_sealed_tail(&segment)
            {
                proof
                    .sealed_ends
                    .insert(*segment.members.last().expect("proved terminal"));
            }
            let savepoint = segment.members.iter().position(|index| {
                exchanges[index]
                    .sql
                    .as_deref()
                    .and_then(crate::savepoint::parse)
                    .is_some()
            });
            let has_savepoint = savepoint.is_some();
            let read_only = segment.write_count == 0 && !segment.strict && !has_savepoint;
            let snapshot_sensitive = exchanges[&segment.members[0]]
                .connection_id
                .and_then(|connection| snapshot_constraints.get(&connection))
                .is_some_and(|constraint| {
                    exchanges[segment.members.last().expect("proved terminal")]
                        .query_sequence
                        .is_none_or(|sequence| sequence >= *constraint)
                });
            // A proved savepoint lifetime must stay intact. Only ordinary
            // reads before the first lock, write or SAVEPOINT may leave it.
            let savepoint_boundary = savepoint
                .zip(segment.first_write)
                .map(|(at, write)| {
                    let limit = at.min(write);
                    segment.members[..limit]
                        .iter()
                        .position(|i| {
                            exchanges[i]
                                .sql
                                .as_deref()
                                .is_some_and(transaction_source::locking_read::transaction_local)
                        })
                        .unwrap_or(limit)
                })
                .filter(|&at| {
                    !segment.explicit
                        && at > 0
                        && segment.members[at..].iter().all(|i| {
                            exchanges[i]
                                .sql
                                .as_deref()
                                .and_then(crate::savepoint::parse)
                                .is_some()
                                || !crate::transaction_source::requires_source_setup(exchanges[i])
                        })
                        && segment.members[..at].iter().all(|i| {
                            session_control::complete_read(exchanges[i])
                                && exchanges[i].sql.as_deref().is_some_and(|sql| {
                                    crate::session_control::read::classify(sql)
                                        == crate::session_control::read::Effect::ReadOnly
                                })
                        })
                });
            let semantic = semantic.filter(|_| {
                (!has_savepoint || savepoint_boundary.is_some()) && !snapshot_sensitive
            });
            let failed_write = semantic.and_then(|scope| scope.failed_write_boundary(&segment));
            let boundary = semantic.and_then(|scope| {
                savepoint_boundary
                    .or(failed_write)
                    .or_else(|| scope.locked_tail_after_ordinary_reads(&segment))
                    .or_else(|| {
                        // Older sealed plans pinned the entire wire on schema inspection.
                        // Re-project only complete ordinary prefixes before the first DML.
                        let write = segment.first_write?;
                        (reproof.is_some()
                            && !segment.explicit
                            && !segment.strict
                            && segment.members[..write].iter().any(|i| {
                                exchanges[i]
                                    .sql
                                    .as_deref()
                                    .is_some_and(crate::read_effect::show_table)
                            }))
                        .then_some(write)
                    })
            });
            let reprove_read_only = reproof
                .as_ref()
                .is_some_and(|proof| proof.read_only_candidate(&segment));
            let reprove_locked_tail = boundary.is_some()
                && reproof
                    .as_ref()
                    .is_some_and(|proof| proof.starts_at_sealed_boundary(&segment));
            if reproof
                .as_mut()
                .is_some_and(|proof| !proof.include(&segment.members))
                && !reprove_read_only
                && !reprove_locked_tail
            {
                continue;
            }
            if let (Some(scope), Some(first)) = (semantic, failed_write) {
                scope.project_transaction_tail(&segment, first, &mut projection);
                if let Some(proof) = reproof.as_mut() {
                    proof.covered.extend(&segment.members);
                    proof.independent_reads.extend(&segment.members[..first]);
                }
                conflict_ends.insert(*segment.members.last().expect("proved rollback"));
                continue;
            }
            if let Some(semantic) = semantic
                && semantic.project_lock_conflict(&segment, &mut projection)
            {
                conflict_ends.insert(*segment.members.last().expect("proved rollback"));
                continue;
            }
            if let Some(semantic) = semantic
                && semantic.project_read_error(&segment, &mut projection)
            {
                if let Some(proof) = reproof.as_mut() {
                    proof.independent_reads.extend(&segment.members);
                }
                continue;
            }
            if let Some(semantic) = semantic
                && (!segment.strict || boundary.is_some())
                && semantic.project(
                    &segment,
                    &controls,
                    &mut projection,
                    reprove_read_only,
                    boundary,
                )
            {
                if let Some(proof) = reproof.as_mut() {
                    if let Some(at) = boundary {
                        proof.covered.extend(&segment.members);
                        proof.independent_reads.extend(&segment.members[..at]);
                    } else if reprove_read_only {
                        proof.independent_reads.extend(&segment.members);
                    }
                }
                continue;
            }
            if reprove_read_only || reprove_locked_tail {
                // Preserve the sealed plan when the complete semantic proof fails.
                continue;
            }
            let steps = &mut projection.steps;
            if !event_session
                && read_only
                && segment
                    .members
                    .last()
                    .is_some_and(|end| controls.contains_key(end))
            {
                for index in &segment.members {
                    if !controls.contains_key(index) {
                        steps.remove(index);
                    }
                }
                continue;
            }
            let mut first = if event_session || segment.strict || read_only || has_savepoint {
                0
            } else {
                segment.first_write.unwrap_or(0)
            };
            let begin = segment.members[0];
            let mode_only = !event_session
                && controls.get(&begin) == Some(&session_control::SourceControl::BeginMode);
            if mode_only {
                first = first.max(1);
            } else if session_control::successful_begin(exchanges[&begin]) {
                // Explicit Source setup remains a required member when
                // the span's effects cannot be reduced to a mode change.
                first = 0;
            }
            for index in &segment.members[..first] {
                if !controls.contains_key(index) {
                    steps.remove(index);
                }
            }
            let members = &segment.members[first..];
            let first_record = exchanges[&members[0]];
            let implicit_start = event_session
                && !segment.explicit
                && !has_savepoint
                && opens_implicit_read_transaction(first_record)
                && first_record.connection_id.is_some_and(|connection| {
                    snapshot_constraints
                        .get(&connection)
                        .is_none_or(|first_constraint| {
                            first_record
                                .query_sequence
                                .is_some_and(|sequence| sequence < *first_constraint)
                        })
                })
                && if segment.strict {
                    locked_read_and_rollback(&exchanges, members)
                } else {
                    first_record.sql.as_deref().is_some_and(|sql| {
                        session_control::read::classify(sql)
                            == session_control::read::Effect::ReadOnly
                    })
                };
            let start = if implicit_start {
                ReplaySessionStep::ImplicitStart
            } else {
                ReplaySessionStep::Start
            };
            steps.insert(members[0], start);
            for (position, pair) in members.windows(2).enumerate() {
                let previous = &exchanges[&pair[0]];
                let after = ProtocolRef::connection(
                    "mysql",
                    previous.connection_id.expect("proven Source connection"),
                    previous.query_sequence.expect("proven Source sequence"),
                );
                let end = position + 2 == members.len();
                let step = if event_session
                    && end
                    && read_only
                    && controls.get(&pair[1]) == Some(&session_control::SourceControl::ReadOnlyEnd)
                {
                    ReplaySessionStep::ReadOnlyEnd { after }
                } else {
                    ReplaySessionStep::Continue { after, end }
                };
                steps.insert(pair[1], step);
            }
        }
    }
    projection.steps.retain(|index, step| {
        if reproof
            .as_ref()
            .is_some_and(|proof| !proof.covered.contains(index))
        {
            return false;
        }
        let record = &exchanges[index];
        if *step != ReplaySessionStep::Unverified {
            return true;
        }
        if event_session && missing_table_metadata_read(record) {
            return false;
        }
        if session_control::complete_read(record)
            && record.sql.as_deref().is_some_and(|sql| {
                session_control::read::classify(sql) == session_control::read::Effect::ReadOnly
            })
        {
            if record
                .server_status_before
                .is_some_and(|status| status & 0x2009 == 0)
            {
                // The ordinary read itself first opened an implicit Source
                // transaction. Ownership projection may leave its separately
                // proved optional terminal outside this executable partition.
                return false;
            }
            *step = ReplaySessionStep::InTransaction;
        }
        true
    });
    Ok(projection)
}

fn opens_implicit_read_transaction(record: &RecordedMysqlExchange) -> bool {
    !record.lifecycle_cleanup
        && record
            .server_status_before
            .is_some_and(|status| status & 0x200b == 0)
        && record
            .response
            .server_status
            .is_some_and(|status| status & 0x200b == 1)
        && session_control::complete_read(record)
}

fn locked_read_and_rollback(
    exchanges: &BTreeMap<usize, &RecordedMysqlExchange>,
    members: &[usize],
) -> bool {
    let [read, end] = members else {
        return false;
    };
    let read = &exchanges[read];
    let end = &exchanges[end];
    // This grants only the explicit Target start. The recorded lock and rollback
    // remain paired by their physical Source sequence and actual delivery receipt.
    read.command == "COM_QUERY"
        && read.params.is_none()
        && !end.lifecycle_cleanup
        && end
            .server_status_before
            .is_some_and(|status| status & 0x200b == 1)
        && end
            .response
            .server_status
            .is_some_and(|status| status & 0x200b == 0)
        && session_control::successful_end(end, &["rollback"])
        && read.sql.as_deref().is_some_and(|sql| {
            crate::sql::bounds::statement_shared(sql).is_some_and(|tokens| {
                !tokens.iter().any(|token| token.is("("))
                    && tokens.last_chunk::<2>().is_some_and(|[for_token, update]| {
                        for_token.is("for") && update.is("update")
                    })
            }) && transaction_source::locking_read::transaction_local(sql)
        })
}

fn missing_table_metadata_read(record: &RecordedMysqlExchange) -> bool {
    let Some(sql) = record.sql.as_deref() else {
        return false;
    };
    if !sql
        .split_ascii_whitespace()
        .next()
        .is_some_and(|word| word.eq_ignore_ascii_case("describe"))
    {
        return false;
    }
    let Some(tokens) = crate::sql::tokens(sql) else {
        return false;
    };
    use crate::sql::Token;
    let identifier = |token: &Token| matches!(token, Token::Word(_) | Token::Identifier(_));
    let describe = match tokens.as_slice() {
        [_, table] => identifier(table),
        [_, schema, dot, table] => identifier(schema) && dot.is(".") && identifier(table),
        _ => false,
    };
    // MySQL error packets do not carry a post-status. An exact missing-table
    // response to a metadata-only read from an idle connection cannot start
    // a business transaction. Keep the request and its recorded error strict.
    describe
        && record.command == "COM_QUERY"
        && record.parse_warnings.is_empty()
        && !record.lifecycle_cleanup
        && record.params.as_ref().is_none_or(Vec::is_empty)
        && record.outcome == traffic_model::DependencyExchangeOutcome::Response
        && record
            .server_status_before
            .is_some_and(|status| status & 0x2009 == 0)
        && record.response.status == "error"
        && record.response.server_status.is_none()
        && matches!(record.response.error_code, Some(1049 | 1051 | 1146))
}

fn in_transaction(status: Option<u16>) -> bool {
    status.is_some_and(|status| status & 0x2001 != 0)
}
