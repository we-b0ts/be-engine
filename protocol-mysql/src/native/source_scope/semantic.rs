//! Derive transaction requirements from complete Source execution evidence.
use std::collections::BTreeMap;
use std::ops::Bound::{Excluded, Unbounded};

use traffic_model::recording::ProtocolRef;
use traffic_protocol::connection::{
    DriverPrelude, Endpoint, EventSessionPreparation, ReplaySessionStep,
};

use super::ScopeRecord;
use crate::{
    recorded::RecordedMysqlExchange,
    session_control::{SourceControl, read, successful_begin, successful_end},
    session_identity::target_from_exchange,
    transaction_source::{Segment, locking_read, requires_source_setup, update_outcome},
};

const ORDINARY_STATUS_BITS: u16 = 1 | 2 | 16 | 32 | 2048;

pub(super) struct Scope<'a> {
    records: &'a BTreeMap<usize, &'a ScopeRecord>,
    admissions: Option<BTreeMap<u64, bool>>,
}

impl<'a> Scope<'a> {
    pub(super) fn new(
        records: &'a BTreeMap<usize, &'a ScopeRecord>,
        complete_session: bool,
    ) -> Self {
        Self {
            records,
            admissions: complete_session.then(|| admission_order(records)),
        }
    }
}

fn admission_order(records: &BTreeMap<usize, &ScopeRecord>) -> BTreeMap<u64, bool> {
    let ordered: BTreeMap<_, _> = records
        .values()
        .filter_map(|&record| {
            let capture = record.exchange.capture.as_ref()?;
            capture
                .semantic_required
                .then_some((capture.sequence, (record, capture.started_at)))
        })
        .collect();
    // An UPDATE cannot move its commit across an earlier request that
    // might still observe this endpoint. Keep just the maximum known
    // completion for each endpoint while walking the admission order.
    let mut latest = BTreeMap::<Endpoint, Option<chrono::DateTime<chrono::Utc>>>::new();
    ordered
        .into_iter()
        .map(|(sequence, (record, captured_start))| {
            let exchange = &record.exchange;
            let clear = target_from_exchange(exchange).is_some_and(|endpoint| {
                let start = exchange.request_started_at.unwrap_or(captured_start);
                let clear = latest.get(&endpoint).is_none_or(|completion| {
                    completion.is_some_and(|completion| completion <= start)
                });
                if !successful_begin(exchange) {
                    let completion = exchange
                        .timestamp
                        .filter(|&end| record.complete && end >= start);
                    latest
                        .entry(endpoint)
                        .and_modify(|previous| {
                            *previous = previous.zip(completion).map(|(a, b)| a.max(b));
                        })
                        .or_insert(completion);
                }
                clear
            });
            (sequence, clear)
        })
        .collect()
}

impl Scope<'_> {
    // The scanner has proved a contiguous failed DML and its real rollback.
    // ERR has no status flags. Only the ordinary reads before the first write
    // can be independent; preserve every subsequent read, write and error.
    pub(super) fn failed_write_boundary(&self, segment: &Segment) -> Option<usize> {
        let first = segment.first_write?;
        let [prior @ .., failed, end] = segment.members.as_slice() else {
            return None;
        };
        let error = &self.records[failed].exchange;
        if !segment.strict
            || segment.explicit
            || first == 0
            || first > prior.len()
            || error.response.status != "error"
            || error.response.server_status.is_some()
            || !crate::transaction_source::failed_dml(error)
            || !self.clean_control(*end)
            || !successful_end(&self.records[end].exchange, &["rollback"])
            || !segment.members.iter().all(|i| self.records[i].complete)
        {
            return None;
        }
        prior
            .iter()
            .enumerate()
            .all(|(pos, i)| {
                let record = &self.records[i].exchange;
                !requires_source_setup(record)
                    && (pos >= first
                        || crate::session_control::complete_read(record)
                            && record
                                .sql
                                .as_deref()
                                .is_some_and(|sql| read::classify(sql) == read::Effect::ReadOnly))
            })
            .then_some(first)
    }

    pub(super) fn locked_tail_after_ordinary_reads(&self, segment: &Segment) -> Option<usize> {
        // A guarded write may stop after the locks when its predicate fails.
        // The last member is always the transaction end.
        let limit = segment.first_write.unwrap_or(segment.members.len() - 1);
        if !segment.strict || segment.explicit || limit == 0 {
            return None;
        }
        // The first write may precede the first lock. Keep the entire tail
        // from the earlier of the two on one connection, through its end.
        let boundary = segment.members[..limit]
            .iter()
            .position(|index| {
                let record = &self.records[index].exchange;
                !crate::session_control::complete_read(record)
                    || record
                        .sql
                        .as_deref()
                        .is_none_or(|sql| read::classify(sql) != read::Effect::ReadOnly)
            })
            .or(segment.first_write)?;
        let tail = &segment.members[boundary..];
        (boundary > 0
            && tail
                .iter()
                .all(|index| !requires_source_setup(&self.records[index].exchange))
            && tail.iter().any(|index| {
                self.records[index]
                    .exchange
                    .sql
                    .as_deref()
                    .is_some_and(locking_read::transaction_local)
            }))
        .then_some(boundary)
    }

    // The transaction scanner has checked the full ERR -> ROLLBACK wire
    // sequence. A missing status packet here cannot loosen a locking read.
    pub(super) fn project_lock_conflict(
        &self,
        segment: &Segment,
        result: &mut EventSessionPreparation,
    ) -> bool {
        let [prefix @ .., failed, end] = segment.members.as_slice() else {
            return false;
        };
        let error = &self.records[failed].exchange;
        if !segment.strict
            || segment.explicit
            || segment.write_count != 0
            || error.response.error_code != Some(3572)
            || !error
                .sql
                .as_deref()
                .is_some_and(locking_read::transaction_local)
            || !self.clean_control(*end)
            || !successful_end(&self.records[end].exchange, &["rollback"])
            || !segment.members.iter().all(|i| self.records[i].complete)
        {
            return false;
        }
        let mut boundary = prefix.len();
        for (pos, index) in prefix.iter().enumerate() {
            let record = &self.records[index].exchange;
            if !crate::session_control::complete_read(record) || requires_source_setup(record) {
                return false;
            }
            if record
                .sql
                .as_deref()
                .is_some_and(locking_read::transaction_local)
            {
                boundary = boundary.min(pos);
            }
        }
        self.project_transaction_tail(segment, boundary, result);
        true
    }

    /// The ERR packet lacks status bits. The transaction scanner proves the
    /// contiguous connection, ordinary prefix and immediate successful rollback.
    /// Keep the failed SELECT executable and deliver its original error.
    pub(super) fn project_read_error(
        &self,
        segment: &Segment,
        result: &mut EventSessionPreparation,
    ) -> bool {
        let [prefix @ .., failed, end] = segment.members.as_slice() else {
            return false;
        };
        if !segment.strict
            || segment.explicit
            || segment.write_count != 0
            || segment.first_write.is_some()
            || prefix.is_empty()
            || !matches!(
                self.records[failed].exchange.response.error_code,
                Some(1038 | 1146 | 3024)
            )
            || !self.clean_control(*end)
            || !successful_end(&self.records[end].exchange, &["rollback"])
            || !segment.members.iter().all(|index| {
                let record = self.records[index];
                record.complete
                    && [
                        record.exchange.server_status_before,
                        record.exchange.response.server_status,
                    ]
                    .into_iter()
                    .flatten()
                    .all(|status| status & !ORDINARY_STATUS_BITS == 0)
            })
        {
            return false;
        }
        for index in &segment.members {
            result.steps.remove(index);
        }
        result
            .driver_prelude
            .insert(*end, DriverPrelude::MysqlReadOnlyTransactionEnd);
        true
    }

    pub(super) fn project(
        &self,
        segment: &Segment,
        controls: &BTreeMap<usize, SourceControl>,
        result: &mut EventSessionPreparation,
        reprove_read_only: bool,
        first_lock: Option<usize>,
    ) -> bool {
        // A partial connection view proves the write span, but cannot prove
        // global isolation for autocommit or add a driver setup omission.
        if self.admissions.is_none()
            && (segment.explicit
                || first_lock.is_none() && segment.first_write.is_none() && !reprove_read_only)
        {
            return false;
        }
        let begin = segment
            .members
            .first()
            .copied()
            .filter(|_| segment.explicit);
        let end = *segment.members.last().expect("proved terminal");
        if begin.is_some_and(|index| {
            controls.get(&index) != Some(&SourceControl::BeginMode) || !self.clean_control(index)
        }) || !self.clean_control(end)
            || !segment.members.iter().all(|index| {
                let record = self.records[index];
                record.complete
                    && record
                        .exchange
                        .server_status_before
                        .zip(record.exchange.response.server_status)
                        .is_some_and(|(before, after)| {
                            (before | after) & !ORDINARY_STATUS_BITS == 0
                        })
            })
        {
            return false;
        }

        if let Some(first_effect) = first_lock.or(segment.first_write) {
            self.project_transaction_tail(segment, first_effect, result);
        } else if controls.get(&end) == Some(&SourceControl::ReadOnlyEnd) {
            for index in &segment.members {
                result.steps.remove(index);
            }
            result
                .driver_prelude
                .insert(end, DriverPrelude::MysqlReadOnlyTransactionEnd);
        } else {
            return false;
        }
        if let Some(begin) = begin {
            result
                .driver_prelude
                .insert(begin, DriverPrelude::MysqlTransactionBegin);
        }
        true
    }

    pub(super) fn project_transaction_tail(
        &self,
        segment: &Segment,
        first_effect: usize,
        result: &mut EventSessionPreparation,
    ) {
        for index in &segment.members[..first_effect] {
            result.steps.remove(index);
        }
        // The preceding nonlocking reads already compare independently.
        let members = &segment.members[first_effect..];
        let first = members[0];
        let autocommit = if let [write, commit] = members {
            self.autocommit_equivalent(*write, *commit)
        } else {
            false
        };
        result.steps.insert(
            first,
            if autocommit {
                ReplaySessionStep::AutocommitWrite
            } else {
                ReplaySessionStep::Start
            },
        );
        for (position, pair) in members.windows(2).enumerate() {
            let after = reference(&self.records[&pair[0]].exchange);
            let step = if autocommit {
                ReplaySessionStep::AutocommitCommit { after }
            } else {
                ReplaySessionStep::Continue {
                    after,
                    end: position + 2 == members.len(),
                }
            };
            result.steps.insert(pair[1], step);
        }
    }

    fn clean_control(&self, index: usize) -> bool {
        let record = &self.records[&index].exchange;
        !record.lifecycle_cleanup
            && record.response.wire_prefix.is_empty()
            && record.capture.as_ref().is_some_and(|capture| {
                capture.semantic_required
                    && capture.sequence > 0
                    && capture.protocol_ref == reference(record)
                    && capture.transformations.is_empty()
                    && capture.effect_index == 0
            })
    }

    fn autocommit_equivalent(&self, write: usize, commit: usize) -> bool {
        let Some(admissions) = &self.admissions else {
            return false;
        };
        let write = &self.records[&write].exchange;
        let commit = &self.records[&commit].exchange;
        proves_autocommit_pair(write, commit)
            && write
                .capture
                .as_ref()
                .zip(commit.capture.as_ref())
                .is_some_and(|(write_capture, commit_capture)| {
                    admissions.get(&write_capture.sequence) == Some(&true)
                        && admissions
                            .range((Excluded(write_capture.sequence), Unbounded))
                            .next()
                            .is_some_and(|(&next, _)| next == commit_capture.sequence)
                })
    }
}

pub(super) fn proves_autocommit_pair(
    write: &RecordedMysqlExchange,
    commit: &RecordedMysqlExchange,
) -> bool {
    matches!(
        update_outcome(write),
        Some("positive_affected_rows" | "zero_affected_rows")
    ) && !write.lifecycle_cleanup
        && write.response.wire_prefix.is_empty()
        && successful_end(commit, &["commit"])
        && commit.params.is_none()
        && write.query_sequence.and_then(|seq| seq.checked_add(1)) == commit.query_sequence
        && write
            .capture
            .as_ref()
            .zip(commit.capture.as_ref())
            .is_some_and(|(write_capture, commit_capture)| {
                write_capture.semantic_required
                    && write_capture.transformations.is_empty()
                    && write_capture.effect_index == 0
                    && write_capture.protocol_ref == reference(write)
                    && write_capture.process_epoch == commit_capture.process_epoch
                    && commit_capture.semantic_required
                    && commit_capture.transformations.is_empty()
                    && commit_capture.effect_index == 0
                    && commit_capture.protocol_ref == reference(commit)
            })
}

pub(crate) fn proves_legacy_autocommit_pair(
    write: &serde_json::Value,
    commit: &serde_json::Value,
) -> bool {
    let (Ok(write), Ok(commit)) = (ScopeRecord::capture(write), ScopeRecord::capture(commit))
    else {
        return false;
    };
    let write_exchange = &write.exchange;
    let commit_exchange = &commit.exchange;
    // With an active Source transaction, a sealed Start on this UPDATE
    // certifies that the preceding reads were already projected separately.
    write.complete
        && commit.complete
        && write_exchange
            .server_status_before
            .is_some_and(|status| status & 1 != 0)
        && write_exchange.connection_id.is_some()
        && write_exchange.connection_id == commit_exchange.connection_id
        && write_exchange.query_sequence.is_some()
        && commit_exchange.query_sequence.is_some()
        && target_from_exchange(write_exchange) == target_from_exchange(commit_exchange)
        && write_exchange.database == commit_exchange.database
        && write_exchange.username == commit_exchange.username
        && [write_exchange, commit_exchange].iter().all(|record| {
            record
                .server_status_before
                .zip(record.response.server_status)
                .is_some_and(|(before, after)| (before | after) & !ORDINARY_STATUS_BITS == 0)
        })
        && proves_autocommit_pair(write_exchange, commit_exchange)
}

fn reference(record: &RecordedMysqlExchange) -> ProtocolRef {
    ProtocolRef::connection(
        "mysql",
        record.connection_id.expect("proved Source connection"),
        record.query_sequence.expect("proved Source sequence"),
    )
}
