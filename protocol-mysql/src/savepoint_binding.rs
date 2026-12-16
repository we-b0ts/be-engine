//! Connection-local Source/Target savepoint names, committed after delivery.
use crate::recorded::RecordedMysqlExchange;
use crate::savepoint::{Command, Kind, parse};
use crate::sql::normalize as normalize_sql;
use uuid::Uuid;

#[derive(Clone, Debug)]
struct Binding {
    source: String,
    target: String,
    rolled_back: bool,
}

#[derive(Clone, Debug, Default)]
pub struct Bindings {
    connection: Option<Uuid>,
    sequence: Option<u64>,
    names: Vec<Binding>,
}

pub use crate::session_control::complete_savepoint as complete;

impl Bindings {
    pub(crate) fn is_empty(&self) -> bool {
        self.names.is_empty()
    }
    pub fn preview_parsed<E>(
        &self,
        record: &RecordedMysqlExchange<E>,
        source: Option<&Command>,
        target: Option<&Command>,
        status: u16,
    ) -> Option<bool> {
        if source.is_none() && target.is_none() || !complete(record) {
            return None;
        }
        Some(
            (|| {
                let (source, target) = (source?, target?);
                if status & 0x2009 != 1
                    || source.kind != target.kind
                    || record.connection_id.is_none()
                    || record.query_sequence.is_none()
                    || self
                        .connection
                        .is_some_and(|c| Some(c) != record.connection_id)
                    || self
                        .sequence
                        .is_some_and(|s| record.query_sequence.is_none_or(|next| next <= s))
                {
                    return None;
                }
                self.accepts_pair(source, target).then_some(())
            })()
            .is_some(),
        )
    }

    pub(crate) fn accepts_pair(&self, source: &Command, target: &Command) -> bool {
        if source.kind != target.kind {
            return false;
        }
        let source_at = self.names.iter().position(|n| n.source == source.name);
        let target_at = self.names.iter().position(|n| n.target == target.name);
        match source.kind {
            Kind::Create
                if self.names.len() < 1024
                    && (source_at == target_at
                        || source_at.is_none()
                            && target_at.is_some_and(|i| self.names[i].rolled_back)) =>
            {
                true
            }
            Kind::Release | Kind::Rollback if source_at.is_some() && source_at == target_at => true,
            _ => false,
        }
    }
    #[cfg(test)]
    fn preview<E>(
        &self,
        record: &RecordedMysqlExchange<E>,
        sql: &str,
        status: u16,
    ) -> Option<bool> {
        self.preview_parsed(
            record,
            record.sql.as_deref().and_then(parse).as_ref(),
            parse(sql).as_ref(),
            status,
        )
    }

    pub fn observe<E>(&mut self, record: &RecordedMysqlExchange<E>, sql: &str) {
        if !matches!(record.response.status.as_str(), "ok" | "resultset") {
            return;
        }
        if matches!(
            normalize_sql(sql).as_str(),
            "begin" | "start transaction" | "commit" | "rollback"
        ) {
            *self = Self::default();
        } else if let (Some(source), Some(target)) =
            (record.sql.as_deref().and_then(parse), parse(sql))
        {
            self.connection = record.connection_id;
            self.sequence = record.query_sequence;
            self.commit_pair(source, target);
        } else if record
            .server_status_before
            .zip(record.response.server_status)
            .is_some_and(|(before, after)| {
                before & 1 != 0 && after & 1 == 0 && before & 2 == after & 2
            })
        {
            *self = Self::default();
        }
    }
    pub(crate) fn commit_pair(&mut self, source: Command, target: Command) {
        let found = self.names.iter().position(|n| n.source == source.name);
        match (source.kind, found) {
            (Kind::Create, found) => {
                if let Some(index) = found.or_else(|| {
                    self.names
                        .iter()
                        .position(|n| n.target == target.name && n.rolled_back)
                }) {
                    self.names.remove(index);
                }
                self.names.push(Binding {
                    source: source.name,
                    target: target.name,
                    rolled_back: false,
                });
            }
            (Kind::Release, Some(index)) => {
                self.names.remove(index);
            }
            (Kind::Rollback, Some(index)) => {
                self.names.truncate(index + 1);
                self.names[index].rolled_back = true;
            }
            _ => {}
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use serde_json::json;

    fn control(sequence: u64, sql: &str) -> RecordedMysqlExchange<()> {
        serde_json::from_value(json!({"command":"COM_QUERY","sql":sql,
            "connection_id":Uuid::from_u128(7),"query_sequence":sequence,
            "server_status_before":1,"response":{"status":"ok","server_status":1,
            "affected_rows":0,"last_insert_id":0}}))
        .unwrap()
    }

    #[test]
    fn speculative_candidates_do_not_bind_and_references_keep_identity_and_kind() {
        let mut names = Bindings::default();
        let create = control(1, "SAVEPOINT source");
        assert_eq!(names.preview(&create, "SAVEPOINT target", 3), Some(true));
        let release = control(2, "RELEASE SAVEPOINT source");
        assert_eq!(
            names.preview(&release, "RELEASE SAVEPOINT target", 3),
            Some(false)
        );
        names.observe(&create, "SAVEPOINT target");
        assert_eq!(
            names.preview(&release, "RELEASE SAVEPOINT other", 3),
            Some(false)
        );
        assert_eq!(
            names.preview(&release, "ROLLBACK TO SAVEPOINT target", 3),
            Some(false)
        );
        assert_eq!(
            names.preview(&release, "RELEASE SAVEPOINT target", 2),
            Some(false)
        );
        let mut foreign = release.clone();
        foreign.connection_id = Some(Uuid::from_u128(8));
        assert_eq!(
            names.preview(&foreign, "RELEASE SAVEPOINT target", 3),
            Some(false)
        );
        assert_eq!(
            names.preview(&release, "RELEASE SAVEPOINT target", 3),
            Some(true)
        );
        names.observe(&release, "RELEASE SAVEPOINT target");
        assert_eq!(
            names.preview(&control(3, "ROLLBACK TO source"), "ROLLBACK TO target", 3),
            Some(false)
        );
    }

    #[test]
    fn outer_rollback_discards_inner_names_and_completed_scope_names_can_be_reused() {
        let mut names = Bindings::default();
        names.observe(&control(1, "SAVEPOINT a"), "SAVEPOINT x");
        names.observe(&control(2, "SAVEPOINT b"), "SAVEPOINT y");
        names.observe(&control(3, "ROLLBACK TO a"), "ROLLBACK TO x");
        assert_eq!(
            names.preview(&control(4, "RELEASE SAVEPOINT b"), "RELEASE SAVEPOINT y", 3),
            Some(false)
        );
        assert_eq!(
            names.preview(&control(4, "SAVEPOINT c"), "SAVEPOINT x", 3),
            Some(true)
        );
        names.observe(&control(4, "SAVEPOINT c"), "SAVEPOINT x");
        assert_eq!(
            names.preview(&control(5, "RELEASE SAVEPOINT a"), "RELEASE SAVEPOINT x", 3),
            Some(false)
        );
        assert_eq!(
            names.preview(&control(5, "RELEASE SAVEPOINT c"), "RELEASE SAVEPOINT x", 3),
            Some(true)
        );
    }
}
