//! Native transaction control eligibility and savepoint binding.
use super::*;
use crate::{
    savepoint::{Command, parse},
    savepoint_binding::Bindings,
};
use traffic_protocol::connection::{ControlPreview, ResponseDelivery};

/// A timeout on a plain SELECT does not introduce a write. The connection
/// must still be able to roll back its read-only transaction after an ERR.
pub(super) fn preserves_read_only(sql: &str, successful: bool) -> bool {
    (successful && is_plain(sql, &["begin", "start transaction"]))
        || crate::session_control::read::classify(sql)
            == crate::session_control::read::Effect::ReadOnly
}

/// Only called after safe_control has ruled out writes, locks and anchors
/// for transaction ends. Still attempt a matching control at the current head.
pub(super) fn wait_for_later_match(sql: &str) -> bool {
    !is_plain(sql, &["rollback", "commit"])
}

pub(super) fn safe_control(
    sql: &str,
    status: u16,
    read_only: bool,
    has_predecessor: bool,
) -> Option<u16> {
    if has_predecessor {
        return None;
    }
    let inactive = status & TRANSACTION_STATUS == 0;
    if (inactive || read_only) && is_plain(sql, &["commit", "rollback"]) {
        return Some(status & !TRANSACTION_STATUS);
    }
    if inactive {
        if let Some(enabled) = crate::autocommit::assignment(sql) {
            return Some(if enabled {
                status | SERVER_STATUS_AUTOCOMMIT
            } else {
                status & !SERVER_STATUS_AUTOCOMMIT
            });
        }
        if is_plain(sql, &["begin", "start transaction"]) {
            return Some(status | IN_TRANSACTION);
        }
    }
    None
}

fn request(msg: &dyn ProtocolMessage) -> Option<&RequestMessage> {
    msg.as_any()?
        .downcast_ref::<RequestMessage>()
        .filter(|r| r.command == "COM_QUERY" && r.params.is_none())
}

impl ControlPreview for Bindings {
    fn accepts(&self, source: &dyn ProtocolMessage, target: &dyn ProtocolMessage) -> bool {
        let (Some(a), Some(b)) = (request(source), request(target)) else {
            return false;
        };
        a.same_session_identity(b)
            && a.sql
                .as_deref()
                .and_then(parse)
                .zip(b.sql.as_deref().and_then(parse))
                .is_some_and(|(s, t)| self.accepts_pair(&s, &t))
    }
}

pub(super) fn selected(
    names: &Bindings,
    target: Option<Command>,
    delivery: &dyn ResponseDelivery,
) -> Result<Option<(Command, Command)>> {
    let Some(target) = target else {
        return Ok(None);
    };
    let source = delivery
        .selected_control()
        .and_then(request)
        .and_then(|r| r.sql.as_deref())
        .and_then(parse)
        .context("missing selected MySQL savepoint")?;
    ensure!(
        names.accepts_pair(&source, &target),
        "MySQL savepoint does not refer to the bound transaction position"
    );
    Ok(Some((source, target)))
}

#[test]
fn native_savepoint_names_follow_the_selected_pair_only() {
    let request = |sql: &str| RequestMessage {
        command: "COM_QUERY".into(),
        sql: Some(sql.into()),
        database: Some("db".into()),
        params: None,
        username: None,
        observation: None,
    };
    let mut names = Bindings::default();
    let a = "SAVEPOINT sa_savepoint_1";
    let b = "SAVEPOINT _sqlx_savepoint_1";
    let release = request("RELEASE SAVEPOINT sa_savepoint_1");
    let actual = request("RELEASE SAVEPOINT _sqlx_savepoint_1");
    let left = request(a).project().unwrap();
    let right = request(b).project().unwrap();
    assert_eq!(left.structure, right.structure);
    assert!(!left.exactly_matches(&right));
    assert!(names.accepts(&request(a), &request(b)));
    assert!(!names.accepts(&release, &actual));
    names.commit_pair(parse(a).unwrap(), parse(b).unwrap());
    assert!(names.accepts(&release, &actual));
    assert!(!names.accepts(&release, &request("ROLLBACK TO _sqlx_savepoint_1")));
    assert!(!names.accepts(&release, &request("RELEASE SAVEPOINT other")));
    assert!(!names.accepts(&request("SELECT 1"), &request("SELECT 2")));
}

#[test]
fn failed_read_allows_cleanup_only_without_a_transaction_anchor() {
    let clean = preserves_read_only("SELECT id FROM notes WHERE id = 7", false);
    assert!(clean);
    assert_eq!(
        safe_control("ROLLBACK", IN_TRANSACTION, clean, false),
        Some(0)
    );
    assert_eq!(safe_control("ROLLBACK", IN_TRANSACTION, clean, true), None);
    for sql in [
        "UPDATE notes SET title = 'test'",
        "BEGIN",
        "SELECT id FROM notes FOR UPDATE",
    ] {
        assert!(!preserves_read_only(sql, false), "{sql}");
    }
}

#[test]
fn ordinary_read_prefix_can_commit_before_the_next_query() {
    let clean = preserves_read_only("SELECT id FROM users WHERE id = 1", true);
    assert!(clean);
    assert_eq!(
        safe_control("COMMIT", IN_TRANSACTION, clean, false),
        Some(0)
    );
    assert!(!wait_for_later_match("COMMIT"));
    assert!(!wait_for_later_match("ROLLBACK"));
    assert!(wait_for_later_match("BEGIN"));
    assert!(wait_for_later_match("COMMIT AND CHAIN"));
    assert_eq!(safe_control("COMMIT", IN_TRANSACTION, clean, true), None);
    assert_eq!(safe_control("COMMIT", IN_TRANSACTION, false, false), None);
}
