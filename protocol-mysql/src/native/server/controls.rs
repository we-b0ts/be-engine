//! Validate generated savepoint names against the selected transaction only.
use super::*;
use crate::{
    savepoint::{Command, parse},
    savepoint_binding::Bindings,
};
use traffic_protocol::connection::{ControlPreview, ResponseDelivery};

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
