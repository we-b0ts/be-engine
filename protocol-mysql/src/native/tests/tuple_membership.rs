use super::*;
use traffic_protocol::ProtocolId;
use traffic_replay::{
    EventKind, ReplaySource, SequenceBinding, SequencePlan, SequenceRuntime, SourceEvent,
    exchange::{ExchangeInventory, MatchContext, Selection, SourceContext},
};

const PREFIX: &str =
    "SELECT items.id FROM items WHERE items.kind='Team' AND (items.owner,items.name) IN ";
const SOURCE_ROWS: &str = "((1,'one'),(2,'two'),(1,'one'))";
const REORDERED_ROWS: &str = "((2,'two'),(1,'one'),(1,'one'))";

fn request(rows: &str) -> RequestMessage {
    RequestMessage {
        observation: None,
        command: "COM_QUERY".into(),
        sql: Some(format!("{PREFIX}{rows} ORDER BY items.id")),
        params: None,
        database: Some("app".into()),
        username: Some("user".into()),
    }
}

#[test]
fn the_native_session_accepts_typed_tuple_permutations_with_original_evidence() {
    let protocol = ProtocolId::new("mysql");
    let mut record = event();
    record["sql"] = json!(request(SOURCE_ROWS).sql);
    let exchange = Native.recorded_exchange(&record).unwrap().unwrap();
    let endpoint = exchange.endpoint.clone();
    let mut inventory = ExchangeInventory::default();
    inventory
        .register(
            protocol,
            exchange,
            SourceContext {
                source: ReplaySource::Startup,
                case_id: None,
                position: 1,
                capture: None,
            },
            Default::default(),
        )
        .unwrap();
    inventory.seal();
    let actual = request(REORDERED_ROWS);
    assert_eq!(actual.project().unwrap().values["/literals/1"].bytes, "2");
    let select = |inventory: &ExchangeInventory, actual: &RequestMessage| {
        inventory
            .select(
                MatchContext {
                    protocol,
                    endpoint: &endpoint,
                    active_case: None,
                    request: actual,
                    request_projection: None,
                    session: None,
                    lane: None,
                    request_session: None,
                    metadata: &(),
                },
                |_| (),
                |_, _| Ok(()),
            )
            .unwrap()
    };
    assert!(matches!(select(&inventory, &actual), Selection::NotFound));
    let plan = SequencePlan::compile([
        SourceEvent {
            sequence: 1,
            dependency_sequence: 1,
            kind: EventKind::Request,
            offset_micros: 0,
        },
        SourceEvent {
            sequence: 2,
            dependency_sequence: 1,
            kind: EventKind::ResponseEnd,
            offset_micros: 1,
        },
    ])
    .unwrap();
    inventory
        .lifecycle
        .sequence
        .attach_run(SequenceBinding::new(
            SequenceRuntime::with_session_timing(plan, None, []),
            [(0, 1)].into_iter(),
        ));
    assert!(
        matches!(select(&inventory, &actual), Selection::Matched(selected) if selected.index == 0)
    );
    assert_eq!(actual.project().unwrap().values["/literals/1"].bytes, "2");
    assert!(matches!(
        select(&inventory, &request("((1,'two'),(2,'one'),(1,'one'))")),
        Selection::NotFound
    ));
}

#[test]
fn tuple_permutation_keeps_literals_types_duplicates_and_outer_sql_strict() {
    let source = request(SOURCE_ROWS);
    assert!(request(REORDERED_ROWS).exact_request_reordering_of(&source));
    for rows in [
        "((1,'one'),(2,'two'),(2,'two'))",
        "((2,'two'),(1,'one'))",
        "((1,'two'),(2,'one'),(1,'one'))",
        "(('2','two'),(1,'one'),(1,'one'))",
        "((2,'two'),(1,'one'),(?,'one'))",
        "((2,'two'),(1,'one'),(1,'one',9))",
    ] {
        assert!(
            !request(rows).exact_request_reordering_of(&source),
            "{rows}"
        );
    }
    for (before, after) in [
        ("'Team'", "'Bot'"),
        ("ORDER BY items.id", "ORDER BY items.owner"),
        (") IN", ") NOT IN"),
        ("SELECT items.id", "SELECT RAND()"),
        ("ORDER BY items.id", "ORDER BY items.id FOR UPDATE"),
    ] {
        let mut actual = request(REORDERED_ROWS);
        actual.sql = actual.sql.map(|sql| sql.replace(before, after));
        assert!(!actual.exact_request_reordering_of(&source), "{after}");
    }
}

#[test]
fn scalar_membership_permutation_keeps_each_predicate_multiset() {
    let sql = |first, second| {
        format!(
            "SELECT items.id FROM items WHERE items.owner IN ({first}) AND (items.name IN ({second}) OR items.name IS NULL)"
        )
    };
    let source = sql("1,2,1", "'a','b'");
    let matches = |actual: &str| crate::sql_match::exact_membership_reordering(&source, actual);
    assert!(matches(&sql("2,1,1", "'b','a'")));
    assert!(!matches(&sql("2,2,1", "'b','a'")));
    assert!(!matches(&sql("2,'1',1", "'b','a'")));
    assert!(!matches(&sql("2,1,1", "'b','c'")));
    assert!(!matches(&sql("2,1,1", "'b',?")));
}

#[test]
fn committed_id_permutations_preserve_rows_multiplicity_and_predicates() {
    let resolve = |text: &str| match text {
        "one" => Some("alpha".to_owned()),
        "two" => Some("beta".to_owned()),
        _ => None,
    };
    let source = request(SOURCE_ROWS);
    let actual = request("((2,'beta'),(1,'alpha'),(1,'alpha'))");
    let ordered = actual.mapped_request_order(&source, &resolve).unwrap();
    let expected = request("((1,'alpha'),(2,'beta'),(1,'alpha'))");
    assert!(ordered.exactly_matches(&expected.project().unwrap()));
    assert!(actual.mapped_request_order(&source, &|_| None).is_none());
    for invalid in [
        "((2,'beta'),(1,'alpha'),(1,'other'))",
        "((1,'beta'),(2,'alpha'),(1,'alpha'))",
        "((2,'beta'),(1,'alpha'))",
        "((2,'beta'),(1,'alpha'),(1,'alpha')) OR 1=1",
    ] {
        assert!(
            request(invalid)
                .mapped_request_order(&source, &resolve)
                .is_none()
        );
    }
}

#[test]
fn mapped_scalar_members_keep_original_slot_rules() {
    let make = |ids: &str| RequestMessage {
        sql: Some(format!(
            "SELECT items.id FROM items WHERE items.id IN ({ids}) AND items.kind IN ('team')"
        )),
        ..request(SOURCE_ROWS)
    };
    let source = make("'11','22','33'");
    let actual = make("'66','44','55'");
    let ordered = actual
        .mapped_request_order(&source, &|id| {
            Some((id.parse::<u64>().ok()? + 33).to_string())
        })
        .unwrap();
    assert!(ordered.exactly_matches(&make("'44','55','66'").project().unwrap()));
}

#[test]
fn derived_join_permutation_only_changes_outer_literal_order() {
    let sql = "SELECT x.id FROM x INNER JOIN (SELECT y.id, MAX(y.version) AS v FROM y WHERE y.kind IN ('a','b') GROUP BY y.id) AS latest ON latest.id = x.id WHERE (x.state NOT IN ('one','two','one')) AND latest.v IN (1,2) LIMIT 100";
    let reordered = sql
        .replace("'one','two','one'", "'two','one','one'")
        .replace("(1,2)", "(2,1)");
    let matches =
        |left: &str, right: &str| crate::sql_match::exact_membership_reordering(left, right);
    assert!(matches(sql, &reordered));
    for (from, to) in [
        ("'a','b'", "'b','a'"),
        ("latest.id = x.id", "latest.id = x.parent"),
        ("'two','one','one'", "'two','two','one'"),
        ("NOT IN", "IN"),
        ("(2,1)", "(2,'1')"),
        ("100", "101"),
        ("INNER JOIN", "LEFT JOIN"),
    ] {
        assert!(!matches(sql, &reordered.replace(from, to)), "{to}");
    }
    for (from, to) in [
        ("100", "100 FOR UPDATE"),
        ("x.id FROM", "RAND() FROM"),
        ("y.id,", "SLEEP(1),"),
        ("(1,2)", "(1,?)"),
        ("100", "100; SELECT 1"),
    ] {
        assert!(
            !matches(
                &sql.replace(from, to),
                &sql.replace(from, to)
                    .replace("'one','two','one'", "'two','one','one'")
            ),
            "{to}"
        );
    }
    assert!(
        crate::sql_match::mapped_membership_order(sql, &reordered, &|_| Some("one".into()))
            .is_none()
    );
}
