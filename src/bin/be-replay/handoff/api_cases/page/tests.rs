//! A continuation is valid only for the same set of assigned Cases.
use super::*;

const QUERY: CaseQuery<'static> = CaseQuery {
    recording: "recording",
    run_key: "round",
    attempt: Some("attempt"),
    assignment: "assignment",
};

fn assigned(request_seq: u64, count: u64) -> CaseAssignment {
    CaseAssignment {
        api: "GET /foo".into(),
        group: "foo".into(),
        scope: "api:/foo".into(),
        request_seq,
        findings: (request_seq + 1..=request_seq + count).collect(),
    }
}

fn page(cases: &[Case<'_>], cursor: Option<&str>) -> Value {
    let mut output = json!({});
    attach(&mut output, &QUERY, cursor, Some("inventory"), cases).unwrap();
    output
}

fn next(page: &Value) -> &str {
    page["next_cases"][5].as_str().unwrap()
}

#[test]
fn one_long_case_can_span_pages_and_finish_next_to_a_case_without_findings() {
    let a = assigned(1, 600);
    let b = assigned(602, 0);
    let cases = &[Case::Assigned(&a), Case::Assigned(&b)];
    let first = page(cases, None);
    let second = page(cases, Some(next(&first)));
    let last = page(cases, Some(next(&second)));
    let mut all = vec![];
    for (offset, expected, result) in [(0, 256, &first), (256, 256, &second), (512, 88, &last)] {
        assert_eq!(result["api_case_count"], 2);
        let row = &result["api_cases"][0];
        assert_eq!(row["request_seq"], 1);
        assert_eq!(row["finding_offset"], offset);
        assert_eq!(row["finding_count"], 600);
        let items = row["findings"].as_array().unwrap();
        assert_eq!(items.len(), expected);
        all.extend(items.iter().map(|v| v.as_u64().unwrap()));
    }
    assert_eq!(all, a.findings.into_iter().collect::<Vec<_>>());
    assert_eq!(last["api_cases"][1]["request_seq"], 602);
    assert_eq!(last["api_cases"][1]["findings"], json!([]));
    assert!(last["api_cases"][1].get("finding_count").is_none());
    assert!(last.get("next_cases").is_none());
}

#[test]
fn a_case_can_start_in_the_space_left_by_its_predecessor() {
    let a = assigned(1, 252);
    let b = assigned(300, 6);
    let cases = &[Case::Assigned(&a), Case::Assigned(&b)];
    let first = page(cases, None);
    assert_eq!(
        first["api_cases"][1]["findings"],
        json!([301, 302, 303, 304])
    );
    let last = page(cases, Some(next(&first)));
    assert_eq!(last["api_cases"][0]["finding_offset"], 4);
    assert_eq!(last["api_cases"][0]["findings"], json!([305, 306]));
    assert!(last.get("next_cases").is_none());
}

#[test]
fn a_new_attempt_inventory_or_pending_set_invalidates_the_previous_page() {
    let a = assigned(1, 300);
    let b = assigned(600, 0);
    let cases = &[Case::Assigned(&a), Case::Assigned(&b)];
    let first = page(cases, None);
    let cursor = next(&first);
    let changed = CaseQuery {
        attempt: Some("second"),
        ..QUERY
    };
    for (query, inventory, membership) in [
        (&changed, "inventory", cases.as_slice()),
        (&QUERY, "changed", cases.as_slice()),
        (&QUERY, "inventory", &cases[..1]),
    ] {
        assert!(
            attach(
                &mut json!({}),
                query,
                Some(cursor),
                Some(inventory),
                membership
            )
            .is_err()
        );
    }
    let scope = cursor.split_once('.').unwrap().0;
    for position in ["", "?", "0.0", "0.300", "1.1", "2.0", "0.2.1"] {
        let cursor = format!("{scope}.{position}");
        assert!(
            attach(
                &mut json!({}),
                &QUERY,
                Some(&cursor),
                Some("inventory"),
                cases
            )
            .is_err()
        );
    }
}

#[test]
fn representative_pages_keep_the_selected_method_scope_and_member_count() {
    let stored = (0..=CASES)
        .map(|i| ApiCase {
            api: format!("POST /groups/{i}"),
            case_pattern: "/groups/*".into(),
            group: "foo".into(),
            request_seq: i as u64 + 1,
            sequences: [i as u64 + 1, i as u64 + 100].into(),
        })
        .collect::<Vec<_>>();
    let cases = stored.iter().map(Case::Representative).collect::<Vec<_>>();
    let first = page(&cases, None);
    assert_eq!(first["api_cases"].as_array().unwrap().len(), CASES);
    let last = page(&cases, Some(next(&first)));
    assert_eq!(
        last["api_cases"],
        json!([{
            "api":format!("POST /groups/{CASES}"),"request_seq":CASES+1,
            "scope":"api:/groups/*","sequence_count":2
        }])
    );
    assert!(last.get("next_cases").is_none());
}
