use super::*;
use anyhow::Result;
use std::{
    fs::{self, OpenOptions},
    io::Write,
    os::unix::fs::PermissionsExt,
};

fn header(name: &str) -> Finding {
    Finding::ResponseHeader {
        header: name.into(),
    }
}

#[test]
fn resume_across_publications_and_ignore_unpublished_bytes() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("nested/findings");
    let mut journal = Journal::new(path.clone());
    assert!(!journal.record(1, [])?);
    assert!(journal.summary().is_none());
    assert!(!path.exists());
    let change = Finding::ResponseOptional(OptionalDifference {
        pointer: "/second".into(),
        source: OptionalState::Null,
        target: OptionalState::Missing,
    });
    assert!(journal.record(3, [header("content-disposition"), change.clone()])?);
    let first = journal.summary().unwrap().clone();
    assert_eq!(fs::metadata(&path)?.permissions().mode() & 0o777, 0o600);
    let followup = Finding::DependencyHeader {
        header: "x-request".into(),
        target_observation_id: Some(Uuid::from_u128(1)),
    };
    assert!(!journal.record(7, [followup.clone()])?);
    let latest = journal.into_summary().unwrap();
    assert_eq!(
        (latest.first_sequence, latest.count, latest.retained),
        (3, 3, 3)
    );
    assert_eq!(latest.bytes, fs::metadata(&path)?.len());
    OpenOptions::new()
        .append(true)
        .open(&path)?
        .write_all(b"{")?;
    assert_eq!(first.sequences()?, [3].into());
    assert_eq!(latest.sequences()?, [3, 7].into());
    let mut rows = first.rows(0)?;
    assert_eq!(rows.next().unwrap()?.finding, header("content-disposition"));
    let cursor = rows.position();
    assert!(first.rows(cursor - 1).is_err());
    assert!(first.rows(first.bytes + 1).is_err());
    assert!(latest.rows(latest.bytes)?.next().is_none());
    let resumed = latest.rows(cursor)?.collect::<Result<Vec<_>>>()?;
    assert_eq!(
        resumed,
        [
            Row {
                sequence: 3,
                finding: change
            },
            Row {
                sequence: 7,
                finding: followup
            },
        ]
    );
    Ok(())
}

#[test]
fn retain_a_readable_prefix_and_do_not_hide_later_positions_behind_an_oversized_key() -> Result<()>
{
    let temp = tempfile::tempdir()?;
    let mut journal = Journal::new(temp.path().join("findings"));
    journal.record(3, [header(&"x".repeat(MAX_ROW_BYTES + 1))])?;
    journal.record(
        4,
        std::iter::repeat_with(|| header("content-type")).take(MAX_ROWS),
    )?;
    journal.record(5, [header("date")])?;
    let summary = journal.into_summary().unwrap();
    assert_eq!(summary.retained, MAX_ROWS);
    assert_eq!(summary.count, MAX_ROWS + 2);
    assert_eq!(
        summary.rows(0)?.next().unwrap()?.finding,
        Finding::LocationOmitted
    );
    assert_eq!(summary.sequences()?, [3, 4].into());
    Ok(())
}

#[test]
fn a_failed_or_corrupt_record_cannot_create_or_expand_a_publication() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let path = temp.path().join("findings");
    let mut journal = Journal::new(path.clone());
    assert!(journal.record(0, [header("date")]).is_err());
    fs::write(&path, "existing")?;
    assert!(journal.record(7, [header("date")]).is_err());
    assert!(journal.summary().is_none());
    assert_eq!(fs::read_to_string(&path)?, "existing");
    fs::remove_file(&path)?;
    journal.record(7, [header("date")])?;
    let mut summary = journal.into_summary().unwrap();
    summary.first_sequence = 8;
    assert!(summary.sequences().is_err());
    summary.first_sequence = 7;
    let raw = fs::read(&path)?;
    fs::write(&path, &raw[..raw.len() - 1])?;
    assert!(summary.rows(0).is_err());
    summary.bytes -= 1;
    assert!(summary.sequences().is_err());
    let raw = br#"{"sequence":7,"kind":"response_header","header":"date","value":"secret"}
"#;
    fs::write(&path, raw)?;
    summary.bytes = raw.len() as u64;
    assert!(summary.sequences().is_err());
    Ok(())
}

#[test]
fn crossing_the_byte_limit_retains_only_the_published_prefix() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut journal = Journal::new(temp.path().join("findings"));
    journal.record(
        4,
        std::iter::repeat_with(|| header(&"x".repeat(3990))).take(4300),
    )?;
    let first = journal.summary().unwrap().clone();
    assert!(first.retained < first.count);
    assert!(first.bytes <= MAX_BYTES);
    assert_eq!(first.bytes, fs::metadata(&first.evidence)?.len());
    journal.record(6, [header("date")])?;
    let latest = journal.into_summary().unwrap();
    assert_eq!(first.retained, latest.retained);
    assert_eq!(first.bytes, latest.bytes);
    assert_eq!(latest.count, 4301);
    Ok(())
}

#[test]
fn page_resume_keeps_same_sequence_rows_and_published_additions_in_both_streams() -> Result<()> {
    let temp = tempfile::tempdir()?;
    let mut response = Journal::new(temp.path().join("response"));
    let mut dependency = Journal::new(temp.path().join("dependency"));
    response.record(4, [header("a"), header("b")])?;
    response.record(5, [header("c")])?;
    dependency.record(2, [header("d")])?;
    dependency.record(6, [header("e")])?;
    let read = |r: &Journal, d: &Journal, cursor| {
        Page::read(r.summary(), d.summary(), cursor, 2, |seq| seq != 5)
    };
    let first = read(&response, &dependency, [0; 2])?;
    let names = |page: &Page| {
        page.rows
            .iter()
            .map(|r| r.finding.clone())
            .collect::<Vec<_>>()
    };
    assert_eq!(names(&first), [header("d"), header("a")]);
    response.record(7, [header("f")])?;
    dependency.record(8, [header("g")])?;
    let next = first.next.unwrap();
    assert!(Page::read(None, dependency.summary(), next, 1, |_| true).is_err());
    assert!(read(&response, &dependency, [next[0] - 1, next[1]]).is_err());
    let second = read(&response, &dependency, next)?;
    assert_eq!(names(&second), [header("b"), header("e")]);
    let last = read(&response, &dependency, second.next.unwrap())?;
    assert_eq!(names(&last), [header("f"), header("g")]);
    assert!(last.next.is_none());
    let filtered = Page::read(response.summary(), dependency.summary(), [0; 2], 2, |s| {
        s == 4
    })?;
    assert_eq!(names(&filtered), [header("a"), header("b")]);
    assert!(filtered.next.is_none());
    Ok(())
}

#[test]
fn a_per_response_limit_does_not_discard_the_following_case() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let mut journal = Journal::new(dir.path().join("repairs.jsonl"));
    journal.record(
        9,
        [
            Finding::ResponseBody {
                pointer: "/nested/key".into(),
                change: BodyChange::Missing,
            },
            Finding::ResponseLimit,
        ],
    )?;
    journal.record(13, [header("cache-control")])?;
    let summary = journal.into_summary().unwrap();
    assert_eq!(
        (summary.count, summary.retained, summary.limited_responses),
        (3, 3, 1)
    );
    assert_eq!(summary.sequences()?, [9, 13].into());
    Ok(())
}
