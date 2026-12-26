//! Real loopback Target responses and the same driver control frames used by
//! Replay. The control fixture checks receipts without starting an OCI image.
use super::*;
use crate::event_session::{ApiProgress, E2eEventSessionPhase, primary_dispatch::PrimaryDispatch};
use serde_json::json;
use std::{path::Path, time::Duration};
use tokio::{
    io::{AsyncBufReadExt, AsyncWriteExt, BufReader},
    net::{TcpListener, UnixListener},
};
use traffic_recording_store::session_summary::SessionRouteSummary;
use traffic_session_findings::{BodyChange, Finding, Journal};

fn apis(paths: &[&str]) -> Result<ApiProgress> {
    ApiProgress::new(
        paths
            .iter()
            .map(|path| SessionRouteSummary {
                method: "GET".into(),
                path: (*path).into(),
                requests: 1,
                first_seq: 1,
            })
            .collect(),
        &[],
    )
}

fn progress<'a>(root: &Path, apis: &'a mut ApiProgress) -> Mutex<DriverProgress<'a>> {
    Mutex::new(DriverProgress {
        phase: E2eEventSessionPhase::Replaying,
        apis,
        deferred: Journal::new(root.join("repairs.jsonl")),
    })
}

async fn control_commands(listener: UnixListener, last: u64, reject: bool) -> Result<Vec<u64>> {
    let mut findings = Vec::new();
    let mut preview = 0;
    let mut expected = 1;
    loop {
        let (stream, _) = listener.accept().await?;
        let mut stream = BufReader::new(stream);
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        let frame: Value = serde_json::from_str(&line)?;
        if frame["command"] == "session_policy_inference_preview" {
            preview += 1;
        } else {
            assert_eq!(frame["command"], "session_commit");
            assert_eq!(frame["sequence"], expected);
            assert!(frame.get("identity_pairs").is_none());
            assert!(frame.get("policy_inferences").is_none());
            if frame["deferred_response"] == true {
                findings.push(expected);
            }
            expected += 1;
        }
        let done = expected > last;
        let reply = if reject && done {
            json!({"ok":false,"error":"test receipt refused"})
        } else {
            json!({"ok":true})
        };
        stream
            .get_mut()
            .write_all(format!("{reply}\n").as_bytes())
            .await?;
        if done {
            assert_eq!(preview, usize::from(!reject));
            return Ok(findings);
        }
    }
}

async fn serve(listener: TcpListener) -> Result<()> {
    for (path, status, body) in [
        ("/first", 200, r#"{"a":2,"b":3}"#),
        ("/second", 200, r#"{"c":4}"#),
        ("/pass", 200, r#"{"ok":1}"#),
        ("/cancel", 200, "{}"),
        ("/block", 503, "{}"),
    ] {
        let (socket, _) = listener.accept().await?;
        let mut stream = BufReader::new(socket);
        let mut line = String::new();
        stream.read_line(&mut line).await?;
        assert!(line.starts_with(&format!("GET {path} ")), "{line}");
        loop {
            line.clear();
            if stream.read_line(&mut line).await? == 0 || line == "\r\n" {
                break;
            }
        }
        let frame = format!(
            "HTTP/1.1 {status} Test\r\nContent-Type: application/json\r\nContent-Length: {}\r\n\r\n{body}",
            body.len(),
        );
        stream.get_mut().write_all(frame.as_bytes()).await?;
    }
    Ok(())
}

#[tokio::test]
async fn consecutive_repairs_cancel_and_then_a_blocker_keep_their_actual_source_positions()
-> Result<()> {
    tokio::time::timeout(Duration::from_secs(15), run_cases()).await?
}

async fn run_cases() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let listener = TcpListener::bind("127.0.0.1:0").await?;
    let mut config = crate::test_session::config(root);
    config.target_request_timeout = Duration::from_secs(5);
    config.target_http_origin = format!("http://{}", listener.local_addr()?);
    std::fs::write(&config.replay_policy, "format: traffic-policy/v3\n")?;
    let dispatch = PrimaryDispatch::freeze(root, "recording", &root.join("report.json"))?;
    let mut http = Http::new(&config, root, root, dispatch)?;
    let socket = root.join("control.sock");
    let commands = tokio::spawn(control_commands(UnixListener::bind(&socket)?, 16, false));
    let target = tokio::spawn(serve(listener));
    let control = SessionControl::new(socket);
    let mut apis = apis(&["/first", "/second", "/pass", "/cancel", "/block"])?;
    let live = progress(root, &mut apis);
    let mut driver = Primary {
        http: &mut http,
        control: &control,
        live: &live,
    };
    for (seq, path, source) in [
        (1, "/first", r#"{"a":1,"b":2}"#),
        (5, "/second", r#"{"c":3}"#),
        (9, "/pass", r#"{"ok":1}"#),
        (13, "/cancel", "{}"),
        (16, "/block", "{}"),
    ] {
        let id = Uuid::new_v4();
        driver
            .request(
                seq,
                id,
                json!({
                    "method":"GET", "uri":path, "headers":{}, "timestamp":chrono::Utc::now(),
                    "body":{"encoding":"utf8","data":"","truncated":false}
                }),
            )
            .await?;
        let mut head = json!({"status":200,"headers":{"content-type":["application/json"],"content-length":[source.len().to_string()]}});
        if path == "/cancel" {
            head["headers"]["cache-control"] = json!(["no-cache"]);
        }
        let checked = driver.headers(seq + 1, id, head).await;
        if path == "/block" {
            let error = checked.unwrap_err();
            let blocker = error
                .downcast_ref::<crate::primary_protocol::assertion::ResponseBlocker>()
                .unwrap();
            assert_eq!(blocker.differences[0].expected_status, Some(200));
            assert_eq!(blocker.differences[0].actual_status, Some(503));
            assert!(error.to_string().contains("503"));
            break;
        }
        checked?;
        if path == "/cancel" {
            driver.cancel(seq + 2, id, "client_cancelled").await?;
            continue;
        }
        driver.http.part(id, 1, source.as_bytes()).await?;
        control.commit(seq + 2).await?;
        driver.end(seq + 3, id).await?;
    }
    target.await??;
    assert_eq!(commands.await??, [4, 8, 14]);
    let live = live.into_inner().unwrap();
    assert_eq!(live.apis.case_status().completed, 4);
    assert_eq!(live.apis.status().verified, 1);
    let summary = live.deferred.into_summary().unwrap();
    assert_eq!((summary.first_sequence, summary.count), (4, 4));
    let rows = summary.rows(0)?.collect::<Result<Vec<_>>>()?;
    assert_eq!(
        rows.iter().map(|r| r.sequence).collect::<Vec<_>>(),
        [4, 4, 8, 14]
    );
    for (row, pointer) in rows.iter().zip(["/a", "/b", "/c"]) {
        assert_eq!(
            row.finding,
            Finding::ResponseBody {
                pointer: pointer.into(),
                change: BodyChange::Value
            }
        );
    }
    assert_eq!(
        rows[3].finding,
        Finding::ResponseHeader {
            header: "cache-control".into()
        }
    );
    let counts = apis.into_counts();
    for (path, count) in counts {
        assert_eq!(count.verified, u64::from(path == "GET /pass"), "{path}");
    }
    Ok(())
}

#[tokio::test]
async fn a_refused_commit_keeps_observed_locations_without_marking_a_case_complete() -> Result<()> {
    let dir = tempfile::tempdir()?;
    let root = dir.path();
    let config = crate::test_session::config(root);
    std::fs::write(&config.replay_policy, "format: traffic-policy/v3\n")?;
    let dispatch = PrimaryDispatch::freeze(root, "recording", &root.join("report.json"))?;
    let mut http = Http::new(&config, root, root, dispatch)?;
    let socket = root.join("control.sock");
    let commands = tokio::spawn(control_commands(UnixListener::bind(&socket)?, 1, true));
    let control = SessionControl::new(socket);
    let mut apis = apis(&["/first"])?;
    let id = Uuid::new_v4();
    apis.start(id, Some(0));
    let live = progress(root, &mut apis);
    let driver = Primary {
        http: &mut http,
        control: &control,
        live: &live,
    };
    let result = driver
        .commit(
            1,
            id,
            Stage::End,
            ResponseValues {
                findings: vec![Finding::ResponseBody {
                    pointer: "/a".into(),
                    change: BodyChange::Missing,
                }],
                ..Default::default()
            },
        )
        .await;
    assert!(result.unwrap_err().to_string().contains("receipt refused"));
    assert_eq!(commands.await??, [1]);
    let live = live.into_inner().unwrap();
    assert_eq!(live.apis.case_status().completed, 0);
    assert_eq!(live.apis.status().verified, 0);
    assert_eq!(live.deferred.summary().unwrap().sequences()?, [1].into());
    Ok(())
}
