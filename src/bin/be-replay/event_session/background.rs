//! Start a session in its own process and acknowledge its durable registration.
use std::fs::{File, OpenOptions};
use std::io;
use std::os::fd::{AsFd, AsRawFd};
use std::os::unix::{fs::OpenOptionsExt, process::CommandExt};
use std::process::Stdio;

use anyhow::{Context, Result, bail, ensure};
use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, BufReader};
use tokio::process::Command;
use traffic_e2e::E2eEventSessionResult;

use crate::{print_json, write_json};

pub(super) async fn launch(pretty: bool) -> Result<()> {
    let response = match start_worker().await {
        Ok(receipt) => receipt,
        Err(error) => rejected(&error),
    };
    print_json(&response, pretty)?;
    if let Some(error) = response["error"].as_str() {
        bail!("{error}");
    }
    Ok(())
}

async fn start_worker() -> Result<Value> {
    let mut command = Command::new(std::env::current_exe()?);
    command
        .args(std::env::args_os().skip(1))
        .arg("--run-worker")
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::null());
    // SAFETY: setsid is async-signal-safe and uses no state from the parent.
    unsafe {
        command.as_std_mut().pre_exec(|| {
            if libc::setsid() < 0 {
                Err(io::Error::last_os_error())
            } else {
                Ok(())
            }
        });
    }
    let mut worker = command.spawn().context("start Replay worker")?;
    let mut response = String::new();
    let pipe = worker
        .stdout
        .take()
        .context("missing Replay registration pipe")?;
    if BufReader::new(pipe).read_line(&mut response).await? == 0 {
        let exit = worker.wait().await?;
        bail!("Replay worker exited before registering an attempt ({exit})");
    }
    let receipt: Value = serde_json::from_str(&response).context("read Replay start receipt")?;
    ensure!(
        receipt["accepted"].is_boolean(),
        "invalid Replay start receipt"
    );
    Ok(receipt)
}

pub(super) fn rejected(error: &anyhow::Error) -> Value {
    json!({"accepted":false, "error":format!("{error:#}"), "next":{"command":["status"]}})
}

pub(super) fn registered(recording: &str, attempt: &E2eEventSessionResult) -> Result<()> {
    let path = attempt.progress.with_file_name("run.log");
    let log = OpenOptions::new()
        .write(true)
        .create_new(true)
        .mode(0o600)
        .open(&path)?;
    let reply = File::from(io::stdout().as_fd().try_clone_to_owned()?);
    for fd in [libc::STDERR_FILENO, libc::STDOUT_FILENO] {
        // SAFETY: the owned log descriptor stays live. Only the detached worker's
        // standard streams are replaced, before starting any Replay subprocess.
        if unsafe { libc::dup2(log.as_raw_fd(), fd) } < 0 {
            return Err(io::Error::last_os_error().into());
        }
    }
    // The caller may disconnect after starting the operation. Its terminal
    // disappearing must not invalidate a durably registered Replay.
    let receipt = json!({
        "accepted":true, "recording_id":recording, "attempt_id":attempt.attempt_id,
        "next":{"command":["status"]}
    });
    if let Err(error) = write_json(reply, &receipt, false) {
        tracing::warn!(%error, "Replay starter disconnected before receiving its receipt");
    }
    Ok(())
}
