//! Raw project inputs used by repository identity and by the Session runner.
//! The runner owns validation of a recording's dispatch and ownership plans.
use anyhow::{Context, Result, ensure};
use std::{fs::File, io::Read, path::Path};

pub const DISPATCH: &str = ".traffic-e2e/local/session-dispatch.json";
pub const FROZEN_DISPATCH: &str = "replay-primary-dispatch.json";
pub const TIMER_POLICY: &str = ".traffic-e2e/timer-policy.yaml";
pub const REGRESSION: &str = ".traffic-e2e/regression.yaml";
pub const REGRESSION_LIMIT: u64 = 8 * 1024 * 1024;
const DISPATCH_LIMIT: u64 = 1024 * 1024;

pub fn dispatch(root: &Path) -> Result<Option<Vec<u8>>> {
    read_file(&root.join(DISPATCH), DISPATCH_LIMIT)
}

pub(super) fn frozen_dispatch(report: &Path) -> Result<Option<Vec<u8>>> {
    read_file(&report.with_file_name(FROZEN_DISPATCH), DISPATCH_LIMIT)
}

pub fn regression(root: &Path) -> Result<Option<Vec<u8>>> {
    read_file(&root.join(REGRESSION), REGRESSION_LIMIT)
}

fn read_file(path: &Path, limit: u64) -> Result<Option<Vec<u8>>> {
    let file = match File::open(path) {
        Ok(file) => file,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(None),
        Err(error) => return Err(error).with_context(|| format!("read {}", path.display())),
    };
    let mut bytes = Vec::new();
    file.take(limit + 1).read_to_end(&mut bytes)?;
    ensure!(
        bytes.len() as u64 <= limit,
        "{} exceeds the {limit}-byte plan limit",
        path.display()
    );
    Ok(Some(bytes))
}
