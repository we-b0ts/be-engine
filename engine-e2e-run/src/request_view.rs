use std::path::{Path, PathBuf};

use anyhow::{Context, Result};

use crate::request_headers::ReplayRequest;

pub(super) struct RequestCaseView {
    request_path: PathBuf,
    request: ReplayRequest<'static>,
}

impl RequestCaseView {
    pub(super) fn prepare(case_dir: &Path) -> Result<Self> {
        let request_path = case_dir.join("request.json");
        let raw = std::fs::read(&request_path).with_context(|| {
            format!("failed to read recorded request {}", request_path.display())
        })?;
        let request = ReplayRequest::from_bytes(&raw, &request_path)?;
        Ok(Self {
            request_path,
            request,
        })
    }

    pub(super) fn request_path(&self) -> &Path {
        &self.request_path
    }

    pub(super) fn request(&self) -> &ReplayRequest<'_> {
        &self.request
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn keeps_plain_requests_in_memory_without_a_temporary_view() {
        let temp = tempfile::tempdir().unwrap();
        let case = temp.path().join("case-id");
        std::fs::create_dir(&case).unwrap();
        std::fs::write(case.join("request.json"), br#"{"method":"GET"}"#).unwrap();

        let view = RequestCaseView::prepare(&case).unwrap();

        assert_eq!(view.request().as_value()["method"], "GET");
        std::fs::write(case.join("request.json"), b"changed").unwrap();
        assert_eq!(view.request().as_value()["method"], "GET");
        assert!(!temp.path().join("decrypted-request-views").exists());
    }
}
