//! Commit primary HTTP events at their Source positions. A failed assertion
//! retains evidence even if the following control acknowledgement fails.
use super::{DriverProgress, Http, SessionControl, control::ResponseValues};
use anyhow::Result;
use serde_json::Value;
use std::sync::{Mutex, MutexGuard};
use traffic_model::session::ENGINE_SHUTDOWN_CANCEL_REASON;
use uuid::Uuid;

pub(super) struct Primary<'a, 'config, 'progress> {
    pub control: &'a SessionControl,
    pub http: &'a mut Http<'config>,
    pub live: &'a Mutex<DriverProgress<'progress>>,
}

enum Stage {
    Headers,
    End,
}

impl<'progress> Primary<'_, '_, 'progress> {
    fn progress(&self) -> MutexGuard<'_, DriverProgress<'progress>> {
        self.live.lock().expect("Replay driver progress")
    }

    pub(super) async fn request(
        &mut self,
        sequence: u64,
        exchange: Uuid,
        request: Value,
    ) -> Result<()> {
        let api = self.progress().apis.identify(&request)?;
        let prepared = self
            .http
            .prepare(&request, exchange, sequence, self.control)
            .await?;
        self.control.commit(sequence).await?;
        self.http
            .start(exchange, request, prepared, sequence, self.control)?;
        self.progress().apis.start(exchange, api);
        Ok(())
    }

    pub(super) async fn headers(
        &mut self,
        sequence: u64,
        exchange: Uuid,
        response: Value,
    ) -> Result<()> {
        let findings = self.http.headers(exchange, response).await?;
        self.commit(
            sequence,
            exchange,
            Stage::Headers,
            ResponseValues {
                findings,
                ..Default::default()
            },
        )
        .await
    }

    pub(super) async fn end(&mut self, sequence: u64, exchange: Uuid) -> Result<()> {
        let response = self.http.end(exchange).await?;
        self.commit(sequence, exchange, Stage::End, response).await
    }

    async fn commit(
        &self,
        sequence: u64,
        exchange: Uuid,
        stage: Stage,
        response: ResponseValues,
    ) -> Result<()> {
        let failed = !response.findings.is_empty();
        let first = failed
            && self
                .progress()
                .deferred
                .record(sequence, response.findings.iter().cloned())?;
        self.control.commit_response(sequence, &response).await?;
        match stage {
            Stage::Headers if failed => self.progress().apis.header_failed(exchange),
            Stage::Headers => (),
            Stage::End => self.progress().apis.finish(exchange, !failed)?,
        }
        if first && let Err(error) = self.control.publish_policy_inference_preview().await {
            tracing::warn!(%error, "could not publish early Replay policy evidence");
        }
        Ok(())
    }

    pub(super) async fn cancel(
        &mut self,
        sequence: u64,
        exchange: Uuid,
        reason: &str,
    ) -> Result<()> {
        if matches!(reason, "client_cancelled" | ENGINE_SHUTDOWN_CANCEL_REASON) {
            self.http.admits_disconnect(exchange)?;
            self.control.commit(sequence).await?;
            self.http.cancel(exchange, sequence, reason).await?;
        } else {
            self.http.cancel(exchange, sequence, reason).await?;
            self.control.commit(sequence).await?;
        }
        self.progress().apis.finish(exchange, true)
    }
}

#[cfg(test)]
mod tests;
