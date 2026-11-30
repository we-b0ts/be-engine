//! Hold an early metadata probe while the rolling Source inventory advances.
use super::*;
use traffic_protocol::message::MessageEncoder;
use traffic_replay::request_wait::RequestWait;

impl<P: ReplayProtocolSet> Host<P> {
    pub(super) async fn wait_statement_metadata(
        &self,
        template: &dyn ProtocolMessage,
        session: &RequestSession,
        wire_bytes: usize,
    ) -> Result<Option<Arc<dyn MessageEncoder>>> {
        let owner = self.session_owner(Some(session))?;
        if owner
            .as_ref()
            .is_some_and(|owner| !owner.scope.is_run_owned())
        {
            return Ok(None);
        }
        let mut state = self.state.lock().await;
        let Some(source) = &state.session_events else {
            return Ok(None);
        };
        let runtime = source.runtime.clone();
        let mut wait =
            RequestWait::for_session(runtime.clone(), wire_bytes, source.no_progress_timeout);
        let admission = admission::RequestAdmission::capture(&state, None, None, None, false);
        let mut scanned_through = None;
        let response = loop {
            if let Some(reason) = admission.cancel_reason(&state) {
                anyhow::bail!(reason);
            }
            let progress = runtime.progress();
            ensure!(!progress.failed, "recorded dependency delivery failed");
            if let Some(head) = progress.expected
                && let Some(response) = state.native.core.statement_metadata(
                    self.protocol,
                    &self.endpoint,
                    template,
                    session,
                    head,
                    &mut scanned_through,
                )
            {
                break response;
            }
            if !runtime.is_streaming() || progress.complete {
                return Ok(None);
            }
            // The Session driver owns progress during outputs. A missing request
            // uses the same grace period and pending budget as ordinary input.
            let Some(until) = wait.deadline(tokio::time::Instant::now()) else {
                return Ok(None);
            };
            if until.expired() {
                return Ok(None);
            }
            wait.reserve()?;
            drop(state);
            wait.wait(until).await;
            state = self.state.lock().await;
        };
        drop(state);
        if response.stored().is_some() {
            return tokio::task::spawn_blocking(move || {
                response
                    .stored()
                    .expect("stored Source statement")
                    .load()
                    .map(Some)
            })
            .await
            .context("read Source statement metadata")?;
        }
        Ok(Some(response))
    }
}
