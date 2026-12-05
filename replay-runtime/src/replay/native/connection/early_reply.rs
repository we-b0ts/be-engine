//! Recheck a blocked independent read as the Source frontier advances.
use super::*;
use tokio::time::{Instant, sleep_until};

impl<P: ReplayProtocolSet> Delivery<P> {
    pub(super) async fn wait_sequence_reply(&self) -> Result<()> {
        let ticket = &self.matched.ticket;
        let read_reply = &self.matched.read_reply;
        let Some(sequence) = ticket.sequence().filter(|seq| {
            seq.early_reply_possible()
                && (read_reply.early || read_reply.after_stall || self.matched.fifo.is_some())
        }) else {
            return ticket.wait_sequence_delivery().await;
        };
        let mut changes = sequence.early_reply_updates();
        changes.mark_changed();
        let reserve_early = async {
            let mut retry_at = None;
            loop {
                tokio::select! {
                    changed = changes.changed() => changed.context("recorded output sequence closed")?,
                    () = async {
                        if let Some(at) = retry_at {
                            sleep_until(at).await;
                        } else {
                            std::future::pending().await
                        }
                    } => {}
                }
                let state = self.state.lock().await;
                self.ensure_owner_active(&state)?;
                let storage_ready = || {
                    state
                        .native
                        .wait_for_storage_delivery(&self.matched.storage)
                        .is_ok_and(|wait| wait.is_none())
                };
                let reserved = if self
                    .matched
                    .fifo
                    .as_ref()
                    .is_some_and(|position| position.reply_authorized())
                {
                    storage_ready() && sequence.reserve_fifo_reply()?
                } else {
                    read_reply.early
                        && state.native.core.reserve_admitted_read_reply(
                            self.matched.index,
                            sequence,
                            &storage_ready,
                        )?
                };
                if reserved {
                    return Ok::<_, anyhow::Error>(());
                }
                if read_reply.after_stall {
                    retry_at = sequence.stalled_read_retry_at();
                    if retry_at.is_some_and(|at| at <= Instant::now()) {
                        // Retry on a new event if the current Source span cannot prove a reply.
                        retry_at = None;
                        if state.native.core.reserve_stalled_read_reply(
                            self.matched.index,
                            sequence,
                            storage_ready,
                        )? {
                            return Ok(());
                        }
                    }
                }
            }
        };
        tokio::select! {
            biased;
            ready = ticket.wait_sequence_delivery() => ready,
            reserved = reserve_early => {
                reserved?;
                ticket.wait_sequence_delivery().await
            }
        }
    }
}
