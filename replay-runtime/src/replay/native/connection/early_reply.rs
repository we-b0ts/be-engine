//! Recheck a blocked independent read as the Source frontier advances.
use super::*;

impl<P: ReplayProtocolSet> Delivery<P> {
    pub(super) async fn wait_sequence_reply(&self) -> Result<()> {
        let ticket = &self.matched.ticket;
        let Some(sequence) = ticket.sequence().filter(|seq| {
            seq.early_reply_possible() && (self.matched.early_read || self.matched.fifo.is_some())
        }) else {
            return ticket.wait_sequence_delivery().await;
        };
        let mut changes = sequence.early_reply_updates();
        changes.mark_changed();
        let reserve_early = async {
            loop {
                changes
                    .changed()
                    .await
                    .context("recorded output sequence closed")?;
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
                    self.matched.early_read
                        && state.native.core.reserve_admitted_read_reply(
                            self.matched.index,
                            sequence,
                            storage_ready,
                        )?
                };
                if reserved {
                    return Ok::<_, anyhow::Error>(());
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
