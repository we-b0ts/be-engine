//! Recheck a blocked independent read as the Source frontier advances.
use super::*;

impl<P: ReplayProtocolSet> Delivery<P> {
    pub(super) async fn wait_sequence_reply(&self) -> Result<()> {
        let ticket = &self.matched.ticket;
        let Some(sequence) = ticket.sequence().filter(|_| self.matched.early_read) else {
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
                if state.native.core.reserve_admitted_read_reply(
                    self.matched.index,
                    sequence,
                    || {
                        state
                            .native
                            .wait_for_storage_delivery(&self.matched.storage)
                            .is_ok_and(|wait| wait.is_none())
                    },
                )? {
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
