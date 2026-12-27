//! Reserve once under the session mutex and acknowledge the write without it.
//! Dropping an in-flight sender must never authorize a successful Source exit.
use super::*;
use std::sync::atomic::{AtomicBool, AtomicUsize, Ordering};
use tokio::sync::Notify;

#[derive(Default)]
pub(in crate::replay::session) struct Receipts {
    pending: AtomicUsize,
    cancelled: AtomicBool,
    settled: Notify,
}

impl Receipts {
    pub(super) fn verify(&self) -> Result<()> {
        ensure!(
            self.pending.load(Ordering::Acquire) == 0,
            "generated input delivery is still pending"
        );
        ensure!(
            !self.cancelled.load(Ordering::Acquire),
            "generated input delivery was cancelled"
        );
        Ok(())
    }

    pub(in crate::replay::session) async fn settle(&self) {
        loop {
            let settled = self.settled.notified();
            if self.pending.load(Ordering::Acquire) == 0 {
                return;
            }
            settled.await;
        }
    }
}

impl Inputs {
    pub(in crate::replay::session) fn outstanding(&self) -> Option<Arc<Receipts>> {
        (self.deliveries.pending.load(Ordering::Acquire) > 0).then(|| self.deliveries.clone())
    }
}

pub(in crate::replay) struct Delivery {
    pub input: Input,
    receipts: Arc<Receipts>,
    sent: bool,
}

impl Delivery {
    pub(in crate::replay) fn sent(mut self) {
        self.sent = true;
    }
}

impl Drop for Delivery {
    fn drop(&mut self) {
        if !self.sent {
            self.receipts.cancelled.store(true, Ordering::Release);
        }
        if self.receipts.pending.fetch_sub(1, Ordering::AcqRel) == 1 {
            self.receipts.settled.notify_waiters();
        }
    }
}

impl super::super::Session {
    pub(in crate::replay) fn issue_generated(&mut self, request: &Request) -> Result<Delivery> {
        let progress = self.runtime.progress();
        ensure!(
            self.first_failure.is_none() && !progress.failed && !progress.complete,
            "Replay sequence is no longer active"
        );
        let input = self
            .generated
            .claim(request)
            .inspect_err(|err| self.fail_with_context(None, err))?;
        let receipts = self.generated.deliveries.clone();
        receipts.pending.fetch_add(1, Ordering::Relaxed);
        Ok(Delivery {
            input,
            receipts,
            sent: false,
        })
    }

    pub(in crate::replay) fn generated_delivery_failed(&mut self, request: &Request) {
        let error = self.generated.rejected(
            request,
            Problem::DeliveryFailed,
            "generated input delivery failed".into(),
        );
        self.fail_with_context(None, &error);
    }
}
