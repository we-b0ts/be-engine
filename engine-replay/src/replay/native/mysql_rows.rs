//! CPU work on disjoint MySQL rows. The connection still owns one response,
//! one identity proposal and one delivery receipt for the whole result set.
use super::{request::ResponsePlan, *};
use std::sync::OnceLock;
use tokio::sync::Semaphore;
use traffic_contract::compare::{AnchorClocks, Comparison};
use traffic_policy_value::StoredValue;
use traffic_protocol::message::MessageEncoder;
use traffic_protocol_mysql::native::{RowBatch, RowEdits};

const BATCHES_PER_WORKER: usize = 4;

struct Workers {
    limit: usize,
    slots: Semaphore,
}

fn worker_count(cpus: usize) -> usize {
    if cpus <= 1 { 1 } else { (cpus / 2).max(2) }
}

fn workers() -> &'static Workers {
    static WORKERS: OnceLock<Workers> = OnceLock::new();
    WORKERS.get_or_init(|| {
        let limit = worker_count(std::thread::available_parallelism().map_or(1, usize::from));
        Workers {
            limit,
            slots: Semaphore::new(limit),
        }
    })
}

struct Inputs {
    providers: Arc<crate::protocols::DependencyProviders>,
    contracts: Arc<dyn policy::ValueRuleHost>,
    scope: String,
    recorded: AnchorClocks,
    delivered: Option<DateTime<Utc>>,
    clocks: AnchorClocks,
    rebase: BTreeSet<String>,
}

struct BatchResult {
    edits: RowEdits,
    source: Comparison,
    delivery: Comparison,
}

impl Inputs {
    fn render(
        &self,
        batch: RowBatch,
        stored: BTreeMap<String, StoredValue>,
    ) -> Result<BatchResult> {
        let message = messages::prepare_response(
            &self.providers,
            "mysql",
            true,
            self.recorded,
            self.delivered,
            &batch,
            self.contracts.as_ref(),
        )?;
        let source = messages::check_source(&message, self.recorded, self.contracts.as_ref())?;
        let rendered = message.render_native_delivery(
            self.clocks,
            self.contracts.as_ref(),
            &self.scope,
            &self.rebase,
            &stored,
        )?;
        Ok(BatchResult {
            edits: batch.edits(message.projection(), &rendered.values)?,
            source,
            delivery: rendered.comparison,
        })
    }
}

// Codecs using the complete native document as metadata must see its original shape.
pub(super) fn parallel(encoder: &dyn MessageEncoder) -> bool {
    workers().limit > 1
        && RowBatch::has_multiple_rows(encoder)
        && !crate::value_extensions::codecs().uses_native_recognition_metadata()
}

impl Inventory {
    pub(super) fn can_forward_mysql(&self, index: usize) -> bool {
        let exchange = &self.core.exchanges[index];
        self.event_session
            && exchange.protocol.as_str() == "mysql"
            && exchange.delivery.is_empty()
            && self.contracts.can_skip_response_rules("mysql")
            && self
                .providers
                .bindings()
                .for_protocol("mysql")
                .response
                .is_empty()
    }

    /// The caller keeps the session state locked through preparation, exactly
    /// as for serial delivery. Workers never acquire it or commit state.
    pub async fn render_ready_response(
        &self,
        index: usize,
        observed: DateTime<Utc>,
        prefetched: Option<&mut LoadedResponse>,
        loaded: Option<&dyn MessageEncoder>,
        storage: &StorageDelivery,
    ) -> Result<(ResponsePlan, bool)> {
        let exchange = &self.core.exchanges[index];
        if self.event_session && exchange.protocol.as_str() == "mysql" {
            let encoder = match prefetched.as_deref().map(|p| &p.kind) {
                Some(stored::LoadedResponseKind::Decoded { encoder, .. }) => Some(encoder.as_ref()),
                Some(stored::LoadedResponseKind::Stable(_)) => None,
                None => Some(loaded.unwrap_or(exchange.native.response.as_ref())),
            };
            // Readback is live transaction state. Even a prefetched result
            // must check it immediately before choosing unchanged delivery.
            if let Some(encoder) = encoder
                && self.can_forward_mysql(index)
                && self.mysql_readback(index, encoder).is_empty()
                && let Some(output) = traffic_protocol_mysql::native::unchanged_output(encoder)
            {
                let identity = self.contracts.preview_identity_pairs(
                    &self.scope(index),
                    &[],
                    exchange.source.source == ReplaySource::Case,
                )?;
                return Ok((
                    ResponsePlan {
                        output,
                        comparison: Comparison::default(),
                        identity,
                        storage_receipt: storage.receipt(encoder),
                    },
                    false,
                ));
            }
            if let Some(encoder) = encoder
                && parallel(encoder)
                && let Some(batches) =
                    RowBatch::split(encoder, workers().limit * BATCHES_PER_WORKER)
            {
                return self
                    .render_mysql_rows(index, observed, encoder, storage, batches)
                    .await
                    .map(|plan| (plan, false));
            }
        }
        match prefetched {
            Some(p) => self.render_prefetched_response(index, observed, p, storage),
            None => self
                .render_response(index, observed, loaded, storage)
                .map(|plan| (plan, false)),
        }
    }

    async fn render_mysql_rows(
        &self,
        index: usize,
        observed: DateTime<Utc>,
        encoder: &dyn MessageEncoder,
        storage: &StorageDelivery,
        batches: Vec<RowBatch>,
    ) -> Result<ResponsePlan> {
        let exchange = &self.core.exchanges[index];
        let (recorded, delivered) = stored::recorded_clocks(
            self.contracts.as_ref(),
            exchange.source.case_id.as_deref(),
            exchange.source.capture.as_ref(),
            exchange.native.response_delay,
        );
        let inputs = Arc::new(Inputs {
            providers: self.providers.clone(),
            contracts: self.contracts.clone(),
            scope: self.scope(index),
            recorded,
            delivered,
            clocks: self.clocks(index, observed, true),
            rebase: exchange.delivery.clone(),
        });
        // Determine unique readback keys over all rows before partitioning.
        let mut stored: Vec<_> = (0..batches.len()).map(|_| BTreeMap::new()).collect();
        if matches!(storage, StorageDelivery::Mysql(_)) {
            for value in self.mysql_readback(index, encoder) {
                let i = batches.partition_point(|batch| batch.rows().end <= value.row);
                stored
                    .get_mut(i)
                    .context("MySQL readback row outside result set")?
                    .insert(
                        value.location,
                        StoredValue::from_write(value.writer, value.bytes),
                    );
            }
        }
        let jobs = batches.into_iter().zip(stored).map(|(batch, values)| {
            let inputs = inputs.clone();
            async move {
                let rows = batch.rows();
                let permit = workers().slots.acquire().await?;
                let result = tokio::task::spawn_blocking(move || {
                    let _permit = permit;
                    inputs.render(batch, values)
                })
                .await
                .context("MySQL row worker failed")
                .and_then(|result| result);
                Ok((rows, result))
            }
        });
        // Drain the submitted work even when a worker fails. Join order is
        // the recorded row order, independent of the order workers completed.
        let results = futures_util::future::join_all(jobs).await;
        let (edits, source, comparison) = merge_batches(results)?;
        let output = RowEdits::assemble(edits)?;
        let identity = self.contracts.preview_identity_pairs(
            &inputs.scope,
            &comparison.dependency_delivery_identity_pairs(),
            exchange.source.source == ReplaySource::Case,
        )?;
        self.contracts.observe_source_comparison(&source);
        Ok(ResponsePlan {
            output,
            comparison,
            identity,
            storage_receipt: storage.receipt(encoder),
        })
    }
}

type BatchOutcome = Result<(std::ops::Range<usize>, Result<BatchResult>)>;

fn merge_batches(results: Vec<BatchOutcome>) -> Result<(Vec<RowEdits>, Comparison, Comparison)> {
    let mut edits = Vec::with_capacity(results.len());
    let mut source = Comparison::default();
    let mut comparison = Comparison::default();
    for outcome in results {
        let (rows, result) = outcome?;
        let result = result.with_context(|| format!("preparing MySQL rows {rows:?}"))?;
        source.merge_and_validate(result.source);
        comparison.merge_and_validate(result.delivery);
        ensure!(
            source.passed() && comparison.passed(),
            "MySQL row contract conflict at rows {rows:?}: {:?} {:?}",
            source.differences,
            comparison.differences
        );
        edits.push(result.edits);
    }
    Ok((edits, source, comparison))
}

#[cfg(test)]
mod tests;
