//! Typed result cells expose physical locations and retain native wire metadata.
use std::{collections::BTreeMap, sync::Arc};

use anyhow::{Context, Result, ensure};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_protocol::message::{
    MessageEncoder, ProjectedMessage, ProtocolMessage, json_heap_bytes,
};
use traffic_protocol::output::{
    BufferedOutput, OutputBoundary, OutputChunk, OutputStream, SingleOutput,
};

mod batches;
pub use batches::{RowBatch, RowEdits};

use crate::{message::project_value, recorded::RecordedMysqlResponse};

#[derive(Clone, Serialize, Deserialize)]
pub(super) struct ResponseMessage {
    pub response: Arc<RecordedMysqlResponse>,
    pub source_status_before: Option<u16>,
}

/// Keep the decoded result set shared until the connection encodes it with
/// the negotiated row encoding, packet sequence and transaction status.
pub fn unchanged_output(encoder: &dyn MessageEncoder) -> Option<Box<dyn OutputStream>> {
    let message = encoder.as_any()?.downcast_ref::<ResponseMessage>()?;
    Some(Box::new(NativeOutput {
        message: Some(message.clone()),
        changes: Vec::new(),
    }))
}

impl ResponseMessage {
    pub(super) fn into_output(
        self,
        status: u16,
        encoding: crate::model::ResultRowEncoding,
    ) -> Result<Box<dyn OutputStream>> {
        let mut output = crate::output::response(&self.response, encoding, status);
        let parts = output.part_count();
        let mut chunks = Vec::new();
        while let Some(chunk) = output.next()? {
            chunks.push(chunk);
        }
        Ok(Box::new(BufferedOutput::new(parts, chunks)))
    }

    pub(super) fn read_output(output: &mut dyn OutputStream) -> Result<Self> {
        if let Some(native) = output
            .native_payload()
            .and_then(|payload| payload.downcast_mut::<NativeOutput>())
        {
            return native.take()?.context("MySQL response envelope is absent");
        }
        let chunk = output
            .next()?
            .context("MySQL response envelope is absent")?;
        ensure!(
            output.part_count() == 0
                && chunk.boundary == OutputBoundary::End
                && chunk.complete
                && output.next()?.is_none(),
            "MySQL response envelope has unexpected output boundaries"
        );
        Ok(serde_json::from_slice(&chunk.bytes)?)
    }

    pub(super) fn new(
        response: RecordedMysqlResponse,
        source_status_before: Option<u16>,
    ) -> Result<Self> {
        ensure!(
            matches!(response.status.as_str(), "ok" | "error" | "resultset"),
            "unsupported MySQL response status {}",
            response.status
        );
        ensure!(
            !response.rows_truncated
                && response.valid_row_widths()
                && response.wire_prefix.is_empty(),
            "MySQL response requires complete semantic rows"
        );
        ensure!(
            response.status != "resultset" || !response.columns.is_empty(),
            "MySQL resultset has no column metadata"
        );
        for value in response.rows.iter().flatten() {
            ensure!(
                value.raw.as_ref().is_none_or(|raw| !raw.truncated),
                "truncated MySQL cell"
            );
        }
        Ok(Self {
            response: Arc::new(response),
            source_status_before,
        })
    }

    fn locate_rows(&self, selector: &Value, rows: std::ops::Range<usize>) -> Result<Vec<String>> {
        #[derive(Deserialize)]
        #[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
        enum Selector {
            Value,
            Cell {
                row: usize,
                column: usize,
            },
            Field {
                database: Option<String>,
                table: Option<String>,
                column: String,
            },
        }
        Ok(match serde_json::from_value(selector.clone())? {
            Selector::Value => self.project_rows(rows)?.values.into_keys().collect(),
            Selector::Cell { row, column } => {
                ensure!(
                    self.response
                        .rows
                        .get(row)
                        .is_some_and(|values| column < values.len()),
                    "MySQL cell selector is out of range"
                );
                rows.contains(&row)
                    .then(|| location(row, column))
                    .into_iter()
                    .collect()
            }
            Selector::Field {
                database,
                table,
                column,
            } => self
                .response
                .columns
                .iter()
                .enumerate()
                .filter(|(_, field)| {
                    field.column.as_ref().unwrap_or(&field.name) == &column
                        && database
                            .as_ref()
                            .is_none_or(|database| field.database.as_ref() == Some(database))
                        && table
                            .as_ref()
                            .is_none_or(|table| field.table.as_ref() == Some(table))
                })
                .flat_map(|(index, _)| rows.clone().map(move |row| location(row, index)))
                .collect(),
        })
    }

    fn project_rows(&self, rows: std::ops::Range<usize>) -> Result<ProjectedMessage> {
        let mut values = BTreeMap::new();
        for row_index in rows {
            let row = &self.response.rows[row_index];
            for (column_index, value) in row.iter().enumerate() {
                values.insert(location(row_index, column_index), project_value(value)?);
            }
        }
        Ok(ProjectedMessage {
            // Positional identities still use the same ordered column definitions.
            structure: json!({"columns":self.response.columns}),
            values,
        })
    }

    fn prepare_output(
        &self,
        source: &ProjectedMessage,
        values: &BTreeMap<String, Bytes>,
    ) -> Result<NativeOutput> {
        ensure!(
            source.values.len() == values.len(),
            "MySQL response value inventory changed"
        );
        let mut changes = Vec::new();
        for ((source_path, original), (output_path, bytes)) in source.values.iter().zip(values) {
            ensure!(
                source_path == output_path,
                "MySQL response value inventory changed"
            );
            if original.bytes != *bytes {
                changes.push((source_path.clone(), bytes.clone()));
            }
        }
        Ok(NativeOutput {
            message: Some(self.clone()),
            changes,
        })
    }

    fn successful_read_result(&self) -> bool {
        self.response.status == "resultset"
            && self.response.error_code.is_none()
            && self.response.error_message.is_none()
            && self.response.affected_rows.is_none()
            && self.response.last_insert_id.is_none()
    }

    fn opens_read_transaction(&self) -> bool {
        const IN_TRANS: u16 = 0x0001;
        let mode = |status: u16| status & !crate::types::SERVER_QUERY_INDEX_FLAGS;
        self.successful_read_result()
            && self.source_status_before.map(mode) == Some(0)
            && self.response.server_status.map(mode) == Some(IN_TRANS)
    }

    fn same_read_result(&self, other: &dyn MessageEncoder) -> bool {
        other
            .as_any()
            .and_then(|other| other.downcast_ref::<Self>())
            .is_some_and(|other| {
                self.source_status_before == other.source_status_before
                    && self.response == other.response
            })
    }

    fn retained_bytes(&self) -> usize {
        let response = &self.response;
        let mut bytes = std::mem::size_of::<Self>()
            + std::mem::size_of::<RecordedMysqlResponse>()
            + response.status.capacity()
            + response.error_message.as_ref().map_or(0, String::capacity)
            + response.columns.capacity() * std::mem::size_of::<crate::model::MysqlColumn>()
            + response.rows.capacity() * std::mem::size_of::<Vec<crate::model::MysqlValue>>();
        for column in &response.columns {
            bytes += column.name.capacity()
                + column.family.capacity()
                + column.sql_type.capacity()
                + [
                    &column.database,
                    &column.table,
                    &column.table_alias,
                    &column.column,
                ]
                .into_iter()
                .flatten()
                .map(String::capacity)
                .sum::<usize>();
        }
        for row in &response.rows {
            bytes += row.capacity() * std::mem::size_of::<crate::model::MysqlValue>();
            for cell in row {
                bytes += cell.kind.capacity()
                    + cell
                        .raw
                        .as_ref()
                        .map_or(0, |raw| raw.encoding.capacity() + raw.data.capacity())
                    + cell.value.as_ref().map_or(0, |value| match value {
                        Value::String(text) => text.capacity(),
                        _ => json_heap_bytes(value),
                    });
            }
        }
        bytes
    }
}

impl ProtocolMessage for ResponseMessage {
    fn position_kind(&self) -> &'static str {
        "mysql.response"
    }

    fn position_context(&self, projected: &ProjectedMessage) -> Result<String> {
        traffic_contract::fingerprint::digest(
            "mysql-result-columns/v1",
            &projected.structure["columns"],
        )
    }

    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn replay_read_witness_bytes(&self) -> Option<usize> {
        let response = &self.response;
        if !(self.replay_is_concurrent_read_result() || self.opens_read_transaction())
            || response.columns.len() > 128
            || response.rows.len().saturating_mul(response.columns.len()) > 256
            || response
                .rows
                .iter()
                .flatten()
                .any(|cell| matches!(&cell.value, Some(Value::Array(_) | Value::Object(_))))
        {
            return None;
        }
        Some(self.retained_bytes())
    }

    fn project(&self) -> Result<ProjectedMessage> {
        let mut values = BTreeMap::new();
        let rows = self
            .response
            .rows
            .iter()
            .enumerate()
            .map(|(row_index, row)| {
                row.iter()
                    .enumerate()
                    .map(|(column_index, value)| {
                        let path = location(row_index, column_index);
                        values.insert(path.clone(), project_value(value)?);
                        Ok(json!({"kind":value.kind,"location":path}))
                    })
                    .collect::<Result<Vec<_>>>()
            })
            .collect::<Result<Vec<_>>>()?;
        Ok(ProjectedMessage {
            structure: json!({"status":self.response.status,"columns":self.response.columns,
                "rows":rows,"affected_rows":self.response.affected_rows,
                "last_insert_id":self.response.last_insert_id,"error_code":self.response.error_code,
                "error_message":self.response.error_message}),
            values,
        })
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        self.locate_rows(selector, 0..self.response.rows.len())
    }

    fn evidence(&self, selector: &Value) -> Result<Value> {
        let projection = self.project()?;
        let values = self
            .locate(selector)?
            .into_iter()
            .map(|location| {
                let capture = traffic_model::capture::capture_body(
                    &projection.values[&location].bytes,
                    usize::MAX,
                );
                json!({"location":location,"capture":capture})
            })
            .collect::<Vec<_>>();
        Ok(json!({"values":values}))
    }
}

impl MessageEncoder for ResponseMessage {
    fn project_delivery(&self) -> Result<ProjectedMessage> {
        self.project_rows(0..self.response.rows.len())
    }

    fn prefetch_retained_bytes(&self) -> Option<usize> {
        Some(self.retained_bytes())
    }

    fn replay_is_concurrent_read_result(&self) -> bool {
        // ResponseMessage::new accepted the complete rows and column definitions.
        // A result may change per-query index diagnostics. It must end in the
        // original transaction mode with a single terminal EOF and no extra state.
        const TRANSACTION_FLAGS: u16 = 0x0001 | crate::types::SERVER_STATUS_AUTOCOMMIT | 0x2000;
        let plain_status = self
            .source_status_before
            .zip(self.response.server_status)
            .is_some_and(|(before, after)| {
                (before | after) & !(TRANSACTION_FLAGS | crate::types::SERVER_QUERY_INDEX_FLAGS)
                    == 0
                    && (before ^ after) & TRANSACTION_FLAGS == 0
            });
        self.successful_read_result() && plain_status
    }

    fn replay_equivalent_read_result(&self, other: &dyn MessageEncoder) -> bool {
        self.replay_is_concurrent_read_result() && self.same_read_result(other)
    }

    fn encode(&self, values: &BTreeMap<String, Bytes>) -> Result<Bytes> {
        let mut output = self.prepare_output(&self.project_delivery()?, values)?;
        let message = output
            .take()?
            .context("MySQL response envelope is absent")?;
        Ok(serde_json::to_vec(&message)?.into())
    }

    fn output_projected(
        &self,
        source: &ProjectedMessage,
        values: &BTreeMap<String, Bytes>,
    ) -> Result<Box<dyn OutputStream>> {
        Ok(Box::new(self.prepare_output(source, values)?))
    }
}

struct NativeOutput {
    message: Option<ResponseMessage>,
    changes: Vec<(String, Bytes)>,
}

impl NativeOutput {
    fn take(&mut self) -> Result<Option<ResponseMessage>> {
        let Some(mut message) = self.message.take() else {
            return Ok(None);
        };
        if self.changes.is_empty() {
            return Ok(Some(message));
        }
        let response = Arc::make_mut(&mut message.response);
        for (path, bytes) in self.changes.drain(..) {
            let (row, column) = path
                .strip_prefix("/rows/")
                .and_then(|path| path.split_once('/'))
                .context("invalid MySQL response cell location")?;
            let (row, column) = (row.parse::<usize>()?, column.parse::<usize>()?);
            let cell = response
                .rows
                .get_mut(row)
                .and_then(|row| row.get_mut(column))
                .context("MySQL response cell location is out of range")?;
            if cell.raw.is_some() {
                cell.raw = crate::values::mysql_bytes_or_utf8(&bytes, true).raw;
                cell.value = None;
            } else if matches!(cell.kind.as_str(), "string" | "json")
                && cell.value.as_ref().is_some_and(Value::is_string)
            {
                cell.value = Some(Value::String(std::str::from_utf8(&bytes)?.to_owned()));
            } else {
                let logical: Value = serde_json::from_slice(&bytes)?;
                let source = cell.value.as_ref().unwrap_or(&Value::Null);
                ensure!(
                    std::mem::discriminant(source) == std::mem::discriminant(&logical),
                    "MySQL cell native type changed"
                );
                cell.value = Some(logical);
            }
        }
        Ok(Some(message))
    }
}

impl OutputStream for NativeOutput {
    fn part_count(&self) -> usize {
        0
    }

    fn next(&mut self) -> Result<Option<OutputChunk>> {
        let Some(message) = self.take()? else {
            return Ok(None);
        };
        SingleOutput::new(serde_json::to_vec(&message)?.into()).next()
    }

    fn native_payload(&mut self) -> Option<&mut dyn std::any::Any> {
        Some(self)
    }
}

pub(super) fn location(row: usize, column: usize) -> String {
    format!("/rows/{row}/{column}")
}
