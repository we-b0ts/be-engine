//! Typed result cells expose physical locations and retain native wire metadata.
use std::collections::BTreeMap;

use anyhow::{Result, ensure};
use bytes::Bytes;
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};
use traffic_protocol::message::{MessageEncoder, ProjectedMessage, ProtocolMessage};
use traffic_protocol::output::{BufferedOutput, OutputStream};

use crate::{message::project_value, recorded::RecordedMysqlResponse};

#[derive(Serialize, Deserialize)]
pub(super) struct ResponseMessage {
    pub response: RecordedMysqlResponse,
    pub source_status_before: Option<u16>,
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
            response,
            source_status_before,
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
        {
            return None;
        }
        let mut bytes = std::mem::size_of::<Self>()
            + response.status.capacity()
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
                        .map_or(0, |raw| raw.encoding.capacity() + raw.data.capacity());
                match &cell.value {
                    Some(Value::String(value)) => bytes += value.capacity(),
                    Some(Value::Array(_) | Value::Object(_)) => return None,
                    _ => (),
                }
            }
        }
        Some(bytes)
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
            Selector::Value => self.project()?.values.into_keys().collect(),
            Selector::Cell { row, column } => {
                ensure!(
                    self.response
                        .rows
                        .get(row)
                        .is_some_and(|values| column < values.len()),
                    "MySQL cell selector is out of range"
                );
                vec![location(row, column)]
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
                .flat_map(|(index, _)| {
                    (0..self.response.rows.len()).map(move |row| location(row, index))
                })
                .collect(),
        })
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

    fn replay_equivalent_stalled_read_result(&self, other: &dyn MessageEncoder) -> bool {
        (self.replay_is_concurrent_read_result() || self.opens_read_transaction())
            && self.same_read_result(other)
    }

    fn encode(&self, values: &BTreeMap<String, Bytes>) -> Result<Bytes> {
        let projection = self.project()?;
        ensure!(
            projection.values.keys().eq(values.keys()),
            "MySQL response value inventory changed"
        );
        let mut response = self.response.clone();
        for (row_index, row) in response.rows.iter_mut().enumerate() {
            for (column_index, value) in row.iter_mut().enumerate() {
                let path = location(row_index, column_index);
                let bytes = &values[&path];
                if bytes != &projection.values[&path].bytes {
                    if value.raw.is_some() {
                        value.raw = crate::values::mysql_bytes_or_utf8(bytes, true).raw;
                        value.value = None;
                    } else if matches!(value.kind.as_str(), "string" | "json")
                        && value.value.as_ref().is_some_and(Value::is_string)
                    {
                        value.value = Some(Value::String(std::str::from_utf8(bytes)?.to_owned()));
                    } else {
                        let logical: Value = serde_json::from_slice(bytes)?;
                        let source = value.value.as_ref().unwrap_or(&Value::Null);
                        ensure!(
                            std::mem::discriminant(source) == std::mem::discriminant(&logical),
                            "MySQL cell native type changed"
                        );
                        value.value = Some(logical);
                    }
                }
            }
        }
        Ok(serde_json::to_vec(&Self {
            response,
            source_status_before: self.source_status_before,
        })?
        .into())
    }
}

pub(super) fn location(row: usize, column: usize) -> String {
    format!("/rows/{row}/{column}")
}
