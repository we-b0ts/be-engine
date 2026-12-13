//! Independent views of a single result set. Locations always use original row
//! numbers. Only the complete, ordered set of edits can become a wire response.
use super::*;
use std::ops::Range;

pub struct RowBatch {
    message: ResponseMessage,
    rows: Range<usize>,
}

pub struct RowEdits {
    rows: Range<usize>,
    output: NativeOutput,
}

impl RowBatch {
    pub fn has_multiple_rows(encoder: &dyn MessageEncoder) -> bool {
        encoder
            .as_any()
            .and_then(|v| v.downcast_ref::<ResponseMessage>())
            .is_some_and(|message| message.response.rows.len() > 1)
    }

    pub fn split(encoder: &dyn MessageEncoder, limit: usize) -> Option<Vec<Self>> {
        let message = encoder.as_any()?.downcast_ref::<ResponseMessage>()?;
        let len = message.response.rows.len();
        let count = len.min(limit);
        if count < 2 {
            return None;
        }
        Some(
            (0..count)
                .map(|i| Self {
                    message: message.clone(),
                    rows: (len * i / count)..(len * (i + 1) / count),
                })
                .collect(),
        )
    }

    pub(in crate::native) fn source_rows(
        source: &dyn ProtocolMessage,
    ) -> Option<(&RecordedMysqlResponse, Range<usize>)> {
        let native = source.as_any()?;
        if let Some(message) = native.downcast_ref::<ResponseMessage>() {
            return Some((&message.response, 0..message.response.rows.len()));
        }
        let batch = native.downcast_ref::<Self>()?;
        Some((&batch.message.response, batch.rows.clone()))
    }

    pub fn rows(&self) -> Range<usize> {
        self.rows.clone()
    }

    pub fn edits(
        self,
        source: &ProjectedMessage,
        values: &BTreeMap<String, Bytes>,
    ) -> Result<RowEdits> {
        Ok(RowEdits {
            rows: self.rows,
            output: self.message.prepare_output(source, values)?,
        })
    }
}

impl RowEdits {
    pub fn assemble(batches: Vec<Self>) -> Result<Box<dyn OutputStream>> {
        let mut batches = batches.into_iter();
        let mut merged = batches.next().context("missing MySQL row batches")?;
        let source = &merged
            .output
            .message
            .as_ref()
            .context("missing MySQL response")?
            .response;
        ensure!(merged.rows.start == 0, "missing initial MySQL rows");
        for batch in batches {
            ensure!(
                merged.rows.end == batch.rows.start
                    && batch
                        .output
                        .message
                        .as_ref()
                        .is_some_and(|next| Arc::ptr_eq(source, &next.response)),
                "inconsistent MySQL row batches"
            );
            merged.rows.end = batch.rows.end;
            merged.output.changes.extend(batch.output.changes);
        }
        ensure!(
            merged.rows.end == source.rows.len(),
            "incomplete MySQL row batches"
        );
        Ok(Box::new(merged.output))
    }
}

impl ProtocolMessage for RowBatch {
    fn as_any(&self) -> Option<&dyn std::any::Any> {
        Some(self)
    }

    fn position_kind(&self) -> &'static str {
        self.message.position_kind()
    }

    fn position_context(&self, projected: &ProjectedMessage) -> Result<String> {
        self.message.position_context(projected)
    }

    fn project(&self) -> Result<ProjectedMessage> {
        self.message.project_rows(self.rows.clone())
    }

    fn locate(&self, selector: &Value) -> Result<Vec<String>> {
        self.message.locate_rows(selector, self.rows.clone())
    }

    fn evidence(&self, selector: &Value) -> Result<Value> {
        self.message.evidence(selector)
    }
}

impl MessageEncoder for RowBatch {
    fn encode(&self, values: &BTreeMap<String, Bytes>) -> Result<Bytes> {
        let message = self
            .message
            .prepare_output(&self.project()?, values)?
            .take()?
            .context("missing MySQL response")?;
        Ok(serde_json::to_vec(&message)?.into())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn response(count: usize) -> ResponseMessage {
        let rows = (0..count)
            .map(|i| json!([{"kind":"integer","value":i}]))
            .collect::<Vec<_>>();
        ResponseMessage::new(serde_json::from_value(json!({
            "status":"resultset",
            "columns":[{"name":"id","table":"notes","column":"id","family":"integer","sql_type":"INT"}],
            "rows":rows,
        })).unwrap(),None).unwrap()
    }

    fn edits(batch: RowBatch) -> Result<RowEdits> {
        let projection = batch.project_delivery()?;
        let values = batch
            .rows()
            .map(|i| (location(i, 0), Bytes::from((100 + i).to_string())))
            .collect();
        batch.edits(&projection, &values)
    }

    #[test]
    fn ranges_preserve_absolute_cells_and_one_result_envelope() -> Result<()> {
        assert!(RowBatch::split(&response(0), 8).is_none());
        assert!(RowBatch::split(&response(1), 8).is_none());
        let source = response(13);
        assert!(RowBatch::split(&source, 1).is_none());
        let batches = RowBatch::split(&source, 3).unwrap();
        let cell = json!({"kind":"cell","row":11,"column":0});
        assert!(batches[0].locate(&cell)?.is_empty());
        assert_eq!(batches[2].locate(&cell)?, ["/rows/11/0"]);
        assert!(
            batches[0]
                .locate(&json!({"kind":"cell","row":13,"column":0}))
                .is_err()
        );
        let field = json!({"kind":"field","table":"notes","column":"id"});
        let mut paths = Vec::new();
        for batch in &batches {
            paths.extend(batch.locate(&field)?);
        }
        assert_eq!(paths, source.locate(&field)?);
        let mut output =
            RowEdits::assemble(batches.into_iter().map(edits).collect::<Result<_>>()?)?;
        let combined = ResponseMessage::read_output(output.as_mut())?;
        for (i, row) in combined.response.rows.iter().enumerate() {
            assert_eq!(row[0].value, Some(json!(i + 100)));
        }
        assert_eq!(combined.response.rows.len(), 13);
        assert_eq!(source.response.rows[0][0].value, Some(json!(0)));
        Ok(())
    }

    #[test]
    fn reject_missing_reordered_or_unrelated_batches() -> Result<()> {
        let source = response(4);
        let make = |message: &ResponseMessage| {
            RowBatch::split(message, 2)
                .unwrap()
                .into_iter()
                .map(edits)
                .collect::<Result<Vec<_>>>()
        };
        let mut reversed = make(&source)?;
        reversed.reverse();
        assert!(RowEdits::assemble(reversed).is_err());
        let mut partial = make(&source)?;
        partial.pop();
        assert!(RowEdits::assemble(make(&source)?).is_ok());
        partial.push(make(&response(4))?.pop().unwrap());
        assert!(RowEdits::assemble(partial).is_err());
        assert!(RowEdits::assemble(vec![make(&source)?.remove(0)]).is_err());
        Ok(())
    }
}
