//! Resume at a published row boundary. A live writer may already have appended
//! the next record without publishing an updated progress snapshot.
use super::{MAX_BYTES, MAX_ROW_BYTES, MAX_ROWS, Row, Summary};
use anyhow::{Context, Result, ensure};
use std::{
    collections::BTreeSet,
    fs::File,
    io::{BufRead, BufReader, Read, Seek, SeekFrom, Take},
};

pub struct Rows {
    input: BufReader<Take<File>>,
    line: Vec<u8>,
    position: u64,
    end: u64,
    left: usize,
}

impl Summary {
    /// The engine has checked the progress path against the selected attempt.
    /// Find the published journal inside it even when no final report exists.
    pub fn require_attempt(&self, progress: &std::path::Path) -> Result<()> {
        let root = progress
            .parent()
            .context("missing registered Replay attempt")?;
        let path = self
            .evidence
            .canonicalize()
            .with_context(|| format!("locate Session findings {}", self.evidence.display()))?;
        let relative = self
            .evidence
            .strip_prefix(root)
            .context("Session findings are outside the registered Replay attempt")?;
        let parent = root.parent().context("missing Replay attempts directory")?;
        let root = parent.canonicalize()?.join(root.strip_prefix(parent)?);
        ensure!(
            path.starts_with(&root) && path == root.join(relative),
            "Session findings are outside the registered Replay attempt"
        );
        Ok(())
    }

    pub fn rows(&self, position: u64) -> Result<Rows> {
        ensure!(
            self.first_sequence > 0
                && self.limited_responses <= self.count
                && self.retained > 0
                && self.retained <= self.count
                && self.retained <= MAX_ROWS
                && (1..=MAX_BYTES).contains(&self.bytes),
            "invalid Session findings publication"
        );
        ensure!(
            position <= self.bytes,
            "findings cursor exceeds the published evidence"
        );
        let mut file = File::open(&self.evidence)
            .with_context(|| format!("open Session findings {}", self.evidence.display()))?;
        let metadata = file.metadata()?;
        ensure!(
            metadata.is_file() && metadata.len() >= self.bytes,
            "incomplete Session findings at {}",
            self.evidence.display()
        );
        if position > 0 {
            file.seek(SeekFrom::Start(position - 1))?;
            let mut last = [0];
            file.read_exact(&mut last)?;
            ensure!(
                last[0] == b'\n',
                "findings cursor must follow a complete row"
            );
        }
        Ok(Rows {
            input: BufReader::new(file.take(self.bytes - position)),
            position,
            end: self.bytes,
            line: Vec::new(),
            left: self.retained,
        })
    }

    /// Dispatch each observed Source position once, even when many fields differ.
    pub fn sequences(&self) -> Result<BTreeSet<u64>> {
        let mut result = BTreeSet::new();
        let mut count = 0;
        for row in self.rows(0)? {
            let sequence = row?.sequence;
            if count == 0 {
                ensure!(
                    sequence == self.first_sequence,
                    "wrong first Session finding"
                );
            }
            result.insert(sequence);
            count += 1;
        }
        ensure!(
            count == self.retained,
            "incomplete Session findings publication"
        );
        Ok(result)
    }
}

impl Rows {
    pub fn position(&self) -> u64 {
        self.position
    }

    fn read(&mut self) -> Result<Row> {
        ensure!(self.left > 0, "Session findings exceed the published count");
        self.line.clear();
        let n = (&mut self.input)
            .take(MAX_ROW_BYTES as u64)
            .read_until(b'\n', &mut self.line)?;
        ensure!(
            self.line.ends_with(b"\n"),
            "incomplete or oversized Session finding"
        );
        let row: Row = serde_json::from_slice(&self.line)
            .with_context(|| format!("invalid Session finding at byte {}", self.position))?;
        ensure!(
            row.sequence > 0,
            "Session finding has an invalid Source sequence"
        );
        self.position += n as u64;
        self.left -= 1;
        Ok(row)
    }
}

impl Iterator for Rows {
    type Item = Result<Row>;

    fn next(&mut self) -> Option<Self::Item> {
        if self.position == self.end {
            return None;
        }
        let result = self.read();
        if result.is_err() {
            self.position = self.end;
        }
        Some(result)
    }
}
