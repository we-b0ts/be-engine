//! Locate Source sequences in an immutable, strictly ordered TSV. Only local
//! diagnostic readers use this lookup. Replay and authenticated reads still
//! traverse and validate the whole prefix.

use std::io::{BufRead, BufReader, Read, Seek, SeekFrom};

use anyhow::{Context, Result, ensure};

// Binary search by byte offset until the remaining prefix fits in one read.
// Rows are variable length, and Source sequences need not be consecutive.
const LINEAR_BYTES: u64 = 8192;

/// Advance from a row boundary to the first row with sequence >= requested,
/// or to EOF. The returned sequence, if present, is still unread.
pub(super) fn advance_to<R: Read + Seek>(
    input: &mut BufReader<R>,
    length: u64,
    requested: u64,
) -> Result<Option<u64>> {
    let mut low = input.stream_position()?;
    let mut high = length;
    let mut cell = Vec::with_capacity(21);
    while high.saturating_sub(low) > LINEAR_BYTES {
        let middle = low + (high - low) / 2;
        // Skip a partial row without allocating its body. A probe starting
        // exactly at a row must include that row in the comparison.
        input.seek(SeekFrom::Start(middle - 1))?;
        let skipped = input.by_ref().take(high - middle + 1).skip_until(b'\n')?;
        let probe = middle - 1 + skipped as u64;
        if probe >= high {
            high = middle;
            continue;
        }
        let sequence = read_sequence(input, &mut cell)?;
        if sequence < requested {
            low = probe;
        } else if sequence == requested {
            input.seek(SeekFrom::Start(probe))?;
            return Ok(Some(sequence));
        } else {
            high = middle;
        }
    }

    // low is always a known row start on or before the first candidate.
    // high can bisect that row, so finish by sequence, not by byte position.
    input.seek(SeekFrom::Start(low))?;
    while low < length {
        let sequence = read_sequence(input, &mut cell)?;
        if sequence >= requested {
            input.seek_relative(-(cell.len() as i64))?;
            return Ok(Some(sequence));
        }
        low += cell.len() as u64 + input.skip_until(b'\n')? as u64;
    }
    Ok(None)
}

fn read_sequence(input: &mut impl BufRead, cell: &mut Vec<u8>) -> Result<u64> {
    cell.clear();
    input.take(21).read_until(b'\t', cell)?;
    let digits = cell
        .strip_suffix(b"\t")
        .context("missing Source sequence")?;
    let sequence = std::str::from_utf8(digits)?
        .parse()
        .context("invalid Source sequence")?;
    ensure!(sequence > 0, "invalid Source sequence");
    Ok(sequence)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io::{Cursor, Write};

    #[test]
    fn seeks_across_gaps_long_rows_and_unaligned_buffers_without_rewinding() -> Result<()> {
        let mut data = Vec::new();
        let mut rows = Vec::new();
        for seq in (1..5000u64).step_by(3).chain([u64::MAX]) {
            let count = if seq == 1000 {
                100_000
            } else {
                (seq % 83) as usize
            };
            rows.push((seq, data.len() as u64));
            writeln!(data, "{seq}\t0\t{}", "x".repeat(count))?;
        }
        let length = data.len() as u64;
        let mut reader = BufReader::with_capacity(127, Cursor::new(data));
        for index in [0, 333, 700, rows.len() - 1] {
            let start = rows[index].1;
            for requested in (0..5030).step_by(11).chain([999, 1000, 1001, u64::MAX]) {
                let expected = &rows[index..];
                let (seq, offset) = expected[expected.partition_point(|(seq, _)| *seq < requested)];
                reader.seek(SeekFrom::Start(start))?;
                assert_eq!(advance_to(&mut reader, length, requested)?, Some(seq));
                assert_eq!(reader.stream_position()?, offset);
                assert_eq!(read_sequence(&mut reader, &mut Vec::new())?, seq);
            }
        }
        Ok(())
    }

    #[test]
    fn missing_positions_stop_at_eof_and_bad_prefixes_fail() -> Result<()> {
        for data in [b"".as_slice(), b"1\t0\tstart\n", b"1\t0\tstart"] {
            let mut reader = BufReader::new(Cursor::new(data));
            assert_eq!(advance_to(&mut reader, data.len() as u64, 2)?, None);
            assert!(reader.fill_buf()?.is_empty());
        }
        for data in [
            b"0\t".as_slice(),
            b"no tab",
            b"18446744073709551616\t",
            b"1\n2\t",
        ] {
            let mut reader = BufReader::new(Cursor::new(data));
            assert!(advance_to(&mut reader, data.len() as u64, 1).is_err());
        }
        Ok(())
    }
}
