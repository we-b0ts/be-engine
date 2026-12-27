//! Merge the two independently published streams by their next observed
//! sequence. Byte positions remain valid when a running attempt appends rows.
use super::{Row, Rows, Summary};
use anyhow::{Result, ensure};

pub struct Page {
    pub rows: Vec<Row>,
    pub next: Option<[u64; 2]>,
}

struct Stream {
    index: usize,
    input: Rows,
    head: Row,
}

impl Page {
    pub fn read(
        response: Option<&Summary>,
        dependency: Option<&Summary>,
        mut positions: [u64; 2],
        limit: usize,
        selected: impl Fn(u64) -> bool,
    ) -> Result<Self> {
        ensure!(
            (1..=200).contains(&limit),
            "use a findings limit between 1 and 200"
        );
        let mut streams = Vec::with_capacity(2);
        for (index, published) in [response, dependency].into_iter().enumerate() {
            let Some(summary) = published else {
                ensure!(
                    positions[index] == 0,
                    "findings cursor points to an absent stream"
                );
                continue;
            };
            let mut input = summary.rows(positions[index])?;
            if let Some(head) = input.next().transpose()? {
                streams.push(Stream { index, input, head });
            }
        }
        let mut rows = Vec::with_capacity(limit);
        while let Some((i, _)) = streams
            .iter()
            .enumerate()
            .min_by_key(|(_, s)| s.head.sequence)
        {
            let stream = &mut streams[i];
            let include = selected(stream.head.sequence);
            if include && rows.len() == limit {
                return Ok(Self {
                    rows,
                    next: Some(positions),
                });
            }
            positions[stream.index] = stream.input.position();
            let head = match stream.input.next().transpose()? {
                Some(next) => std::mem::replace(&mut stream.head, next),
                None => streams.remove(i).head,
            };
            if include {
                rows.push(head);
            }
        }
        Ok(Self { rows, next: None })
    }
}
