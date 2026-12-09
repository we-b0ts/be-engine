//! Read native MySQL messages through their physical packet boundaries.
use anyhow::{Result, ensure};
use tokio::io::AsyncReadExt;
use traffic_protocol::{connection::ConnectionIo, io::frame_arena};

use crate::continuation::MAX_PACKET_PAYLOAD_LEN;

pub(super) struct Packet {
    pub(super) sequence_id: u8,
    payload: Payload,
}

enum Payload {
    Single(frame_arena::EphemeralBytes),
    Continued(Vec<u8>),
}

impl Packet {
    pub(super) fn payload(&self) -> &[u8] {
        match &self.payload {
            Payload::Single(bytes) => bytes.as_slice(),
            Payload::Continued(bytes) => bytes,
        }
    }
}

pub(super) async fn read(io: &mut dyn ConnectionIo, limit: usize) -> Result<Option<Packet>> {
    let mut header = [0; 4];
    if io.read(&mut header[..1]).await? == 0 {
        return Ok(None);
    }
    io.read_exact(&mut header[1..]).await?;
    let sequence_id = header[3];
    let size = payload_size(header);
    ensure!(size <= limit, "MySQL request exceeds frame limit");
    let payload = if size == MAX_PACKET_PAYLOAD_LEN {
        Payload::Continued(read_continuation(io, header, limit).await?)
    } else {
        let bytes = frame_arena::read_exact(io, size).await?;
        if size != 0 && bytes.is_heap_allocated() {
            tracing::debug!(
                payload_bytes = size,
                "MySQL request arena used heap fallback"
            );
        }
        Payload::Single(bytes)
    };
    Ok(Some(Packet {
        sequence_id,
        payload,
    }))
}

fn payload_size(header: [u8; 4]) -> usize {
    usize::from(header[0]) | (usize::from(header[1]) << 8) | (usize::from(header[2]) << 16)
}

async fn read_continuation(
    io: &mut dyn ConnectionIo,
    mut header: [u8; 4],
    limit: usize,
) -> Result<Vec<u8>> {
    let mut payload = Vec::new();
    let mut sequence = header[3];
    loop {
        let size = payload_size(header);
        ensure!(
            header[3] == sequence,
            "MySQL continuation sequence mismatch"
        );
        ensure!(
            size <= limit.saturating_sub(payload.len()),
            "MySQL request exceeds frame limit"
        );
        let offset = payload.len();
        payload.resize(offset + size, 0);
        io.read_exact(&mut payload[offset..]).await?;
        if size < MAX_PACKET_PAYLOAD_LEN {
            return Ok(payload);
        }
        sequence = sequence.wrapping_add(1);
        io.read_exact(&mut header).await?;
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::io;

    #[tokio::test]
    async fn reads_only_the_declared_payload_and_rejects_truncation() -> Result<()> {
        let mut stream = io::Cursor::new(vec![1, 0, 0, 0, 3, 2, 0, 0, 1, 4]);
        let packet = read(&mut stream, 16).await?.expect("first packet");
        assert!(matches!(&packet.payload, Payload::Single(bytes) if !bytes.is_heap_allocated()));
        assert_eq!(packet.sequence_id, 0);
        assert_eq!(packet.payload(), [3]);
        let error = read(&mut stream, 16).await.err().expect("truncated packet");
        assert_eq!(
            error.downcast_ref::<io::Error>().map(io::Error::kind),
            Some(io::ErrorKind::UnexpectedEof),
        );
        Ok(())
    }
}
