//! Process-wide short-lived buffers for native protocol I/O.
use std::{future::poll_fn, io, pin::Pin, sync::LazyLock};

use brz_ds::EphemeralBytesArena;
use tokio::io::AsyncRead;

pub use brz_ds::{EphemeralBytes, EphemeralBytesMut};

static ARENA: LazyLock<EphemeralBytesArena> =
    LazyLock::new(|| EphemeralBytesArena::new(128 * 1024 * 1024));

pub fn allocate(capacity: usize) -> EphemeralBytesMut {
    ARENA.alloc(capacity)
}

/// Read a known-size frame directly into its allocation.
pub async fn read_exact(
    reader: &mut (impl AsyncRead + Unpin + ?Sized),
    size: usize,
) -> io::Result<EphemeralBytes> {
    let mut frame = allocate(size);
    while frame.remaining() != 0 {
        let remaining = frame.remaining();
        let read =
            poll_fn(|cx| frame.poll_read_from(cx, Pin::new(&mut *reader), remaining)).await?;
        if read == 0 {
            return Err(io::Error::new(
                io::ErrorKind::UnexpectedEof,
                "truncated native frame",
            ));
        }
    }
    Ok(frame.freeze())
}
