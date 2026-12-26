//! Protocol-independent authenticated access to immutable recording evidence.
mod compact;
pub mod index;
mod model;
pub mod pages;
pub mod reader;
pub mod recording;
pub mod reference;
pub mod scoped;
pub(crate) mod segment_window;
pub mod store;
pub mod stream;
pub use model::{FileStamp, RecordLocation};
pub use pages::{PageManifest, PageWriter, Paged};
pub use reader::RecordReader;
pub use reference::{RecordRef, RecordSource};
pub use stream::RecordStream;

pub fn digest(bytes: &[u8]) -> String {
    // The full engine already links ring. Keep standalone store users free
    // of its native build while producing identical lowercase SHA-256.
    #[cfg(feature = "accelerated-sha256")]
    let value = ring::digest::digest(&ring::digest::SHA256, bytes);
    #[cfg(not(feature = "accelerated-sha256"))]
    let value = {
        use sha2::{Digest, Sha256};
        Sha256::digest(bytes)
    };
    digest_hex(value.as_ref())
}

fn digest_hex(bytes: &[u8]) -> String {
    const HEX: &[u8; 16] = b"0123456789abcdef";
    let mut result = String::with_capacity(bytes.len() * 2);
    for &byte in bytes {
        result.push(char::from(HEX[usize::from(byte >> 4)]));
        result.push(char::from(HEX[usize::from(byte & 15)]));
    }
    result
}

pub(crate) fn materialize_session_row(
    root: &std::path::Path,
    recording_id: uuid::Uuid,
    cells: &[u8],
    purpose: recording::ReadPurpose,
) -> anyhow::Result<serde_json::Value> {
    let path = root.join(crate::session::FILE);
    let reader = match purpose {
        recording::ReadPurpose::Evidence => compact::Reader::open(&path, recording_id)?,
        recording::ReadPurpose::Replay => compact::Reader::open_for_replay(&path, recording_id)?,
    };
    reader.read(cells)
}

mod sealed;
pub use sealed::SourceRecord;
