//! Source metadata and independent response validation.
pub mod assertion;
mod close_timing;
pub use close_timing::project as close_timing;
pub use traffic_engine_evidence::primary_input::{
    ApiIdentity, PrimaryMetadata, PrimaryProtocol, contract,
};
pub mod recording;
