//! Shared by live capture gateways and the Replay transport.
pub mod detection;
pub mod egress_counter;
pub mod tls;
pub use tls::MitmCa;
