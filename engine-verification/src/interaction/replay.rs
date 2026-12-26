//! Native HTTP input execution bound to framework-owned timing and observation ports.
pub use traffic_protocol_http::interaction::input::*;
#[cfg(test)]
pub use traffic_protocol_http_client::execute;
