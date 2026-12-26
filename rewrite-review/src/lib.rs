//! Source change analysis, source review and stage-bound quality receipts.
use traffic_engine_config::project::identity as fingerprint;
use traffic_engine_environment::repository;
pub use traffic_rewrite_model::rewrite::RewriteWorkScope;
pub mod evidence;
pub mod model;
pub mod quality;
pub mod scan;
pub mod source_diff;

pub mod final_inputs;

pub mod candidate;
