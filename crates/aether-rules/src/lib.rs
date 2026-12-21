//! First-match rule router with a full explanation trace.

mod dataset;
mod engine;
mod query;

pub use dataset::Datasets;
pub use engine::{compile, CompiledRouter, Decision, MatchOutcome, TraceStep};
pub use query::{FlowQuery, PlatformContext, Transport};

use aether_config::Document;
use thiserror::Error;

#[derive(Debug, Error)]
pub enum RuleError {
    #[error("cannot compile rules: {0}")]
    Compile(String),
}

pub fn router_from_document(document: &Document) -> Result<CompiledRouter, RuleError> {
    let datasets = Datasets::load(document)?;
    compile(document, datasets)
}
