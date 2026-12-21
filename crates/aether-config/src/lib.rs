//! AetherRoute native configuration: parse, validate, and import.

mod document;
mod error;
mod import;
mod validate;

pub use document::*;
pub use error::{ConfigError, Issue, Severity};
pub use import::{import_text, CompatNote, CompatReport, ImportOutcome, ImportSource};
pub use validate::{validate, ValidationReport};

/// Parse a native AetherRoute YAML document and validate it.
pub fn load_yaml(text: &str) -> Result<(Document, ValidationReport), ConfigError> {
    let document: Document = serde_yaml::from_str(text).map_err(|err| ConfigError::Parse {
        message: err.to_string(),
    })?;
    let report = validate(&document);
    if report.has_errors() {
        return Err(ConfigError::Invalid { report });
    }
    Ok((document, report))
}

/// Serialize a document back to native YAML.
pub fn to_yaml(document: &Document) -> Result<String, ConfigError> {
    serde_yaml::to_string(document).map_err(|err| ConfigError::Parse {
        message: err.to_string(),
    })
}
