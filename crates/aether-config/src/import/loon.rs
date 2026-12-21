use super::surge;
use crate::document::Document;
use crate::error::ConfigError;
use crate::import::{CompatReport, ImportSource};

/// Loon profiles share a section-and-rule layout with Surge for the Phase 1 subset.
/// The importer still labels the source as Loon and records Loon-only sections.
pub fn import(text: &str) -> Result<(Document, CompatReport), ConfigError> {
    let (document, mut report) = surge::import(text)?;
    report.source = ImportSource::Loon.as_str().to_string();
    for (idx, raw) in text.lines().enumerate() {
        let line = raw.trim();
        if line.starts_with('[') && line.ends_with(']') {
            let section = line[1..line.len() - 1].trim().to_ascii_lowercase();
            if matches!(
                section.as_str(),
                "remote rule" | "remote proxy" | "rewrite" | "mitm" | "script" | "plugin"
            ) {
                report.unconverted(
                    format!("[{section}]:{}", idx + 1),
                    "Loon section is outside Phase 1 import",
                );
            }
        }
    }
    report.warn(
        "source",
        "Loon import reuses the public Surge-like rule and proxy line grammar; Loon-only sections are listed as unconverted",
    );
    Ok((document, report))
}
