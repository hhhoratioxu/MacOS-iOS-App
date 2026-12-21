mod clash;
mod common;
mod loon;
mod quantumult;
mod singbox;
mod surge;

use crate::document::Document;
use crate::error::ConfigError;
use crate::validate::{validate, ValidationReport};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportSource {
    Surge,
    QuantumultX,
    Loon,
    Clash,
    SingBox,
}

impl ImportSource {
    pub fn parse(name: &str) -> Option<Self> {
        match name.trim().to_ascii_lowercase().as_str() {
            "surge" => Some(Self::Surge),
            "quantumult-x" | "quantumultx" | "qx" => Some(Self::QuantumultX),
            "loon" => Some(Self::Loon),
            "clash" | "clash-meta" | "mihomo" => Some(Self::Clash),
            "sing-box" | "singbox" => Some(Self::SingBox),
            _ => None,
        }
    }

    pub fn as_str(self) -> &'static str {
        match self {
            Self::Surge => "surge",
            Self::QuantumultX => "quantumult-x",
            Self::Loon => "loon",
            Self::Clash => "clash",
            Self::SingBox => "sing-box",
        }
    }
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize)]
pub struct CompatNote {
    pub path: String,
    pub detail: String,
}

#[derive(Debug, Clone, PartialEq, Eq, Serialize, Deserialize, Default)]
pub struct CompatReport {
    pub source: String,
    pub converted: Vec<CompatNote>,
    pub unconverted: Vec<CompatNote>,
    pub warnings: Vec<CompatNote>,
}

impl CompatReport {
    pub fn new(source: ImportSource) -> Self {
        Self {
            source: source.as_str().to_string(),
            ..Self::default()
        }
    }

    pub fn converted(&mut self, path: impl Into<String>, detail: impl Into<String>) {
        self.converted.push(CompatNote {
            path: path.into(),
            detail: detail.into(),
        });
    }

    pub fn unconverted(&mut self, path: impl Into<String>, detail: impl Into<String>) {
        self.unconverted.push(CompatNote {
            path: path.into(),
            detail: detail.into(),
        });
    }

    pub fn warn(&mut self, path: impl Into<String>, detail: impl Into<String>) {
        self.warnings.push(CompatNote {
            path: path.into(),
            detail: detail.into(),
        });
    }
}

#[derive(Debug, Clone)]
pub struct ImportOutcome {
    pub document: Document,
    pub report: CompatReport,
    pub validation: ValidationReport,
}

pub fn import_text(source: ImportSource, text: &str) -> Result<ImportOutcome, ConfigError> {
    let (document, report) = match source {
        ImportSource::Surge => surge::import(text)?,
        ImportSource::QuantumultX => quantumult::import(text)?,
        ImportSource::Loon => loon::import(text)?,
        ImportSource::Clash => clash::import(text)?,
        ImportSource::SingBox => singbox::import(text)?,
    };
    let validation = validate(&document);
    Ok(ImportOutcome {
        document,
        report,
        validation,
    })
}
