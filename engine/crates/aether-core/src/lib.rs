pub mod config;
pub mod error;
pub mod inbound;
pub mod outbound;
pub mod redact;
pub mod rules;
pub mod runtime;
pub mod session;
pub mod target;

pub use config::{import_config, AppConfig, ImportReport};
pub use error::{EngineError, Result};
pub use runtime::{EngineHandle, EngineStatus};
pub use rules::{unsupported_platform_rules, RuleEngine, RuleHit};

pub fn generate_token() -> String {
    uuid::Uuid::new_v4().to_string()
}
