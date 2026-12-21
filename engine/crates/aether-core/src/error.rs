use thiserror::Error;

#[derive(Debug, Error)]
pub enum EngineError {
    #[error("配置错误: {0}")]
    Config(String),
    #[error("规则错误: {0}")]
    Rule(String),
    #[error("IO 错误: {0}")]
    Io(#[from] std::io::Error),
    #[error("代理错误: {0}")]
    Proxy(String),
    #[error("连接被规则拒绝")]
    Rejected,
    #[error("{0}")]
    Message(String),
}

pub type Result<T> = std::result::Result<T, EngineError>;
