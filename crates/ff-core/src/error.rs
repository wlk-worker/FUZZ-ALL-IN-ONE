use crate::state::Stage;
use std::path::PathBuf;

/// 我们自己的 bug 或基础设施故障。
/// **被测对象的崩溃/超时不在这里** —— 那些是 `outcome::TargetObservation`，是数据。
#[derive(Debug, thiserror::Error)]
pub enum FuzzForgeError {
    #[error("io error at {path}: {source}")]
    Io {
        path: PathBuf,
        #[source]
        source: std::io::Error,
    },

    #[error("stage {stage:?} failed: {msg}")]
    Stage { stage: Stage, msg: String },

    #[error("state error: {0}")]
    State(String),

    #[error("config error: {0}")]
    Config(String),

    #[error("llm error: {0}")]
    Llm(String),

    #[error("coverage error: {0}")]
    Coverage(String),

    #[error("process error: {0}")]
    Process(String),

    #[error("serialization error: {0}")]
    Serde(String),
}

pub type Result<T> = std::result::Result<T, FuzzForgeError>;

impl FuzzForgeError {
    pub fn stage(stage: Stage, msg: impl Into<String>) -> Self {
        Self::Stage {
            stage,
            msg: msg.into(),
        }
    }
    pub fn state(msg: impl Into<String>) -> Self {
        Self::State(msg.into())
    }
    pub fn config(msg: impl Into<String>) -> Self {
        Self::Config(msg.into())
    }
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

impl From<serde_json::Error> for FuzzForgeError {
    fn from(e: serde_json::Error) -> Self {
        Self::Serde(e.to_string())
    }
}
