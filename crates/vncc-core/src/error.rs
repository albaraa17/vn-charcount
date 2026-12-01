use std::path::PathBuf;
use thiserror::Error;

/// Unified error type returned by `vncc-core` operations.
#[derive(Debug, Error)]
pub enum VnccError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("Directory does not exist: {0}")]
    NotFound(PathBuf),

    #[error("Unknown engine ID: {0}")]
    UnknownEngine(String),

    #[error("Invalid argument: {0}")]
    InvalidArgument(String),

    #[error("{0}")]
    Extraction(String),

    #[error("{0}")]
    NoEngineDetected(String),

    #[error("Operation cancelled")]
    Cancelled,
}

pub type Result<T> = std::result::Result<T, VnccError>;
