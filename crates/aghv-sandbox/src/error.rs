use thiserror::Error;

/// Errors surfaced by sandbox backends.
#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("task command is empty")]
    EmptyCommand,

    #[error("failed to spawn sandboxed process: {0}")]
    Spawn(#[source] std::io::Error),

    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),

    #[error("backend does not support this platform: {0}")]
    UnsupportedPlatform(String),
}
