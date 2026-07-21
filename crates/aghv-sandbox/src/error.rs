use thiserror::Error;

#[derive(Debug, Error)]
pub enum SandboxError {
    #[error("backend rejected the execution plan: {0}")]
    Unsupported(String),
    #[error("required sandbox dependency is missing: {0}")]
    MissingDependency(String),
    #[error("failed to spawn sandbox process: {0}")]
    Spawn(#[source] std::io::Error),
    #[error("sandbox I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("sandbox setup failed: {0}")]
    Setup(String),
    #[error("execution control failed: {0}")]
    Control(String),
    #[error("transactional workspace failure: {0}")]
    Workspace(String),
    #[error("sandbox output reader panicked")]
    OutputReaderPanicked,
}
