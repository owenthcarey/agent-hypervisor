use thiserror::Error;

/// Errors produced by core domain operations.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("invalid capability pattern: {0}")]
    InvalidCapability(String),

    #[error("invalid resource limit: {0}")]
    InvalidLimit(String),

    #[error("invalid task: {0}")]
    InvalidTask(String),

    #[error("invalid task state transition from {from:?} to {to:?}")]
    InvalidTransition {
        from: crate::task::TaskStatus,
        to: crate::task::TaskStatus,
    },
}
