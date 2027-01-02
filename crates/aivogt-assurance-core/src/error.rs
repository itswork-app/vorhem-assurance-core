use serde::Serialize;
use thiserror::Error;

/// Canonical report-validation diagnostic codes.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize)]
#[serde(rename_all = "SCREAMING_SNAKE_CASE")]
pub enum ErrorCode {
    SubjectUnresolved,
    DiscoveryPartial,
    UnsupportedFormat,
    InputLimitExceeded,
    ParseError,
    PathEscapeRejected,
    EvidenceDigestError,
    RuleExecutionError,
    ReportWriteError,
    SchemaValidationError,
    SemanticValidationError,
}

/// Bounded deterministic diagnostic emitted by parsers and validators.
/// Never carries raw repository secrets or arbitrary source excerpts.
#[derive(Debug, Clone, PartialEq, Eq, Serialize)]
pub struct ValidationDiagnostic {
    pub code: ErrorCode,
    pub path: String,
    pub message: String,
}

impl ValidationDiagnostic {
    pub fn new(code: ErrorCode, path: impl Into<String>, message: impl Into<String>) -> Self {
        Self {
            code,
            path: path.into(),
            message: message.into(),
        }
    }
}

/// Top-level library error for strict JSON parsing and canonicalization.
#[derive(Debug, Error)]
pub enum CoreError {
    #[error("{code:?} at {path}: {message}")]
    Diagnostic {
        code: ErrorCode,
        path: String,
        message: String,
    },
}

impl From<CoreError> for ValidationDiagnostic {
    fn from(err: CoreError) -> Self {
        match err {
            CoreError::Diagnostic {
                code,
                path,
                message,
            } => Self {
                code,
                path,
                message,
            },
        }
    }
}
