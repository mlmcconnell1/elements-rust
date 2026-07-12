//! Transport-independent application services shared by CLI and session clients.

use std::collections::BTreeMap;

use arch_core::{DomainError, DomainErrorKind};

/// Stable, transport-facing error categories.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum ErrorKind {
    InvalidInput,
    NotFound,
    Conflict,
    StaleState,
    Internal,
}

impl ErrorKind {
    /// Stable snake-case value used by JSON and session transports.
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::InvalidInput => "invalid_input",
            Self::NotFound => "not_found",
            Self::Conflict => "conflict",
            Self::StaleState => "stale_state",
            Self::Internal => "internal",
        }
    }

    /// Stable numeric code. Codes remain meaningful independently of prose.
    #[must_use]
    pub const fn code(self) -> i32 {
        match self {
            Self::InvalidInput => 10_001,
            Self::NotFound => 10_002,
            Self::Conflict => 10_003,
            Self::StaleState => 10_004,
            Self::Internal => 10_500,
        }
    }
}

/// Machine-readable failure contract shared by one-shot and session adapters.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct MachineError {
    pub kind: ErrorKind,
    pub code: i32,
    /// Explanatory prose for people; clients must not parse it.
    pub message: String,
    pub recoverable: bool,
    /// Typed-in-practice extension data with deterministic key ordering.
    pub details: BTreeMap<String, String>,
}

impl MachineError {
    #[must_use]
    pub fn new(kind: ErrorKind, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            kind,
            code: kind.code(),
            message: message.into(),
            recoverable,
            details: BTreeMap::new(),
        }
    }

    #[must_use]
    pub fn with_detail(mut self, key: impl Into<String>, value: impl Into<String>) -> Self {
        self.details.insert(key.into(), value.into());
        self
    }
}

impl From<DomainError> for MachineError {
    fn from(error: DomainError) -> Self {
        let kind = match error.kind {
            DomainErrorKind::InvalidInput => ErrorKind::InvalidInput,
            DomainErrorKind::NotFound => ErrorKind::NotFound,
            DomainErrorKind::Conflict => ErrorKind::Conflict,
            DomainErrorKind::StaleState => ErrorKind::StaleState,
            DomainErrorKind::Internal => ErrorKind::Internal,
        };
        Self::new(kind, error.message, error.recoverable)
    }
}

/// Process status policy retained for compatibility with the Go CLI.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
#[repr(i32)]
pub enum ExitStatus {
    Success = 0,
    Failure = 1,
}

impl ExitStatus {
    #[must_use]
    pub const fn code(self) -> i32 {
        self as i32
    }
}

/// Returns the core's schema dependency identity.
#[must_use]
pub const fn schema_crate_name() -> &'static str {
    arch_core::schema_crate_name()
}

#[cfg(test)]
mod tests {
    use arch_core::{DomainError, DomainErrorKind};

    use super::{ErrorKind, ExitStatus, MachineError};

    #[test]
    fn converts_domain_errors_without_encoding_prose_in_identity() {
        let error = DomainError::new(DomainErrorKind::NotFound, "missing node x", true);
        let machine = MachineError::from(error).with_detail("id", "file:x.go");

        assert_eq!(machine.kind, ErrorKind::NotFound);
        assert_eq!(machine.kind.as_str(), "not_found");
        assert_eq!(machine.code, 10_002);
        assert_eq!(machine.message, "missing node x");
        assert!(machine.recoverable);
        assert_eq!(
            machine.details.get("id").map(String::as_str),
            Some("file:x.go")
        );
    }

    #[test]
    fn exit_status_matches_go_compatibility_contract() {
        assert_eq!(ExitStatus::Success.code(), 0);
        assert_eq!(ExitStatus::Failure.code(), 1);
    }
}
