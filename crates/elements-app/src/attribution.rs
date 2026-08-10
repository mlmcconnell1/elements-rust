//! Explicit actor and time attribution for architecture mutations.
//!
//! Attribution is deliberately independent of Git and filesystem identity.
//! Convenience commands may resolve it from explicit command values,
//! environment values, repository configuration, or user configuration. The
//! strict JSON routes continue to carry all attribution in their request.

use std::{
    env, fs,
    path::{Path, PathBuf},
};

use elements_schema::{V6Identity, is_canonical_whole_second_utc_timestamp};
use serde::Deserialize;

use crate::{ErrorKind, MachineError};

/// Repository-local attribution configuration.
pub const DEFAULT_ATTRIBUTION_CONFIG: &str = ".elements/elements.attribution.json";
/// Optional explicit user configuration path.
pub const ATTRIBUTION_CONFIG_ENV: &str = "ELEMENTS_ATTRIBUTION_CONFIG";
/// Environment actor override.
pub const ACTOR_ENV: &str = "ELEMENTS_ACTOR";
/// Environment decision-time override.
pub const DECIDED_AT_ENV: &str = "ELEMENTS_DECIDED_AT";
/// Environment application-time override.
pub const APPLIED_AT_ENV: &str = "ELEMENTS_APPLIED_AT";
/// Environment policy override.
pub const REQUIRE_EXPLICIT_TIMES_ENV: &str = "ELEMENTS_REQUIRE_EXPLICIT_TIMES";

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributionOperation {
    Decision,
    Application,
}

impl AttributionOperation {
    const fn time_label(self) -> &'static str {
        match self {
            Self::Decision => "decided_at",
            Self::Application => "applied_at",
        }
    }
}

/// Explicit values supplied by a command or transport request.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AttributionOverrides {
    pub actor: Option<String>,
    pub decided_at: Option<String>,
    pub applied_at: Option<String>,
}

/// Resolved attribution, including enough provenance for a machine response.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ResolvedAttribution {
    pub actor: V6Identity,
    pub timestamp: V6Identity,
    pub actor_source: AttributionSource,
    pub timestamp_source: AttributionSource,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum AttributionSource {
    Explicit,
    Environment,
    Repository,
    User,
    Generated,
}

impl AttributionSource {
    #[must_use]
    pub const fn as_str(self) -> &'static str {
        match self {
            Self::Explicit => "explicit",
            Self::Environment => "environment",
            Self::Repository => "repository",
            Self::User => "user",
            Self::Generated => "generated",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize)]
#[serde(deny_unknown_fields)]
struct AttributionFile {
    actor: Option<String>,
    decided_at: Option<String>,
    applied_at: Option<String>,
    require_explicit_times: Option<bool>,
}

#[derive(Clone, Debug)]
struct Layer {
    file: AttributionFile,
    source: AttributionSource,
}

impl Default for Layer {
    fn default() -> Self {
        Self {
            file: AttributionFile::default(),
            source: AttributionSource::User,
        }
    }
}

/// Resolve actor and operation time using the documented precedence order.
///
/// The `generated_timestamp` is supplied by the caller so deterministic
/// fixtures can control it. It is used only when no timestamp was configured
/// and policy does not require an explicit timestamp.
///
/// # Errors
///
/// Returns an error when attribution configuration is unreadable or malformed,
/// the actor is invalid or absent, or the selected timestamp is invalid or
/// unavailable under the active policy.
#[allow(clippy::too_many_lines)] // Keeps the documented precedence chain together.
pub fn resolve(
    repository_root: &Path,
    operation: AttributionOperation,
    overrides: &AttributionOverrides,
    generated_timestamp: &str,
) -> Result<ResolvedAttribution, MachineError> {
    let repository = read_optional_file(
        &repository_root.join(DEFAULT_ATTRIBUTION_CONFIG),
        AttributionSource::Repository,
    )?;
    let user = user_config_path().map_or_else(
        || Ok(Layer::default()),
        |path| read_optional_file(&path, AttributionSource::User),
    )?;
    let explicit_config = env::var_os(ATTRIBUTION_CONFIG_ENV)
        .map(PathBuf::from)
        .map(|path| read_required_file(&path, AttributionSource::Environment))
        .transpose()?;

    let actor_value = overrides
        .actor
        .as_deref()
        .map(|value| (value, AttributionSource::Explicit))
        .or_else(|| {
            env::var(ACTOR_ENV).ok().map(|value| {
                (
                    Box::leak(value.into_boxed_str()) as &str,
                    AttributionSource::Environment,
                )
            })
        })
        .or_else(|| {
            explicit_config.as_ref().and_then(|layer| {
                layer
                    .file
                    .actor
                    .as_deref()
                    .map(|value| (value, layer.source))
            })
        })
        .or_else(|| {
            repository
                .file
                .actor
                .as_deref()
                .map(|value| (value, repository.source))
        })
        .or_else(|| user.file.actor.as_deref().map(|value| (value, user.source)))
        .ok_or_else(|| missing_actor(repository_root))?;
    let actor = V6Identity::new(actor_value.0)
        .map_err(|error| malformed("actor", actor_value.1, &error.to_string()))?;

    let env_time = match operation {
        AttributionOperation::Decision => env::var(DECIDED_AT_ENV).ok(),
        AttributionOperation::Application => env::var(APPLIED_AT_ENV).ok(),
    };
    let configured_time = match operation {
        AttributionOperation::Decision => explicit_config
            .as_ref()
            .and_then(|layer| {
                layer
                    .file
                    .decided_at
                    .as_deref()
                    .map(|value| (value, layer.source))
            })
            .or_else(|| {
                repository
                    .file
                    .decided_at
                    .as_deref()
                    .map(|value| (value, repository.source))
            })
            .or_else(|| {
                user.file
                    .decided_at
                    .as_deref()
                    .map(|value| (value, user.source))
            }),
        AttributionOperation::Application => explicit_config
            .as_ref()
            .and_then(|layer| {
                layer
                    .file
                    .applied_at
                    .as_deref()
                    .map(|value| (value, layer.source))
            })
            .or_else(|| {
                repository
                    .file
                    .applied_at
                    .as_deref()
                    .map(|value| (value, repository.source))
            })
            .or_else(|| {
                user.file
                    .applied_at
                    .as_deref()
                    .map(|value| (value, user.source))
            }),
    };
    let require_explicit = requires_explicit_times(explicit_config.as_ref(), &repository, &user)?;
    let time_value = overrides
        .decided_at
        .as_deref()
        .filter(|_| operation == AttributionOperation::Decision)
        .or_else(|| {
            overrides
                .applied_at
                .as_deref()
                .filter(|_| operation == AttributionOperation::Application)
        })
        .map(|value| (value, AttributionSource::Explicit))
        .or_else(|| {
            env_time
                .as_deref()
                .map(|value| (value, AttributionSource::Environment))
        })
        .or(configured_time)
        .or_else(|| {
            (!require_explicit).then_some((generated_timestamp, AttributionSource::Generated))
        })
        .ok_or_else(|| missing_time(operation))?;
    if !is_canonical_whole_second_utc_timestamp(time_value.0) {
        return Err(malformed(
            "timestamp",
            time_value.1,
            "must be a canonical whole-second UTC timestamp",
        ));
    }
    let timestamp = V6Identity::new(time_value.0)
        .map_err(|error| malformed("timestamp", time_value.1, &error.to_string()))?;
    Ok(ResolvedAttribution {
        actor,
        timestamp,
        actor_source: actor_value.1,
        timestamp_source: time_value.1,
    })
}

fn requires_explicit_times(
    explicit: Option<&Layer>,
    repository: &Layer,
    user: &Layer,
) -> Result<bool, MachineError> {
    if let Ok(value) = env::var(REQUIRE_EXPLICIT_TIMES_ENV) {
        return match value.as_str() {
            "1" | "true" | "TRUE" | "True" => Ok(true),
            "0" | "false" | "FALSE" | "False" => Ok(false),
            _ => Err(MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid {REQUIRE_EXPLICIT_TIMES_ENV}: expected true or false"),
                false,
            )
            .with_detail("attribution_field", "require_explicit_times")
            .with_detail("attribution_source", "environment")),
        };
    }
    Ok(explicit
        .and_then(|layer| layer.file.require_explicit_times)
        .or(repository.file.require_explicit_times)
        .or(user.file.require_explicit_times)
        .unwrap_or(false))
}

fn user_config_path() -> Option<PathBuf> {
    if let Some(path) = env::var_os("XDG_CONFIG_HOME") {
        return Some(PathBuf::from(path).join("elements-rust/attribution.json"));
    }
    env::var_os("HOME")
        .map(|home| PathBuf::from(home).join(".config/elements-rust/attribution.json"))
}

fn read_optional_file(path: &Path, source: AttributionSource) -> Result<Layer, MachineError> {
    match fs::read(path) {
        Ok(bytes) => parse_file(path, source, &bytes),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Ok(Layer {
            file: AttributionFile::default(),
            source,
        }),
        Err(error) => Err(file_error(path, source, error.to_string())),
    }
}

fn read_required_file(path: &Path, source: AttributionSource) -> Result<Layer, MachineError> {
    let bytes = fs::read(path).map_err(|error| file_error(path, source, error.to_string()))?;
    parse_file(path, source, &bytes)
}

fn parse_file(path: &Path, source: AttributionSource, bytes: &[u8]) -> Result<Layer, MachineError> {
    let file = serde_json::from_slice(bytes).map_err(|error| {
        file_error(
            path,
            source,
            format!("invalid JSON attribution configuration: {error}"),
        )
    })?;
    Ok(Layer { file, source })
}

fn file_error(path: &Path, source: AttributionSource, message: String) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
        .with_detail("attribution_source", source.as_str())
        .with_detail("path", path.display().to_string())
}

fn malformed(field: &str, source: AttributionSource, message: &str) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        format!("invalid attribution {field}: {message}"),
        false,
    )
    .with_detail("attribution_field", field)
    .with_detail("attribution_source", source.as_str())
}

fn missing_actor(repository_root: &Path) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        "architecture mutation requires an explicit actor identity",
        false,
    )
    .with_detail("attribution_field", "actor")
    .with_detail("attribution_error", "actor_required")
    .with_detail(
        "configure",
        format!(
            "--actor, {ACTOR_ENV}, or {}/{}",
            repository_root.display(),
            DEFAULT_ATTRIBUTION_CONFIG
        ),
    )
}

fn missing_time(operation: AttributionOperation) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        format!(
            "architecture mutation requires an explicit {} timestamp",
            operation.time_label()
        ),
        false,
    )
    .with_detail("attribution_field", operation.time_label())
    .with_detail("attribution_error", "timestamp_required")
    .with_detail(
        "configure",
        format!(
            "--{} or {REQUIRE_EXPLICIT_TIMES_ENV}=false",
            operation.time_label().trim_end_matches("_at")
        ),
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn root() -> tempfile::TempDir {
        tempfile::tempdir().unwrap()
    }

    #[test]
    fn precedence_is_explicit_then_environment_then_repository_then_user() {
        let directory = root();
        fs::create_dir_all(directory.path().join(".elements")).unwrap();
        fs::write(
            directory.path().join(DEFAULT_ATTRIBUTION_CONFIG),
            r#"{"actor":"user:repo"}"#,
        )
        .unwrap();
        let resolved = resolve(
            directory.path(),
            AttributionOperation::Decision,
            &AttributionOverrides {
                actor: Some("user:explicit".into()),
                decided_at: Some("2026-08-09T00:00:00Z".into()),
                ..Default::default()
            },
            "2026-08-09T01:00:00Z",
        )
        .unwrap();
        assert_eq!(resolved.actor.as_str(), "user:explicit");
        assert_eq!(resolved.actor_source, AttributionSource::Explicit);
        assert_eq!(resolved.timestamp_source, AttributionSource::Explicit);
    }

    #[test]
    fn missing_actor_is_typed_and_actionable() {
        let error = resolve(
            root().path(),
            AttributionOperation::Decision,
            &AttributionOverrides {
                decided_at: Some("2026-08-09T00:00:00Z".into()),
                ..Default::default()
            },
            "2026-08-09T01:00:00Z",
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(
            error.details.get("attribution_error"),
            Some(&"actor_required".to_owned())
        );
    }

    #[test]
    fn malformed_repository_configuration_is_rejected() {
        let directory = root();
        fs::create_dir_all(directory.path().join(".elements")).unwrap();
        fs::write(directory.path().join(DEFAULT_ATTRIBUTION_CONFIG), b"[]").unwrap();
        let error = resolve(
            directory.path(),
            AttributionOperation::Decision,
            &AttributionOverrides::default(),
            "2026-08-09T01:00:00Z",
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(
            error.details.get("attribution_source"),
            Some(&"repository".to_owned())
        );
    }

    #[test]
    fn policy_requires_caller_time_but_explicit_override_wins() {
        let directory = root();
        fs::create_dir_all(directory.path().join(".elements")).unwrap();
        fs::write(
            directory.path().join(DEFAULT_ATTRIBUTION_CONFIG),
            r#"{"actor":"user:repo","require_explicit_times":true}"#,
        )
        .unwrap();
        let missing = resolve(
            directory.path(),
            AttributionOperation::Application,
            &AttributionOverrides::default(),
            "2026-08-09T01:00:00Z",
        )
        .unwrap_err();
        assert_eq!(
            missing.details.get("attribution_error"),
            Some(&"timestamp_required".to_owned())
        );
        let resolved = resolve(
            directory.path(),
            AttributionOperation::Application,
            &AttributionOverrides {
                applied_at: Some("2026-08-09T00:00:00Z".into()),
                ..Default::default()
            },
            "2026-08-09T01:00:00Z",
        )
        .unwrap();
        assert_eq!(resolved.timestamp.as_str(), "2026-08-09T00:00:00Z");
    }
}
