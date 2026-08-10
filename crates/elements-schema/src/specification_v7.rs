//! Additive Specification 7 correspondence contracts.

use crate::{ApplicabilityContext, ContentWitness, SnapshotWitness, V6Identity};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const V7_SYSTEM_SPEC_VERSION: &str = "7.0";
pub const PLANNED_CORRESPONDENCE_SCHEMA_VERSION: &str = "elements.planned-correspondence/1.0";
pub const RESOLVED_CORRESPONDENCE_SCHEMA_VERSION: &str = "elements.resolved-correspondence/1.0";

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedSourceMatch {
    pub element_kind: V6Identity,
    pub repo_relative_path: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<V6Identity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceTransitionKind {
    Move,
    Split,
}

/// Structured identity and anchors for one brownfield source transition.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceTransition {
    pub kind: PlannedCorrespondenceTransitionKind,
    pub group_id: V6Identity,
    pub source: PlannedSourceMatch,
    pub expected_output_paths: Vec<V6Identity>,
}

/// Reviewed intent whose observed counterpart may not exist yet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondence {
    pub schema_version: String,
    pub record_type: String,
    pub planned_correspondence_id: V6Identity,
    pub planned_assertion_id: V6Identity,
    pub applicability: ApplicabilityContext,
    #[serde(rename = "match")]
    pub match_expectation: PlannedSourceMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<PlannedCorrespondenceTransition>,
    /// Human/agent guidance which resolution never interprets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedCorrespondenceCandidate {
    pub observed_element_id: V6Identity,
    pub observed_revision_id: V6Identity,
    pub observed_state_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_repo_relative_path: Option<V6Identity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedCorrespondenceState {
    Satisfied,
    Missing,
    Ambiguous,
    Indeterminate,
    Misplaced,
    PartiallyRealized,
}

/// Read-only, snapshot-aware evaluation of one planned correspondence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedCorrespondence {
    pub schema_version: String,
    pub record_type: String,
    pub planned_correspondence_id: V6Identity,
    pub planned_assertion_id: V6Identity,
    pub planned_correspondence_witness: ContentWitness,
    pub state: ResolvedCorrespondenceState,
    pub reason: V6Identity,
    pub candidates: Vec<ResolvedCorrespondenceCandidate>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_candidates: Vec<ResolvedCorrespondenceCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<PlannedCorrespondenceTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotWitness>,
    /// Echoed for agent orientation only; it cannot affect state or candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
}

impl PlannedCorrespondence {
    /// Validates the strict MVP contract without consulting repository state.
    ///
    /// # Errors
    ///
    /// Returns a stable validation message for an unsupported schema, wrong
    /// record type, invalid path, or invalid advisory.
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != PLANNED_CORRESPONDENCE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported planned correspondence schema {}",
                self.schema_version
            ));
        }
        if self.record_type != "planned_correspondence" {
            return Err("record_type must be planned_correspondence".into());
        }
        validate_repo_relative_path(self.match_expectation.repo_relative_path.as_str())?;
        if self
            .advisory
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("advisory must be nonblank when present".into());
        }
        if self
            .advisory
            .as_ref()
            .is_some_and(|value| value.len() > 16_384)
        {
            return Err("advisory exceeds 16384 bytes".into());
        }
        if let Some(transition) = &self.transition {
            validate_repo_relative_path(transition.source.repo_relative_path.as_str())?;
            if transition.expected_output_paths.is_empty() {
                return Err("transition.expected_output_paths must not be empty".into());
            }
            if transition.expected_output_paths.len() > 32 {
                return Err("transition.expected_output_paths exceeds 32 paths".into());
            }
            if !transition
                .expected_output_paths
                .iter()
                .any(|path| path == &self.match_expectation.repo_relative_path)
            {
                return Err(
                    "transition.expected_output_paths must include match.repo_relative_path".into(),
                );
            }
            if matches!(transition.kind, PlannedCorrespondenceTransitionKind::Split)
                && transition.expected_output_paths.len() < 2
            {
                return Err("split transitions require at least two output paths".into());
            }
            for path in &transition.expected_output_paths {
                validate_repo_relative_path(path.as_str())?;
            }
            for (index, path) in transition.expected_output_paths.iter().enumerate() {
                if transition.expected_output_paths[index + 1..]
                    .iter()
                    .any(|candidate| candidate == path)
                {
                    return Err("transition.expected_output_paths must be unique".into());
                }
            }
            if transition
                .expected_output_paths
                .iter()
                .any(|path| path == &transition.source.repo_relative_path)
            {
                return Err(
                    "transition.expected_output_paths must not include the source path".into(),
                );
            }
        }
        Ok(())
    }
}

/// Computes the exact witness of a prospective planned-correspondence input.
///
/// # Errors
///
/// Returns an error when canonical JSON serialization or witness construction fails.
pub fn compute_planned_correspondence_witness(
    planned: &PlannedCorrespondence,
) -> Result<ContentWitness, String> {
    let bytes = serde_json::to_vec(planned).map_err(|error| error.to_string())?;
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|error| error.to_string())
}

fn validate_repo_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return Err(
            "match.repo_relative_path must be a normalized repository-relative path".into(),
        );
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err("match.repo_relative_path contains a non-normalized segment".into());
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(path: &str, advisory: Option<&str>) -> PlannedCorrespondence {
        PlannedCorrespondence {
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:test").unwrap(),
            planned_assertion_id: V6Identity::new("plan:test").unwrap(),
            applicability: serde_json::from_value(serde_json::json!({
                "project_id": "project:test"
            }))
            .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: V6Identity::new("source/file").unwrap(),
                repo_relative_path: V6Identity::new(path).unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            transition: None,
            advisory: advisory.map(str::to_owned),
        }
    }

    #[test]
    fn exact_paths_and_advisory_are_strict() {
        assert!(
            record(
                "src/domain/accounts/service.py",
                Some("Move src/accounts.py.")
            )
            .validate()
            .is_ok()
        );
        for path in [
            "/src/service.py",
            "src\\service.py",
            "src/../service.py",
            "src//service.py",
        ] {
            assert!(record(path, None).validate().is_err(), "{path}");
        }
        assert!(record("src/service.py", Some("  ")).validate().is_err());
    }

    #[test]
    fn transitions_require_structured_outputs() {
        let mut value = record("new/api.py", None);
        value.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Split,
            group_id: V6Identity::new("transition:service").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            expected_output_paths: vec![
                V6Identity::new("new/core.py").unwrap(),
                V6Identity::new("new/api.py").unwrap(),
            ],
        });
        assert!(value.validate().is_ok());

        value
            .transition
            .as_mut()
            .unwrap()
            .expected_output_paths
            .pop();
        assert!(value.validate().is_err());
    }
}
