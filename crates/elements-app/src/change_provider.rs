//! Read-only capability discovery and exact Element-change resolution snapshots.

use std::{fs, path::Path};

use elements_core::change_ledger::EffectiveElementChange;
use elements_schema::{
    ChangeApplicabilityStatus, ChangeResolutionFreshness, ElementChangeOutcome,
    ElementChangeResolutionDocument, ElementsCapabilitiesDocument, NonBlankText, ProjectMetadata,
    ResolvedChangeApplicability, ResolvedChangeLifecycle, ResolvedElementChange,
};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError, change_ledger};

/// Default stable project metadata artifact.
pub const DEFAULT_PROJECT_METADATA: &str = ".elements/elements.project.json";

/// Provider version witnessed by capability and resolution clients.
pub const PROVIDER_VERSION: &str = concat!("elements-rust/", env!("CARGO_PKG_VERSION"));

fn provider_version() -> Result<NonBlankText, MachineError> {
    NonBlankText::new(PROVIDER_VERSION).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("invalid compiled provider version: {error}"),
            false,
        )
    })
}

/// Loads strict stable Elements project metadata.
///
/// # Errors
///
/// Returns a typed failure for missing, unreadable, or invalid metadata.
pub fn load_project_metadata(path: &Path) -> Result<ProjectMetadata, MachineError> {
    let bytes = fs::read(path).map_err(|error| {
        MachineError::new(
            if error.kind() == std::io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else {
                ErrorKind::Internal
            },
            format!("read Elements project metadata {}: {error}", path.display()),
            error.kind() != std::io::ErrorKind::InvalidData,
        )
        .with_detail("path", path.display().to_string())
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid Elements project metadata {}: {error}",
                path.display()
            ),
            false,
        )
        .with_detail("path", path.display().to_string())
    })
}

/// Advertises installed read-only provider operations after validating their source.
///
/// # Errors
///
/// Returns a typed failure when project metadata or the durable ledger is invalid.
pub fn capabilities(
    project_metadata_path: &Path,
    ledger_path: &Path,
) -> Result<ElementsCapabilitiesDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    change_ledger::load(ledger_path)?;
    Ok(ElementsCapabilitiesDocument::baseline(
        provider_version()?,
        metadata.project_id().clone(),
    ))
}

/// Produces one deterministic immutable Goals-compatible exact-change snapshot.
///
/// This is strictly read-only: it performs no refresh, scaffold generation,
/// metadata mutation, ledger append, or external-provider contact.
///
/// # Errors
///
/// Returns a typed failure for invalid metadata, ledger bytes, or replay state.
pub fn resolution_document(
    project_metadata_path: &Path,
    ledger_path: &Path,
    freshness: ChangeResolutionFreshness,
) -> Result<ElementChangeResolutionDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    let ledger_bytes = match fs::read(ledger_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!(
                    "read Element change ledger {}: {error}",
                    ledger_path.display()
                ),
                true,
            )
            .with_detail("path", ledger_path.display().to_string()));
        }
    };
    let ledger = change_ledger::load_snapshot(ledger_path, &ledger_bytes)?;
    let mut changes = ledger
        .effective_history()
        .map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid Element change history: {error}"),
                false,
            )
        })?
        .into_iter()
        .map(|change| resolved_change(&change))
        .collect::<Vec<_>>();
    changes.sort_by(|left, right| {
        left.project_id
            .as_ref()
            .map_or("", elements_schema::ProjectId::as_str)
            .cmp(
                right
                    .project_id
                    .as_ref()
                    .map_or("", elements_schema::ProjectId::as_str),
            )
            .then_with(|| left.native_id.cmp(&right.native_id))
    });
    let content_version = NonBlankText::new(format!("sha256:{:x}", Sha256::digest(&ledger_bytes)))
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("invalid ledger content version: {error}"),
                false,
            )
        })?;
    Ok(ElementChangeResolutionDocument::available(
        metadata.project_id().clone(),
        provider_version()?,
        content_version,
        freshness,
        changes,
    ))
}

fn resolved_change(change: &EffectiveElementChange) -> ResolvedElementChange {
    let outcome = change.effective.outcome();
    let lifecycle = if change.invalidated
        || !change.superseded_by.is_empty()
        || matches!(
            outcome,
            ElementChangeOutcome::Reverted
                | ElementChangeOutcome::Superseded
                | ElementChangeOutcome::NoLongerCurrent
        ) {
        ResolvedChangeLifecycle::Tombstoned
    } else {
        ResolvedChangeLifecycle::Resolved
    };
    let applicability = if change.invalidated {
        None
    } else if let Some(status) = change.effective.applicability().status {
        Some(match status {
            ChangeApplicabilityStatus::Applicable => ResolvedChangeApplicability::Applicable,
            ChangeApplicabilityStatus::Inapplicable => ResolvedChangeApplicability::Inapplicable,
            ChangeApplicabilityStatus::Indeterminate => ResolvedChangeApplicability::Indeterminate,
        })
    } else {
        Some(match outcome {
            ElementChangeOutcome::Completed | ElementChangeOutcome::Partial => {
                ResolvedChangeApplicability::Applicable
            }
            ElementChangeOutcome::Reverted
            | ElementChangeOutcome::Superseded
            | ElementChangeOutcome::NoLongerCurrent => ResolvedChangeApplicability::Inapplicable,
            ElementChangeOutcome::Contradicted => ResolvedChangeApplicability::Indeterminate,
        })
    };
    ResolvedElementChange {
        native_id: change.original.change_id().clone(),
        project_id: change.effective.applicability().project_id.clone(),
        lifecycle,
        applicability,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let metadata = root.path().join("elements.project.json");
        let ledger = root.path().join("elements.changes.jsonl");
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:current"}"#,
        )
        .unwrap();
        fs::write(
            &ledger,
            concat!(
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:active\",\"revision\":1,\"action\":\"modify\",\"reason\":\"active fixture\",\"element_ids\":[\"el:active\"],\"provenance\":\"imported\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{},\"outcome\":\"completed\"}\n",
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:tombstone\",\"revision\":1,\"action\":\"modify\",\"reason\":\"old fixture\",\"element_ids\":[\"el:old\"],\"provenance\":\"imported\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{},\"outcome\":\"superseded\"}\n",
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:other\",\"revision\":1,\"action\":\"modify\",\"reason\":\"cross project fixture\",\"element_ids\":[\"el:other\"],\"provenance\":\"external\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{\"status\":\"inapplicable\",\"project_id\":\"project:other\"},\"outcome\":\"completed\"}\n",
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:uncertain\",\"revision\":1,\"action\":\"modify\",\"reason\":\"indeterminate fixture\",\"element_ids\":[\"el:uncertain\"],\"provenance\":\"external\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{\"status\":\"indeterminate\"},\"outcome\":\"contradicted\"}\n",
            ),
        )
        .unwrap();
        (root, metadata, ledger)
    }

    #[test]
    fn exact_document_matches_goals_contract_and_is_byte_stable() {
        let (_root, metadata, ledger) = fixture();
        let first =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).unwrap();
        let second =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).unwrap();
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
        assert_eq!(first.project_id().as_str(), "project:current");
        assert_eq!(
            first.changes()[0].native_id.as_str(),
            "element-change:active"
        );
        assert_eq!(
            first.changes()[1].native_id.as_str(),
            "element-change:tombstone"
        );
        assert_eq!(
            first.changes()[1].lifecycle,
            ResolvedChangeLifecycle::Tombstoned
        );
        assert_eq!(
            first.changes()[2].applicability,
            Some(ResolvedChangeApplicability::Indeterminate)
        );
        assert_eq!(
            first.changes()[3].project_id.as_ref().unwrap().as_str(),
            "project:other"
        );
        assert_eq!(
            first.changes()[3].lifecycle,
            ResolvedChangeLifecycle::Resolved
        );
        assert_eq!(
            first.changes()[3].applicability,
            Some(ResolvedChangeApplicability::Inapplicable)
        );
        assert!(
            first
                .changes()
                .iter()
                .all(|fact| fact.native_id.as_str() != "element-change:absent")
        );
        let goals_shape: serde_json::Value =
            serde_json::from_slice(&serde_json::to_vec(&first).unwrap()).unwrap();
        assert_eq!(
            goals_shape["contract_version"],
            "elements.change-resolution/1.0"
        );
        assert_eq!(goals_shape["capability"], "available");
    }

    #[test]
    fn stale_and_indeterminate_freshness_are_explicit_and_content_digest_changes() {
        let (_root, metadata, ledger) = fixture();
        let stale =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Stale).unwrap();
        assert_eq!(stale.freshness(), ChangeResolutionFreshness::Stale);
        let before = serde_json::to_value(&stale).unwrap()["content_version"].clone();
        let mut file = fs::OpenOptions::new().append(true).open(&ledger).unwrap();
        file.write_all(b"\n").unwrap();
        let after =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Indeterminate)
                .unwrap();
        assert_eq!(after.freshness(), ChangeResolutionFreshness::Indeterminate);
        assert_ne!(
            serde_json::to_value(after).unwrap()["content_version"],
            before
        );
    }

    #[test]
    fn capabilities_validate_sources_and_advertise_only_read_operations() {
        let (_root, metadata, ledger) = fixture();
        let document = capabilities(&metadata, &ledger).unwrap();
        assert_eq!(document.capabilities().len(), 1);
        assert!(document.capabilities()[0].read_only);
        assert_eq!(
            document.capabilities()[0].contract_version.as_str(),
            "elements.change-resolution/1.0"
        );
        fs::write(&ledger, "{broken\n").unwrap();
        assert!(capabilities(&metadata, &ledger).is_err());
    }

    #[test]
    fn missing_or_invalid_project_metadata_never_infers_identity_from_path() {
        let (root, metadata, ledger) = fixture();
        let missing = root.path().join("missing.project.json");
        assert!(
            resolution_document(&missing, &ledger, ChangeResolutionFreshness::Current).is_err()
        );
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":""}"#,
        )
        .unwrap();
        assert!(
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).is_err()
        );
    }
}
