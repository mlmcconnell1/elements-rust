//! Read-only capability discovery and exact Element-change resolution snapshots.

use std::{fs, path::Path};

use elements_core::change_ledger::EffectiveElementChange;
use elements_schema::{
    ChangeApplicabilityStatus, ChangeResolutionFreshness, ElementChangeOutcome,
    ElementChangeResolutionDocument, ElementId, ElementsCapabilitiesDocument, IntentLifecycle,
    NonBlankText, PlannedElementApplicability, PlannedElementAvailability, PlannedElementFreshness,
    PlannedElementRealizationState, PlannedElementResolutionDocument,
    PlannedElementResolutionStatus, ProjectId, ProjectMetadata, ResolvedChangeApplicability,
    ResolvedChangeLifecycle, ResolvedElementChange, ResolvedPlannedElement,
    ResolvedPlannedElementRevision, V5_INTENT_SCHEMA_VERSION,
};
use sha2::{Digest, Sha256};

use crate::{
    DatasetContext, ErrorKind, MachineError, change_ledger, robot_plan,
    robot_reconcile::IntentEvaluationOptions,
};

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

/// Resolves one stable planned-Element identity to its current retained v5 fact.
///
/// Missing identities and unavailable, malformed, stale, or incompatible
/// authoritative inputs produce deterministic typed resolution states rather
/// than guessed facts. The operation is strictly read-only and never contacts
/// Goals or Beads.
///
/// # Errors
///
/// Returns a typed failure only when stable project metadata cannot be read.
#[allow(clippy::too_many_lines)] // keeps all exact-resolution degradation paths auditable together
pub fn planned_element_resolution_document(
    context: &DatasetContext,
    project_metadata_path: &Path,
    requested_native_id: &str,
    requested_project_id: Option<&ProjectId>,
    evaluation: &IntentEvaluationOptions,
    freshness: PlannedElementFreshness,
) -> Result<PlannedElementResolutionDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    let version = provider_version()?;
    let project_id = metadata.project_id().clone();
    let degraded = |availability, freshness, resolution| {
        PlannedElementResolutionDocument::new(
            version.clone(),
            project_id.clone(),
            requested_native_id.to_owned(),
            availability,
            freshness,
            resolution,
            None,
        )
    };

    if requested_native_id.trim().is_empty() || requested_native_id.chars().any(char::is_control) {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Malformed,
        ));
    }
    if requested_project_id.is_some_and(|requested| requested != &project_id) {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    }
    if !crate::robot_reconcile::intent_path(context).is_file() {
        return Ok(degraded(
            PlannedElementAvailability::Unavailable,
            PlannedElementFreshness::Indeterminate,
            PlannedElementResolutionStatus::Unavailable,
        ));
    }

    let response = match robot_plan::plan_node(context, evaluation, requested_native_id) {
        Ok(response) => response,
        Err(error) if error.kind == ErrorKind::NotFound => {
            return Ok(degraded(
                PlannedElementAvailability::Available,
                freshness,
                PlannedElementResolutionStatus::Missing,
            ));
        }
        Err(error) if error.kind == ErrorKind::InvalidInput => {
            return Ok(degraded(
                PlannedElementAvailability::Available,
                PlannedElementFreshness::Indeterminate,
                PlannedElementResolutionStatus::Malformed,
            ));
        }
        Err(_) => {
            return Ok(degraded(
                PlannedElementAvailability::Unavailable,
                PlannedElementFreshness::Indeterminate,
                PlannedElementResolutionStatus::Unavailable,
            ));
        }
    };
    let node = response.node;
    if node.schema_version != V5_INTENT_SCHEMA_VERSION {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    }
    let mut realization_state = planned_realization_state(&node, freshness);
    let Some(revision) = node.current_revision else {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    };
    let Some(plan_kind) = node.plan_kind else {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    };
    let current_revision = match (
        NonBlankText::new(revision.id),
        NonBlankText::new(revision.content_witness),
    ) {
        (Ok(id), Ok(content_witness)) => ResolvedPlannedElementRevision {
            id,
            revision: revision.revision,
            content_witness,
        },
        _ => {
            return Ok(degraded(
                PlannedElementAvailability::Available,
                PlannedElementFreshness::Indeterminate,
                PlannedElementResolutionStatus::Malformed,
            ));
        }
    };
    let applicability = if node.applicability_state == "not_applicable"
        || matches!(
            node.lifecycle,
            IntentLifecycle::Withdrawn
                | IntentLifecycle::NotApplicable
                | IntentLifecycle::Superseded
        ) {
        PlannedElementApplicability::NotApplicable
    } else if node.applicability_state == "applicable" {
        PlannedElementApplicability::Applicable
    } else {
        PlannedElementApplicability::Indeterminate
    };
    if applicability == PlannedElementApplicability::NotApplicable {
        realization_state = PlannedElementRealizationState::NotApplicable;
    } else if freshness == PlannedElementFreshness::Stale
        && realization_state == PlannedElementRealizationState::Realized
    {
        realization_state = PlannedElementRealizationState::Stale;
    } else if freshness == PlannedElementFreshness::Indeterminate
        && realization_state == PlannedElementRealizationState::Realized
    {
        realization_state = PlannedElementRealizationState::Indeterminate;
    }
    let primary = node.primary_realization;
    let observed_element_id = if realization_state == PlannedElementRealizationState::Realized {
        primary
            .as_ref()
            .and_then(|value| {
                if value.observed_id.is_empty() {
                    value.candidate_ids.first()
                } else {
                    Some(&value.observed_id)
                }
            })
            .map(|value| ElementId::new(value.clone()))
            .transpose()
            .map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("invalid resolved observed Element identity: {error}"),
                    false,
                )
            })?
    } else {
        None
    };
    let realization_binding_revision_id = primary
        .as_ref()
        .filter(|value| !value.binding_revision_id.is_empty())
        .map(|value| NonBlankText::new(value.binding_revision_id.clone()))
        .transpose()
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("invalid realization-binding revision identity: {error}"),
                false,
            )
        })?;
    let planned_element = ResolvedPlannedElement {
        native_id: NonBlankText::new(node.id).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("invalid resolved planned Element identity: {error}"),
                false,
            )
        })?,
        current_revision,
        lifecycle: node.lifecycle,
        applicability,
        plan_kind,
        realization_state,
        observed_element_id,
        realization_binding_revision_id,
    };
    Ok(PlannedElementResolutionDocument::new(
        version,
        project_id,
        requested_native_id.to_owned(),
        PlannedElementAvailability::Available,
        freshness,
        PlannedElementResolutionStatus::Resolved,
        Some(planned_element),
    ))
}

fn planned_realization_state(
    node: &robot_plan::PlannedNodeView,
    freshness: PlannedElementFreshness,
) -> PlannedElementRealizationState {
    if matches!(
        node.lifecycle,
        IntentLifecycle::Withdrawn | IntentLifecycle::NotApplicable | IntentLifecycle::Superseded
    ) {
        return PlannedElementRealizationState::NotApplicable;
    }
    if node.lifecycle != IntentLifecycle::Accepted {
        return PlannedElementRealizationState::NotEvaluated;
    }
    match node.resolution_status.as_str() {
        "unmapped" => PlannedElementRealizationState::Unspecified,
        "missing" => PlannedElementRealizationState::Missing,
        "matched" => PlannedElementRealizationState::Realized,
        "ambiguous" => PlannedElementRealizationState::Ambiguous,
        "overlap" => PlannedElementRealizationState::Overlap,
        "composed" => PlannedElementRealizationState::Composed,
        "stale" => PlannedElementRealizationState::Stale,
        "not_applicable" => PlannedElementRealizationState::NotApplicable,
        "indeterminate"
            if node.primary_realization.as_ref().is_some_and(|primary| {
                primary.candidate_ids.len() == 1 && primary.overlap_plan_ids.is_empty()
            }) =>
        {
            match freshness {
                PlannedElementFreshness::Current => PlannedElementRealizationState::Realized,
                PlannedElementFreshness::Stale => PlannedElementRealizationState::Stale,
                PlannedElementFreshness::Indeterminate => {
                    PlannedElementRealizationState::Indeterminate
                }
            }
        }
        _ => PlannedElementRealizationState::Indeterminate,
    }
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

    fn planned_fixture() -> (tempfile::TempDir, std::path::PathBuf, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        let metadata = root.path().join("elements.project.json");
        let scaffold = root.path().join("elements.scaffold.jsonl");
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:current"}"#,
        )
        .unwrap();
        fs::write(
            &scaffold,
            "{\"record_type\":\"element\",\"id\":\"el:api\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/api.rs\"}}\n",
        )
        .unwrap();
        fs::write(
            root.path().join("elements.intent.jsonl"),
            concat!(
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:1\",\"planned_element_id\":\"plan:api\",\"revision\":1,\"content_witness\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:current\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"proposed\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"el:api\"},\"realization_binding_revision_id\":\"binding:api:1\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:2\",\"planned_element_id\":\"plan:api\",\"revision\":2,\"content_witness\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"recorded_at\":\"2026-07-23T01:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:current\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"el:api\"},\"realization_binding_revision_id\":\"binding:api:2\"}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:legacy\",\"provenance\":\"declared\",\"project_id\":\"project:current\",\"name\":\"Legacy\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"legacy\",\"element_ids\":[\"el:api\"]}]}\n",
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, metadata, context)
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
        assert_eq!(document.capabilities().len(), 2);
        assert!(document.capabilities().iter().all(|item| item.read_only));
        assert_eq!(
            document.capabilities()[0].contract_version.as_str(),
            "elements.change-resolution/1.0"
        );
        assert_eq!(
            document.capabilities()[1].operation.as_str(),
            "planned_element.resolve"
        );
        assert_eq!(
            document.capabilities()[1].contract_version.as_str(),
            "elements.planned-element-resolution/1.0"
        );
        fs::write(&ledger, "{broken\n").unwrap();
        assert!(capabilities(&metadata, &ledger).is_err());
    }

    #[test]
    fn planned_element_resolution_returns_current_revision_and_singular_realization() {
        let (_root, metadata, context) = planned_fixture();
        let document = planned_element_resolution_document(
            &context,
            &metadata,
            "plan:api",
            Some(&ProjectId::new("project:current").unwrap()),
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            document.resolution(),
            PlannedElementResolutionStatus::Resolved
        );
        assert_eq!(
            document.availability(),
            PlannedElementAvailability::Available
        );
        let fact = document.planned_element().unwrap();
        assert_eq!(fact.native_id.as_str(), "plan:api");
        assert_eq!(fact.current_revision.id.as_str(), "plan-revision:api:2");
        assert_eq!(fact.current_revision.revision, 2);
        assert_eq!(
            fact.current_revision.content_witness.as_str(),
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(fact.lifecycle, IntentLifecycle::Accepted);
        assert_eq!(fact.applicability, PlannedElementApplicability::Applicable);
        assert_eq!(
            fact.realization_state,
            PlannedElementRealizationState::Realized
        );
        assert_eq!(
            fact.observed_element_id.as_ref().unwrap().as_str(),
            "el:api"
        );
        assert_eq!(
            fact.realization_binding_revision_id
                .as_ref()
                .unwrap()
                .as_str(),
            "binding:api:2"
        );
    }

    #[test]
    fn planned_element_resolution_degrades_deterministically() {
        let (_root, metadata, context) = planned_fixture();
        let cases = [
            (
                "plan:missing",
                None,
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Missing,
            ),
            (
                "",
                None,
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Malformed,
            ),
            (
                "plan:legacy",
                None,
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Incompatible,
            ),
            (
                "plan:api",
                Some(ProjectId::new("project:other").unwrap()),
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Incompatible,
            ),
        ];
        for (id, requested_project, freshness, expected) in cases {
            let document = planned_element_resolution_document(
                &context,
                &metadata,
                id,
                requested_project.as_ref(),
                &IntentEvaluationOptions::default(),
                freshness,
            )
            .unwrap();
            assert_eq!(document.resolution(), expected, "id={id:?}");
            assert!(document.planned_element().is_none());
        }

        let stale = planned_element_resolution_document(
            &context,
            &metadata,
            "plan:api",
            None,
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Stale,
        )
        .unwrap();
        assert_eq!(
            stale.planned_element().unwrap().realization_state,
            PlannedElementRealizationState::Stale
        );
        assert!(
            stale
                .planned_element()
                .unwrap()
                .observed_element_id
                .is_none()
        );
    }

    #[test]
    fn unavailable_and_malformed_intent_do_not_become_missing_plans() {
        let (root, metadata, context) = planned_fixture();
        let unavailable_root = tempfile::tempdir().unwrap();
        let unavailable_scaffold = unavailable_root.path().join("elements.scaffold.jsonl");
        fs::write(&unavailable_scaffold, "").unwrap();
        let unavailable_context =
            DatasetContext::load(Some(&unavailable_scaffold), unavailable_root.path()).unwrap();
        let unavailable = planned_element_resolution_document(
            &unavailable_context,
            &metadata,
            "plan:api",
            None,
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            unavailable.resolution(),
            PlannedElementResolutionStatus::Unavailable
        );
        assert_eq!(
            unavailable.availability(),
            PlannedElementAvailability::Unavailable
        );

        fs::write(root.path().join("elements.intent.jsonl"), "{broken\n").unwrap();
        let malformed = planned_element_resolution_document(
            &context,
            &metadata,
            "plan:api",
            None,
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            malformed.resolution(),
            PlannedElementResolutionStatus::Malformed
        );
        assert_eq!(
            malformed.availability(),
            PlannedElementAvailability::Available
        );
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
