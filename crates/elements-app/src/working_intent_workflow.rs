//! Transport-neutral Specification 8 working-intent operations.
//!
//! This adapter owns repository discovery and request shaping for the live
//! working-intent surface.  The evaluator, view compositor, and pin store stay
//! authoritative in their existing modules; transports only select one of
//! these operations and serialize the result.

#![allow(clippy::missing_errors_doc)]

use std::{fs, path::Path};

use elements_core::{
    V8ObservedState, V8ResolutionOptions,
    intent_view::{EffectiveIntentView, IntentViewRequest, RootBindingInput, compose_intent_view},
    resolve_v8_correspondence,
};
use elements_schema::{
    ApplicabilityContext, IntentScope, IntentVersionSelection, V6Identity, V6Record,
    V8CorrespondenceResult,
};
use serde::{Deserialize, Serialize};

use crate::{
    ErrorKind, MachineError,
    as_built_working::{AsBuiltWorkingDerivationPlan, AsBuiltWorkingDerivationRequest},
    intent_pinning::{
        IntentAcceptanceRecord, IntentAcceptanceRequest, IntentPinProvenance, IntentPinReceipt,
        accept_intent_pin, pin_intent_view, reproduce_selected_intent_pin,
    },
    v8_reconciliation::{
        V8BatchPageRequest, V8BatchResponse, V8ReconciliationReport,
        planned_correspondences_for_repository_view, reconcile_v8, resolve_v8_correspondence_batch,
    },
    working_intent::{WorkingIntentSnapshot, WorkingIntentWorkspace},
};

pub const WORKING_INTENT_VIEW_REQUEST_SCHEMA: &str = "elements.working-intent.view.request/1.0";
pub const WORKING_INTENT_VIEW_RESPONSE_SCHEMA: &str = "elements.working-intent.view.response/1.0";
pub const WORKING_INTENT_DERIVE_REQUEST_SCHEMA: &str = "elements.working-intent.derive.request/1.0";
pub const WORKING_INTENT_DERIVE_RESPONSE_SCHEMA: &str =
    "elements.working-intent.derive.response/1.0";
pub const WORKING_INTENT_RESOLVE_REQUEST_SCHEMA: &str =
    "elements.working-intent.resolve.request/1.1";
pub const WORKING_INTENT_RESOLVE_RESPONSE_SCHEMA: &str =
    "elements.working-intent.resolve.response/1.0";
pub const WORKING_INTENT_BATCH_REQUEST_SCHEMA: &str =
    "elements.working-intent.resolve-batch.request/1.1";
pub const WORKING_INTENT_BATCH_RESPONSE_SCHEMA: &str =
    "elements.working-intent.resolve-batch.response/1.0";
pub const WORKING_INTENT_RECONCILE_REQUEST_SCHEMA: &str =
    "elements.working-intent.reconcile.request/1.1";
pub const WORKING_INTENT_RECONCILE_RESPONSE_SCHEMA: &str =
    "elements.working-intent.reconcile.response/1.0";
pub const WORKING_INTENT_PIN_REQUEST_SCHEMA: &str = "elements.working-intent.pin.request/1.0";
pub const WORKING_INTENT_PIN_RESPONSE_SCHEMA: &str = "elements.working-intent.pin.response/1.0";
pub const WORKING_INTENT_ACCEPT_REQUEST_SCHEMA: &str = "elements.working-intent.accept.request/1.0";
pub const WORKING_INTENT_ACCEPT_RESPONSE_SCHEMA: &str =
    "elements.working-intent.accept.response/1.0";

/// Selects observation evidence owned by the repository-backed Elements
/// session.  The selector is deliberately closed: callers cannot smuggle
/// refresh, authority, or projection choices into a read operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentObservationSelector {
    pub source: WorkingIntentObservationSource,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum WorkingIntentObservationSource {
    RepositoryCurrent,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentViewRequest {
    #[serde(default)]
    pub version: Option<IntentVersionSelection>,
    #[serde(default)]
    pub scope: Option<IntentScope>,
    #[serde(default)]
    pub include_history: bool,
    /// Pin identity is explicit because a pin is an object, not an element revision.
    #[serde(default)]
    pub pin_id: Option<V6Identity>,
}

/// Canonical derive request shared by CLI, session, and provider transports.
///
/// `save` belongs to the logical operation contract because it changes the
/// operation from a read-only preview into a write to working-intent storage.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentDeriveRequest {
    pub request: AsBuiltWorkingDerivationRequest,
    #[serde(default)]
    pub save: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentResolveRequest {
    pub intent_element_id: V6Identity,
    pub applicability: ApplicabilityContext,
    #[serde(default)]
    pub observed: Option<V8ObservedState>,
    #[serde(default)]
    pub observation: Option<WorkingIntentObservationSelector>,
    #[serde(default)]
    pub options: V8ResolutionOptions,
    #[serde(default)]
    pub view: WorkingIntentViewRequest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentBatchRequest {
    pub applicability: ApplicabilityContext,
    #[serde(default)]
    pub observed: Option<V8ObservedState>,
    #[serde(default)]
    pub observation: Option<WorkingIntentObservationSelector>,
    #[serde(default)]
    pub options: V8ResolutionOptions,
    #[serde(default)]
    pub page: V8BatchPageRequest,
    #[serde(default)]
    pub view: WorkingIntentViewRequest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentReconcileRequest {
    pub applicability: ApplicabilityContext,
    #[serde(default)]
    pub observed: Option<V8ObservedState>,
    #[serde(default)]
    pub observation: Option<WorkingIntentObservationSelector>,
    #[serde(default)]
    pub options: V8ResolutionOptions,
    #[serde(default)]
    pub page: V8BatchPageRequest,
    #[serde(default)]
    pub root_bindings: RootBindingInput,
    #[serde(default)]
    pub view: WorkingIntentViewRequest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentPinRequest {
    #[serde(default)]
    pub view: WorkingIntentViewRequest,
    pub provenance: IntentPinProvenance,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentAcceptRequest {
    #[serde(flatten)]
    pub acceptance: IntentAcceptanceRequest,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentViewResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub view: EffectiveIntentView,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentDeriveResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub plan: AsBuiltWorkingDerivationPlan,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub saved: Option<WorkingIntentSnapshot>,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentResolveResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub view_witness: String,
    pub result: V8CorrespondenceResult,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentBatchResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub response: V8BatchResponse,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentReconcileResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub report: V8ReconciliationReport,
}

pub fn view(
    repository_root: &Path,
    request: &WorkingIntentViewRequest,
) -> Result<WorkingIntentViewResponse, MachineError> {
    Ok(WorkingIntentViewResponse {
        schema_version: WORKING_INTENT_VIEW_RESPONSE_SCHEMA,
        operation: "intent.view",
        view: select_view(repository_root, request)?,
    })
}

pub fn derive(
    repository_root: &Path,
    request: &WorkingIntentDeriveRequest,
) -> Result<WorkingIntentDeriveResponse, MachineError> {
    let plan =
        crate::as_built_working::plan_as_built_working_intent(repository_root, &request.request)?;
    let saved = request
        .save
        .then(|| crate::as_built_working::save_as_built_working_intent(repository_root, &plan))
        .transpose()?;
    Ok(WorkingIntentDeriveResponse {
        schema_version: WORKING_INTENT_DERIVE_RESPONSE_SCHEMA,
        operation: "intent.derive",
        plan,
        saved,
    })
}

pub fn resolve(
    repository_root: &Path,
    request: &WorkingIntentResolveRequest,
) -> Result<WorkingIntentResolveResponse, MachineError> {
    let view = select_view(repository_root, &request.view)?;
    let mut matching = planned_correspondences_for_repository_view(
        repository_root,
        &view,
        &request.applicability,
    )?
    .into_iter()
    .filter(|planned| planned.intent_element_id == request.intent_element_id);
    let planned = matching
        .next()
        .ok_or_else(|| not_found("intent element", request.intent_element_id.as_str()))?;
    if matching.next().is_some() {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            format!(
                "intent element {} has multiple retained correspondences; use correspondence.resolve_batch",
                request.intent_element_id
            ),
            false,
        ));
    }
    let observed = select_observed_state(
        repository_root,
        &request.applicability,
        request.observed.as_ref(),
        request.observation,
    )?;
    let result = resolve_v8_correspondence(&view, &planned, &observed, &request.options)
        .map_err(|error| MachineError::from(elements_core::DomainError::from(error)))?;
    Ok(WorkingIntentResolveResponse {
        schema_version: WORKING_INTENT_RESOLVE_RESPONSE_SCHEMA,
        operation: "correspondence.resolve",
        view_witness: view.view_witness.clone(),
        result,
    })
}

pub fn resolve_batch(
    repository_root: &Path,
    request: &WorkingIntentBatchRequest,
) -> Result<WorkingIntentBatchResponse, MachineError> {
    let view = select_view(repository_root, &request.view)?;
    let planned = planned_correspondences_for_repository_view(
        repository_root,
        &view,
        &request.applicability,
    )?;
    let observed = select_observed_state(
        repository_root,
        &request.applicability,
        request.observed.as_ref(),
        request.observation,
    )?;
    let response = resolve_v8_correspondence_batch(
        &view,
        &planned,
        &observed,
        &request.options,
        &request.page,
    )?;
    Ok(WorkingIntentBatchResponse {
        schema_version: WORKING_INTENT_BATCH_RESPONSE_SCHEMA,
        operation: "correspondence.resolve_batch",
        response,
    })
}

pub fn reconcile(
    repository_root: &Path,
    request: &WorkingIntentReconcileRequest,
) -> Result<WorkingIntentReconcileResponse, MachineError> {
    let view = select_view(repository_root, &request.view)?;
    let planned = planned_correspondences_for_repository_view(
        repository_root,
        &view,
        &request.applicability,
    )?;
    let observed = select_observed_state(
        repository_root,
        &request.applicability,
        request.observed.as_ref(),
        request.observation,
    )?;
    let report = reconcile_v8(
        &view,
        &planned,
        &observed,
        &request.options,
        &request.page,
        &request.root_bindings,
    )?;
    Ok(WorkingIntentReconcileResponse {
        schema_version: WORKING_INTENT_RECONCILE_RESPONSE_SCHEMA,
        operation: "reconcile",
        report,
    })
}

fn select_observed_state(
    repository_root: &Path,
    applicability: &ApplicabilityContext,
    explicit: Option<&V8ObservedState>,
    selector: Option<WorkingIntentObservationSelector>,
) -> Result<V8ObservedState, MachineError> {
    match (explicit, selector) {
        (Some(_), Some(_)) => Err(MachineError::new(
            ErrorKind::InvalidInput,
            "working-intent request must choose either observed or observation, not both",
            false,
        )),
        (Some(observed), None) => Ok(observed.clone()),
        (
            None,
            Some(WorkingIntentObservationSelector {
                source: WorkingIntentObservationSource::RepositoryCurrent,
            }),
        ) => crate::v8_reconciliation::repository_current_observed_state(
            repository_root,
            applicability,
        ),
        (None, None) => Err(MachineError::new(
            ErrorKind::InvalidInput,
            "working-intent request requires observed or observation.source=repository_current",
            false,
        )),
    }
}

pub fn pin(
    repository_root: &Path,
    request: &WorkingIntentPinRequest,
) -> Result<IntentPinReceipt, MachineError> {
    let view = select_view(repository_root, &request.view)?;
    pin_intent_view(repository_root, &view, request.provenance.clone())
}

pub fn accept(
    repository_root: &Path,
    request: &WorkingIntentAcceptRequest,
) -> Result<IntentAcceptanceRecord, MachineError> {
    accept_intent_pin(repository_root, &request.acceptance)
}

fn select_view(
    repository_root: &Path,
    request: &WorkingIntentViewRequest,
) -> Result<EffectiveIntentView, MachineError> {
    if let Some(pin_id) = &request.pin_id {
        let Some(selection @ IntentVersionSelection::Pinned { .. }) = &request.version else {
            return Err(invalid("pinned intent views require version.mode=pinned"));
        };
        return reproduce_selected_intent_pin(repository_root, pin_id, selection);
    }
    if matches!(request.version, Some(IntentVersionSelection::Pinned { .. })) {
        return Err(invalid(
            "pinned intent views require an explicit pin_id selector",
        ));
    }
    let records = read_v6_records(repository_root)?;
    let mut sources = crate::v8_reconciliation::legacy_v6_intent_sources(&records)?;
    let workspace = WorkingIntentWorkspace::load(repository_root)?;
    sources.push(workspace.source());
    compose_intent_view(
        &sources,
        &IntentViewRequest {
            version: request.version.clone(),
            scope: request.scope.clone(),
            include_history: request.include_history,
        },
    )
    .map_err(|error| invalid(format!("compose working intent view: {error}")))
}

fn read_v6_records(repository_root: &Path) -> Result<Vec<V6Record>, MachineError> {
    let path = repository_root.join(crate::change_provider::DEFAULT_V6_RECORDS);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(crate::io_machine_error(
                "read v6 intent records",
                &path,
                &error,
            ));
        }
    };
    std::str::from_utf8(&bytes)
        .map_err(|error| invalid(format!("v6 intent records are not UTF-8: {error}")))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
        .map(|(line, value)| {
            serde_json::from_str(value).map_err(|error| {
                invalid(format!(
                    "decode v6 intent record line {}: {error}",
                    line + 1
                ))
            })
        })
        .collect()
}

fn not_found(kind: &str, id: &str) -> MachineError {
    MachineError::new(
        ErrorKind::NotFound,
        format!("{kind} {id} was not found"),
        false,
    )
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        ContentWitness, IntentScope, PlannedCorrespondence, PlannedCorrespondenceRevision,
        V8_INTENT_ELEMENT_SCHEMA_VERSION, V8Finding, V8IntentElement, WorkingIntentLifecycle,
        compute_planned_correspondence_witness,
    };
    use serde_json::json;
    use tempfile::tempdir;

    fn element() -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: V6Identity::new("intent:service").unwrap(),
            revision_id: V6Identity::new("revision:service:1").unwrap(),
            content_witness: Some(
                ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            ),
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: V6Identity::new("semantic/service").unwrap(),
            name: Some("service".into()),
            repo_relative_path: Some(V6Identity::new("src/service.rs").unwrap()),
            language: Some(V6Identity::new("rust").unwrap()),
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: json!({"purpose":"test"}),
            recorded_at: "2026-08-19T00:00:00Z".into(),
            extensions: std::collections::BTreeMap::default(),
        }
    }

    fn retained_v7(path: &str) -> PlannedCorrespondenceRevision {
        let record: PlannedCorrespondence = serde_json::from_value(json!({
            "schema_version": "elements.planned-correspondence/1.0",
            "record_type": "planned_correspondence",
            "planned_correspondence_id": "planned:retained-service",
            "planned_assertion_id": "intent:service",
            "applicability": {"project_id": "project:test"},
            "match": {
                "element_kind": "semantic/service",
                "repo_relative_path": path,
                "language": "rust"
            }
        }))
        .unwrap();
        PlannedCorrespondenceRevision {
            record_type: "planned_correspondence_revision".into(),
            schema_version: "elements.planned-correspondence/1.0".into(),
            planned_correspondence_id: record.planned_correspondence_id.clone(),
            revision_id: V6Identity::new("revision:retained-service:1").unwrap(),
            revision: 1,
            content_witness: compute_planned_correspondence_witness(&record).unwrap(),
            previous_revision_id: None,
            previous_content_witness: None,
            record,
        }
    }

    fn derive_request(save: bool) -> WorkingIntentDeriveRequest {
        WorkingIntentDeriveRequest {
            request: serde_json::from_value(json!({
                "schema_version": "elements.as-built-working-derivation/1.0",
                "derivation_id": "derivation:transport-test",
                "policy": {
                    "policy_id": "policy:as-built",
                    "policy_version": "policy:as-built:1",
                    "source_scope": {
                        "scope_id": "scope:source",
                        "production_sources": "include",
                        "tests": "exclude",
                        "generated_code": "exclude",
                        "third_party_code": "exclude",
                        "unsupported_languages": "omit"
                    }
                }
            }))
            .unwrap(),
            save,
        }
    }

    #[test]
    fn view_reads_working_intent_without_accepted_authority() {
        let root = tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::in_memory(root.path(), [element()]).unwrap();
        let snapshot = workspace.snapshot();
        workspace.replace_all(vec![element()]).unwrap();
        let response = view(root.path(), &WorkingIntentViewRequest::default()).unwrap();
        assert_eq!(response.view.elements.len(), 1);
        assert_eq!(
            response.view.elements[0].lifecycle,
            WorkingIntentLifecycle::Working
        );
        assert!(!snapshot.content_witness.is_empty());
    }

    #[test]
    fn derive_request_carries_the_write_selector_and_preview_remains_write_free() {
        let root = tempdir().unwrap();
        let request = derive_request(false);
        let encoded = serde_json::to_value(&request).unwrap();
        assert_eq!(encoded["save"], false);
        assert!(encoded.get("request").is_some());

        let preview = derive(root.path(), &request).unwrap();
        assert!(preview.saved.is_none());
        assert!(
            !root
                .path()
                .join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE)
                .exists()
        );

        let saved = derive(root.path(), &derive_request(true)).unwrap();
        assert!(saved.saved.is_some());
        assert!(
            root.path()
                .join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE)
                .exists()
        );
    }

    #[test]
    fn resolve_batch_operation_uses_retained_unpinned_v7_without_mutating_it() {
        let root = tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::in_memory(root.path(), [element()]).unwrap();
        workspace.replace_all(vec![element()]).unwrap();
        let retained = retained_v7("src/retained-service.rs");
        let retained_path = root
            .path()
            .join(crate::planned_correspondence_gate::DEFAULT_PLANNED_CORRESPONDENCE_STORE);
        fs::write(
            &retained_path,
            format!("{}\n", serde_json::to_string(&retained).unwrap()),
        )
        .unwrap();
        let retained_before = fs::read(&retained_path).unwrap();
        let observed = serde_json::from_value(json!({
            "greenfield": false,
            "coverage": "complete",
            "elements": [{
                "schema_version": "elements.graph/2.0",
                "record_type": "observed_element",
                "id": "observed:retained-service",
                "revision_id": "observed-revision:retained-service:1",
                "element_kind": "semantic/service",
                "content_witness": format!("sha256:{}", "b".repeat(64)),
                "semantic_locator": {
                    "repo_relative_path": "src/retained-service.rs",
                    "language": "rust"
                },
                "snapshot": {
                    "snapshot_id": "snapshot:test",
                    "content_witness": format!("sha256:{}", "c".repeat(64)),
                    "observed_at": "2026-08-19T00:00:00Z",
                    "provider_id": "provider:test"
                },
                "applicability": {"project_id": "project:test"},
                "provenance": {"kind": "observed", "actor": "provider:test"},
                "recorded_at": "2026-08-19T00:00:00Z"
            }]
        }))
        .unwrap();
        let response = resolve_batch(
            root.path(),
            &WorkingIntentBatchRequest {
                applicability: serde_json::from_value(json!({"project_id": "project:test"}))
                    .unwrap(),
                observed: Some(observed),
                observation: None,
                options: V8ResolutionOptions::default(),
                page: V8BatchPageRequest::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap();

        assert_eq!(response.response.counts.total, 1);
        assert_eq!(response.response.results[0].finding, V8Finding::Matched);
        assert_eq!(fs::read(retained_path).unwrap(), retained_before);
    }

    #[test]
    fn resolve_batch_repository_current_selects_persisted_observation_read_only() {
        let root = tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::in_memory(root.path(), [element()]).unwrap();
        workspace.replace_all(vec![element()]).unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(
            root.path().join("src/service.go"),
            "package service\n\ntype Service struct{}\n",
        )
        .unwrap();
        let mut registry = elements_core::registry::Registry::new();
        let scaffold = crate::scaffold::generate(
            root.path(),
            &crate::scaffold::ScaffoldOptions::default(),
            &crate::scaffold::default_extractors(),
            &mut registry,
        )
        .unwrap();
        let elements = root
            .path()
            .join(crate::scaffold::DEFAULT_OBSERVATIONS_OUTPUT);
        fs::create_dir_all(elements.parent().unwrap()).unwrap();
        crate::scaffold::write_artifact(
            &scaffold,
            &root.path().join(crate::scaffold::DEFAULT_OUTPUT),
        )
        .unwrap();
        fs::write(&elements, scaffold.to_semantic_jsonl().unwrap()).unwrap();
        let project_id = scaffold
            .semantic_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value.applicability.project_id.clone()),
                _ => None,
            })
            .unwrap();
        let before = fs::read(&elements).unwrap();

        let applicability = ApplicabilityContext {
            project_id,
            ..serde_json::from_value(json!({"project_id": "project:test"})).unwrap()
        };
        let current_before = crate::v8_reconciliation::repository_current_observed_state(
            root.path(),
            &applicability,
        )
        .unwrap();
        assert_eq!(
            current_before.coverage,
            elements_schema::ObservationCoverage::Partial
        );
        assert!(current_before.snapshot.is_some());
        fs::write(
            root.path().join("src/service.go"),
            "package service\n\ntype Service struct{}\n\n// changed after scaffold\n",
        )
        .unwrap();
        let current = crate::v8_reconciliation::repository_current_observed_state(
            root.path(),
            &applicability,
        )
        .unwrap();
        assert_eq!(
            current.coverage,
            elements_schema::ObservationCoverage::Stale
        );
        let response = resolve_batch(
            root.path(),
            &WorkingIntentBatchRequest {
                applicability,
                observed: None,
                observation: Some(WorkingIntentObservationSelector {
                    source: WorkingIntentObservationSource::RepositoryCurrent,
                }),
                options: V8ResolutionOptions::default(),
                page: V8BatchPageRequest::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap();

        assert_eq!(response.response.counts.total, 1);
        assert_eq!(response.response.results[0].finding, V8Finding::Unknown);
        assert_eq!(fs::read(elements).unwrap(), before);
    }

    #[test]
    fn observation_selector_is_closed_and_cannot_be_combined_with_explicit_state() {
        let selector: WorkingIntentObservationSelector =
            serde_json::from_value(json!({"source": "repository_current"})).unwrap();
        assert_eq!(
            selector,
            WorkingIntentObservationSelector {
                source: WorkingIntentObservationSource::RepositoryCurrent,
            }
        );
        assert!(
            serde_json::from_value::<WorkingIntentObservationSelector>(json!({
                "source": "repository_current",
                "refresh": true
            }))
            .is_err()
        );
    }

    #[test]
    fn resolve_operation_preserves_typed_unavailable_v7_pin_failure() {
        let root = tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::in_memory(root.path(), [element()]).unwrap();
        workspace.replace_all(vec![element()]).unwrap();
        let mut retained = retained_v7("src/retained-service.rs");
        retained.record.planned_assertion_revision_id =
            Some(V6Identity::new("revision:service:missing").unwrap());
        retained.record.planned_assertion_witness = element().content_witness;
        retained.content_witness =
            compute_planned_correspondence_witness(&retained.record).unwrap();
        let retained_path = root
            .path()
            .join(crate::planned_correspondence_gate::DEFAULT_PLANNED_CORRESPONDENCE_STORE);
        fs::write(
            retained_path,
            format!("{}\n", serde_json::to_string(&retained).unwrap()),
        )
        .unwrap();

        let error = resolve(
            root.path(),
            &WorkingIntentResolveRequest {
                intent_element_id: V6Identity::new("intent:service").unwrap(),
                applicability: serde_json::from_value(json!({"project_id": "project:test"}))
                    .unwrap(),
                observed: Some(V8ObservedState::complete(Vec::new())),
                observation: None,
                options: V8ResolutionOptions::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap_err();

        assert_eq!(error.kind, ErrorKind::NotFound);
    }

    #[test]
    fn view_rejects_a_pinned_version_naming_an_unrelated_revision() {
        let root = tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::in_memory(root.path(), [element()]).unwrap();
        workspace.replace_all(vec![element()]).unwrap();
        let pin = pin(
            root.path(),
            &WorkingIntentPinRequest {
                view: WorkingIntentViewRequest::default(),
                provenance: crate::intent_pinning::IntentPinProvenance {
                    actor: V6Identity::new("agent:test").unwrap(),
                    pinned_at: V6Identity::new("2026-08-19T00:01:00Z").unwrap(),
                },
            },
        )
        .unwrap();
        let error = view(
            root.path(),
            &WorkingIntentViewRequest {
                version: Some(IntentVersionSelection::Pinned {
                    revision_id: V6Identity::new("intent-pin:unrelated").unwrap(),
                    witness: pin.view_witness,
                    object_id: Some(pin.object_id),
                }),
                pin_id: Some(pin.pin_id),
                ..WorkingIntentViewRequest::default()
            },
        )
        .unwrap_err();

        assert_eq!(error.kind, ErrorKind::Conflict);
        assert!(error.message.contains("revision mismatch"));
    }
}
