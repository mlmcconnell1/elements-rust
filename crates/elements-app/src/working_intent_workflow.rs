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
        accept_intent_pin, pin_intent_view, reproduce_intent_pin,
    },
    v8_reconciliation::{
        V8BatchPageRequest, V8BatchResponse, V8ReconciliationReport,
        planned_correspondences_for_view, reconcile_selected_view, resolve_v8_correspondence_batch,
    },
    working_intent::{WorkingIntentSnapshot, WorkingIntentWorkspace},
};

pub const WORKING_INTENT_VIEW_REQUEST_SCHEMA: &str = "elements.working-intent.view.request/1.0";
pub const WORKING_INTENT_VIEW_RESPONSE_SCHEMA: &str = "elements.working-intent.view.response/1.0";
pub const WORKING_INTENT_DERIVE_REQUEST_SCHEMA: &str = "elements.working-intent.derive.request/1.0";
pub const WORKING_INTENT_DERIVE_RESPONSE_SCHEMA: &str =
    "elements.working-intent.derive.response/1.0";
pub const WORKING_INTENT_RESOLVE_REQUEST_SCHEMA: &str =
    "elements.working-intent.resolve.request/1.0";
pub const WORKING_INTENT_RESOLVE_RESPONSE_SCHEMA: &str =
    "elements.working-intent.resolve.response/1.0";
pub const WORKING_INTENT_BATCH_REQUEST_SCHEMA: &str =
    "elements.working-intent.resolve-batch.request/1.0";
pub const WORKING_INTENT_BATCH_RESPONSE_SCHEMA: &str =
    "elements.working-intent.resolve-batch.response/1.0";
pub const WORKING_INTENT_RECONCILE_REQUEST_SCHEMA: &str =
    "elements.working-intent.reconcile.request/1.0";
pub const WORKING_INTENT_RECONCILE_RESPONSE_SCHEMA: &str =
    "elements.working-intent.reconcile.response/1.0";
pub const WORKING_INTENT_PIN_REQUEST_SCHEMA: &str = "elements.working-intent.pin.request/1.0";
pub const WORKING_INTENT_PIN_RESPONSE_SCHEMA: &str = "elements.working-intent.pin.response/1.0";
pub const WORKING_INTENT_ACCEPT_REQUEST_SCHEMA: &str = "elements.working-intent.accept.request/1.0";
pub const WORKING_INTENT_ACCEPT_RESPONSE_SCHEMA: &str =
    "elements.working-intent.accept.response/1.0";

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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentResolveRequest {
    pub intent_element_id: V6Identity,
    pub applicability: ApplicabilityContext,
    pub observed: V8ObservedState,
    #[serde(default)]
    pub options: V8ResolutionOptions,
    #[serde(default)]
    pub view: WorkingIntentViewRequest,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentBatchRequest {
    pub applicability: ApplicabilityContext,
    pub observed: V8ObservedState,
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
    pub observed: V8ObservedState,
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
    request: &AsBuiltWorkingDerivationRequest,
    save: bool,
) -> Result<WorkingIntentDeriveResponse, MachineError> {
    let plan = crate::as_built_working::plan_as_built_working_intent(repository_root, request)?;
    let saved = save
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
    let planned = planned_correspondences_for_view(&view, &request.applicability)
        .into_iter()
        .find(|planned| planned.intent_element_id == request.intent_element_id)
        .ok_or_else(|| not_found("intent element", request.intent_element_id.as_str()))?;
    let result = resolve_v8_correspondence(&view, &planned, &request.observed, &request.options)
        .map_err(|error| invalid(error.to_string()))?;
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
    let planned = planned_correspondences_for_view(&view, &request.applicability);
    let response = resolve_v8_correspondence_batch(
        &view,
        &planned,
        &request.observed,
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
    let report = reconcile_selected_view(
        &view,
        &request.applicability,
        &request.observed,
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
        let witness = match &request.version {
            Some(IntentVersionSelection::Pinned { witness, .. }) => witness.clone(),
            _ => return Err(invalid("pinned intent views require version.mode=pinned")),
        };
        return reproduce_intent_pin(repository_root, pin_id, &witness);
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
        ContentWitness, IntentScope, V8_INTENT_ELEMENT_SCHEMA_VERSION, V8IntentElement,
        WorkingIntentLifecycle,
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
}
