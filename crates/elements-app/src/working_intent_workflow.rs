//! Transport-neutral Specification 8 working-intent operations.
//!
//! This adapter owns repository discovery and request shaping for the live
//! working-intent surface.  The evaluator, view compositor, and pin store stay
//! authoritative in their existing modules; transports only select one of
//! these operations and serialize the result.

#![allow(clippy::missing_errors_doc)]

use std::{collections::BTreeMap, path::Path};

use elements_core::{
    V8ObservedState, V8ResolutionOptions,
    intent_view::{EffectiveIntentView, IntentViewRequest, RootBindingInput, compose_intent_view},
    resolve_v8_correspondence,
};
use elements_schema::{
    ApplicabilityContext, ContentWitness, IntentScope, IntentVersionSelection, V6Identity,
    V8CorrespondenceResult,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    as_built_working::{AsBuiltWorkingDerivationPlan, AsBuiltWorkingDerivationRequest},
    intent_pinning::{
        IntentAcceptanceRecord, IntentAcceptanceRequest, IntentPinProvenance, IntentPinReceipt,
        accept_intent_pin, pin_intent_view, reproduce_selected_intent_pin,
    },
    v8_reconciliation::{
        V8_RECONCILIATION_BATCH_SCHEMA_VERSION, V8BatchCounts, V8BatchPageRequest, V8BatchResponse,
        V8ReconciliationReport, planned_correspondences_for_view, reconcile_v8,
        resolve_v8_correspondence_batch,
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

/// Exact immutable snapshot identity used by chunked intent reads. Both
/// fields are required so a continuation cannot silently move to a different
/// publication that happens to reuse a snapshot ID.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentSnapshotSelector {
    pub snapshot_id: V6Identity,
    pub root_witness: ContentWitness,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentViewPageRequest {
    #[serde(default)]
    pub continuation: Option<String>,
    #[serde(default = "default_view_page_limit")]
    pub limit: u64,
}

const fn default_view_page_limit() -> u64 {
    256
}

impl Default for WorkingIntentViewPageRequest {
    fn default() -> Self {
        Self {
            continuation: None,
            limit: default_view_page_limit(),
        }
    }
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
    /// Select a retained immutable chunked snapshot. If omitted, the current
    /// selected chunked snapshot is used when present.
    #[serde(default)]
    pub snapshot: Option<WorkingIntentSnapshotSelector>,
    /// A page is optional to preserve the historical small-project response.
    #[serde(default)]
    pub page: Option<WorkingIntentViewPageRequest>,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub page: Option<crate::chunked_intent_store::IntentCompositionPage>,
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
    let default_page = WorkingIntentViewPageRequest::default();
    let page_request = request.page.as_ref().unwrap_or(&default_page);
    if (request.page.is_some() || chunked_source(repository_root, request)?.is_some())
        && let Some((page, view)) = select_chunked_page(repository_root, request, page_request)?
    {
        return Ok(WorkingIntentViewResponse {
            schema_version: WORKING_INTENT_VIEW_RESPONSE_SCHEMA,
            operation: "intent.view",
            view,
            page: Some(page),
        });
    }
    let view = select_view(repository_root, request)?;
    Ok(WorkingIntentViewResponse {
        schema_version: WORKING_INTENT_VIEW_RESPONSE_SCHEMA,
        operation: "intent.view",
        view,
        page: None,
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
    if let Some((store, source)) = chunked_source(repository_root, &request.view)? {
        let (view, planned) = find_chunked_correspondence(
            &store,
            &source,
            &request.view,
            &request.intent_element_id,
            &request.applicability,
        )?;
        let observed = select_observed_state(
            repository_root,
            &request.applicability,
            request.observed.as_ref(),
            request.observation,
        )?;
        let result = resolve_v8_correspondence(&view, &planned, &observed, &request.options)
            .map_err(|error| MachineError::from(elements_core::DomainError::from(error)))?;
        return Ok(WorkingIntentResolveResponse {
            schema_version: WORKING_INTENT_RESOLVE_RESPONSE_SCHEMA,
            operation: "correspondence.resolve",
            view_witness: view.view_witness.clone(),
            result,
        });
    }
    let view = select_view(repository_root, &request.view)?;
    let mut matching = planned_correspondences_for_view(&view, &request.applicability)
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
    if let Some((store, source)) = chunked_source(repository_root, &request.view)? {
        let observed = select_observed_state(
            repository_root,
            &request.applicability,
            request.observed.as_ref(),
            request.observation,
        )?;
        let response = resolve_chunked_batch(
            &store,
            &source,
            &request.view,
            &request.applicability,
            &observed,
            &request.options,
            &request.page,
        )?;
        return Ok(WorkingIntentBatchResponse {
            schema_version: WORKING_INTENT_BATCH_RESPONSE_SCHEMA,
            operation: "correspondence.resolve_batch",
            response,
        });
    }
    let view = select_view(repository_root, &request.view)?;
    let planned = planned_correspondences_for_view(&view, &request.applicability);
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
    if let Some((store, source)) = chunked_source(repository_root, &request.view)? {
        let observed = select_observed_state(
            repository_root,
            &request.applicability,
            request.observed.as_ref(),
            request.observation,
        )?;
        let (batch, view) = resolve_chunked_batch_with_view(
            &store,
            &source,
            &request.view,
            &request.applicability,
            &observed,
            &request.options,
            &request.page,
        )?;
        let structure = view.containment_structure_with_bindings(&request.root_bindings);
        return Ok(WorkingIntentReconcileResponse {
            schema_version: WORKING_INTENT_RECONCILE_RESPONSE_SCHEMA,
            operation: "reconcile",
            report: V8ReconciliationReport {
                schema_version: elements_schema::V8_INTENT_VIEW_SCHEMA_VERSION.into(),
                view_witness: view.view_witness.clone(),
                structure,
                batch,
            },
        });
    }
    let view = select_view(repository_root, &request.view)?;
    let planned = planned_correspondences_for_view(&view, &request.applicability);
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

fn core_view_request(request: &WorkingIntentViewRequest) -> IntentViewRequest {
    IntentViewRequest {
        version: request.version.clone(),
        scope: request.scope.clone(),
        include_history: request.include_history,
    }
}

fn chunked_source(
    repository_root: &Path,
    request: &WorkingIntentViewRequest,
) -> Result<
    Option<(
        crate::chunked_intent_store::ChunkedIntentStore,
        crate::chunked_intent_store::IndexedIntentSource,
    )>,
    MachineError,
> {
    if request.pin_id.is_some()
        || matches!(request.version, Some(IntentVersionSelection::Pinned { .. }))
    {
        return Ok(None);
    }
    let root = repository_root.join(crate::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE);
    if !root.is_dir() {
        return Ok(None);
    }
    let store = crate::chunked_intent_store::ChunkedIntentStore::open(root)?;
    let source = match &request.snapshot {
        Some(selector) => {
            store.source_for_snapshot(&selector.snapshot_id, &selector.root_witness)?
        }
        None => match store.selected_source()? {
            Some(source) => source,
            None => return Ok(None),
        },
    };
    Ok(Some((store, source)))
}

fn view_from_chunked_page(
    source: &crate::chunked_intent_store::IndexedIntentSource,
    page: &crate::chunked_intent_store::IntentCompositionPage,
) -> EffectiveIntentView {
    let mut value_source = source.source.clone();
    value_source.elements.clone_from(&page.elements);
    EffectiveIntentView {
        schema_version: elements_schema::V8_INTENT_VIEW_SCHEMA_VERSION,
        sources: vec![value_source],
        elements: page.elements.clone(),
        history: BTreeMap::new(),
        assembly: page.assembly.clone(),
        conflicts: page.conflicts.clone(),
        roots: page.roots.clone(),
        scope: page.scope.clone(),
        view_witness: page.view_witness.clone(),
    }
}

fn select_chunked_page(
    repository_root: &Path,
    request: &WorkingIntentViewRequest,
    page_request: &WorkingIntentViewPageRequest,
) -> Result<
    Option<(
        crate::chunked_intent_store::IntentCompositionPage,
        EffectiveIntentView,
    )>,
    MachineError,
> {
    let Some((store, source)) = chunked_source(repository_root, request)? else {
        return Ok(None);
    };
    if page_request.limit == 0 {
        return Err(invalid("intent view page limit must be positive"));
    }
    let intent_request = core_view_request(request);
    let first = store.compose_page(
        std::slice::from_ref(&source),
        &intent_request,
        crate::chunked_intent_store::IntentPageRequest {
            offset: 0,
            limit: page_request.limit,
        },
    )?;
    let binding = view_page_binding(&first.view_witness, page_request.limit);
    let offset = decode_offset(
        page_request.continuation.as_deref(),
        "chunked-view",
        &binding,
    )?;
    let mut page = if offset == 0 && page_request.continuation.is_none() {
        first
    } else {
        store.compose_page(
            std::slice::from_ref(&source),
            &intent_request,
            crate::chunked_intent_store::IntentPageRequest {
                offset,
                limit: page_request.limit,
            },
        )?
    };
    page.continuation = page
        .next_offset
        .map(|next| encode_offset("chunked-view", &binding, next));
    let view = view_from_chunked_page(&source, &page);
    Ok(Some((page, view)))
}

fn find_chunked_correspondence(
    store: &crate::chunked_intent_store::ChunkedIntentStore,
    source: &crate::chunked_intent_store::IndexedIntentSource,
    request: &WorkingIntentViewRequest,
    identity: &V6Identity,
    applicability: &ApplicabilityContext,
) -> Result<
    (
        EffectiveIntentView,
        elements_schema::V8PlannedCorrespondence,
    ),
    MachineError,
> {
    let intent_request = core_view_request(request);
    let page_limit = source.manifest.quotas.max_page_items.max(1);
    let mut offset = 0;
    loop {
        let page = store.compose_page(
            std::slice::from_ref(source),
            &intent_request,
            crate::chunked_intent_store::IntentPageRequest {
                offset,
                limit: page_limit,
            },
        )?;
        let view = view_from_chunked_page(source, &page);
        if view
            .elements
            .iter()
            .any(|element| &element.intent_element_id == identity)
        {
            let planned = planned_correspondences_for_view(&view, applicability)
                .into_iter()
                .find(|planned| &planned.intent_element_id == identity)
                .ok_or_else(|| not_found("intent element", identity.as_str()))?;
            return Ok((view, planned));
        }
        let Some(next) = page.next_offset else {
            return Err(not_found("intent element", identity.as_str()));
        };
        offset = next;
    }
}

fn resolve_chunked_batch(
    store: &crate::chunked_intent_store::ChunkedIntentStore,
    source: &crate::chunked_intent_store::IndexedIntentSource,
    request: &WorkingIntentViewRequest,
    applicability: &ApplicabilityContext,
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    page: &V8BatchPageRequest,
) -> Result<V8BatchResponse, MachineError> {
    resolve_chunked_batch_with_view(
        store,
        source,
        request,
        applicability,
        observed,
        options,
        page,
    )
    .map(|(response, _)| response)
}

fn resolve_chunked_batch_with_view(
    store: &crate::chunked_intent_store::ChunkedIntentStore,
    source: &crate::chunked_intent_store::IndexedIntentSource,
    request: &WorkingIntentViewRequest,
    applicability: &ApplicabilityContext,
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    page: &V8BatchPageRequest,
) -> Result<(V8BatchResponse, EffectiveIntentView), MachineError> {
    if page.limit == 0 || page.limit > crate::v8_reconciliation::MAX_V8_BATCH_PAGE {
        return Err(invalid(format!(
            "v8 batch page limit must be between 1 and {}",
            crate::v8_reconciliation::MAX_V8_BATCH_PAGE
        )));
    }
    let intent_request = core_view_request(request);
    let chunk_page_limit = source
        .manifest
        .quotas
        .max_page_items
        .clamp(1, elements_schema::MAX_V8_ELEMENTS as u64);
    let first_page = store.compose_page(
        std::slice::from_ref(source),
        &intent_request,
        crate::chunked_intent_store::IntentPageRequest {
            offset: 0,
            limit: chunk_page_limit,
        },
    )?;
    let first_view = view_from_chunked_page(source, &first_page);
    let binding = batch_page_binding(&first_view, applicability, observed, options, page.limit);
    let offset = decode_offset(page.continuation.as_deref(), "chunked-batch", &binding)?;
    if offset > first_page.total_elements {
        return Err(stale(
            "chunked batch continuation is beyond the selected snapshot",
        ));
    }

    let mut by_finding = BTreeMap::new();
    let mut pinned = 0;
    let mut details = Vec::new();
    let detail_end = offset.saturating_add(page.limit as u64);
    let mut cursor = 0;
    loop {
        let chunk_page = if cursor == 0 {
            first_page.clone()
        } else {
            store.compose_page(
                std::slice::from_ref(source),
                &intent_request,
                crate::chunked_intent_store::IntentPageRequest {
                    offset: cursor,
                    limit: chunk_page_limit,
                },
            )?
        };
        let view = view_from_chunked_page(source, &chunk_page);
        let planned = planned_correspondences_for_view(&view, applicability);
        for (index, correspondence) in planned.iter().enumerate() {
            let result = resolve_v8_correspondence(&view, correspondence, observed, options)
                .map_err(|error| MachineError::from(elements_core::DomainError::from(error)))?;
            *by_finding
                .entry(format!("{:?}", result.finding).to_lowercase())
                .or_insert(0) += 1;
            if matches!(
                result.intent_version_status,
                elements_schema::IntentVersionStatus::WorkingPinned
                    | elements_schema::IntentVersionStatus::ProposedPinned
                    | elements_schema::IntentVersionStatus::AcceptedPinned
                    | elements_schema::IntentVersionStatus::HistoricalPinned
            ) {
                pinned += 1;
            }
            let absolute = cursor + index as u64;
            if absolute >= offset && absolute < detail_end {
                details.push(result);
            }
        }
        let Some(next) = chunk_page.next_offset else {
            break;
        };
        cursor = next;
    }
    let total = usize::try_from(first_page.total_elements)
        .map_err(|_| invalid("chunked intent total exceeds platform limits"))?;
    let returned = details.len();
    let next = (detail_end < total as u64).then_some(detail_end);
    let response = V8BatchResponse {
        schema_version: V8_RECONCILIATION_BATCH_SCHEMA_VERSION.into(),
        view_witness: first_page.view_witness.clone(),
        observation_witness: witness(observed),
        counts: V8BatchCounts {
            total,
            by_finding,
            pinned,
            unpinned: total.saturating_sub(pinned),
        },
        results: details,
        returned,
        has_more: next.is_some(),
        continuation: next.map(|value| encode_offset("chunked-batch", &binding, value)),
        view_conflicts: first_page.conflicts.len(),
    };
    Ok((response, first_view))
}

fn witness<T: Serialize>(value: &T) -> ContentWitness {
    let bytes = serde_json::to_vec(value).unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.chunked-intent-workflow/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("sha256 witness is valid")
}

fn view_page_binding(view_witness: &str, limit: u64) -> String {
    format!("{view_witness}:{limit}")
}

fn batch_page_binding(
    view: &EffectiveIntentView,
    applicability: &ApplicabilityContext,
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    limit: usize,
) -> String {
    let bytes = serde_json::to_vec(&(
        view.view_witness.as_str(),
        applicability,
        observed,
        options,
        limit,
    ))
    .unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.chunked-intent-batch/1\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn encode_offset(kind: &str, binding: &str, offset: u64) -> String {
    format!("{kind}:{binding}:{offset}")
}

fn decode_offset(token: Option<&str>, kind: &str, binding: &str) -> Result<u64, MachineError> {
    let Some(token) = token else {
        return Ok(0);
    };
    let Some(rest) = token.strip_prefix(&format!("{kind}:")) else {
        return Err(stale(
            "chunked snapshot continuation has the wrong operation",
        ));
    };
    let Some((actual, offset)) = rest.rsplit_once(':') else {
        return Err(stale("chunked snapshot continuation is malformed"));
    };
    if actual != binding {
        return Err(stale(
            "chunked snapshot continuation does not match the request or snapshot",
        ));
    }
    offset
        .parse()
        .map_err(|_| stale("chunked snapshot continuation has an invalid offset"))
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, true)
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
    if let Some((store, source)) = chunked_source(repository_root, request)? {
        return store
            .compose(&[source], &core_view_request(request))
            .map_err(|error| invalid(format!("compose chunked intent view: {error:?}")));
    }
    let workspace = WorkingIntentWorkspace::load(repository_root)?;
    let sources = vec![workspace.source()];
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
        V6Record, V8_INTENT_ELEMENT_SCHEMA_VERSION, V8Finding, V8IntentElement,
        WorkingIntentLifecycle, compute_planned_correspondence_witness,
    };
    use serde_json::json;
    use std::fs;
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
        fs::write(
            root.path().join(crate::change_provider::DEFAULT_V6_RECORDS),
            r#"{"record_type":"planned_architecture_assertion"}"#,
        )
        .unwrap();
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
    fn resolve_batch_operation_ignores_retained_unpinned_v7_without_mutating_it() {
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
        assert_eq!(response.response.results[0].finding, V8Finding::Absent);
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
    fn resolve_operation_ignores_unavailable_v7_pin() {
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

        let response = resolve(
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
        .unwrap();

        assert_eq!(response.result.finding, V8Finding::Absent);
        assert_eq!(
            response.result.intent_version_status,
            elements_schema::IntentVersionStatus::WorkingUnpinned
        );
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
