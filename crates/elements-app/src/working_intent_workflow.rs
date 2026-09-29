//! Transport-neutral Specification 8 working-intent operations.
//!
//! This adapter owns repository discovery and request shaping for the live
//! working-intent surface.  The evaluator, view compositor, and pin store stay
//! authoritative in their existing modules; transports only select one of
//! these operations and serialize the result.

#![allow(clippy::missing_errors_doc)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    path::Path,
};

use elements_core::{
    V8ObservedState, V8ResolutionOptions,
    intent_view::{EffectiveIntentView, IntentViewRequest, RootBindingInput, compose_intent_view},
    resolve_v8_correspondence,
};
use elements_schema::{
    ApplicabilityContext, ContentWitness, IntentScope, IntentVersionSelection, RootOrigin,
    V6Identity, V8CorrespondenceResult, V8IntentElement, validate_v8_intent_element,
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
pub const WORKING_INTENT_IMPORT_REQUEST_SCHEMA: &str = "elements.working-intent.import.request/1.0";
pub const WORKING_INTENT_UPSERT_REQUEST_SCHEMA: &str = "elements.intent-element/8.0";
pub const WORKING_INTENT_MUTATION_RESPONSE_SCHEMA: &str =
    "elements.working-intent.mutation.response/1.0";
const WORKING_INTENT_MUTATION_LOCK: &str = ".elements/elements.working-intent.jsonl.lock";
pub const WORKING_INTENT_VALIDATION_RESPONSE_SCHEMA: &str =
    "elements.working-intent.validation.response/1.0";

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

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct WorkingIntentMutationSummary {
    pub created: usize,
    pub updated: usize,
    pub unchanged: usize,
    pub dry_run: bool,
    pub changed_ids: Vec<String>,
    pub element_count: usize,
}

#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentMutationResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub summary: WorkingIntentMutationSummary,
    /// Witness of the complete prospective state. Dry runs return the same
    /// witness an applied mutation would publish without expanding that state
    /// into an unbounded transport response.
    pub snapshot: WorkingIntentSnapshot,
}

/// Canonical typed batch request advertised for `architecture.intent.import`.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct WorkingIntentImportRequest {
    pub schema_version: String,
    pub elements: Vec<V8IntentElement>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkingIntentValidationDiagnostic {
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    pub code: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub field: Option<String>,
    pub message: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkingIntentValidationResponse {
    pub schema_version: &'static str,
    pub operation: &'static str,
    pub valid: bool,
    pub record_count: usize,
    pub diagnostics: Vec<WorkingIntentValidationDiagnostic>,
}

/// Decode one object, an array, or a JSONL stream of native Specification 8
/// intent elements.
pub fn parse_mutation_input(input: &[u8]) -> Result<Vec<V8IntentElement>, MachineError> {
    let text = std::str::from_utf8(input)
        .map_err(|error| invalid(format!("working-intent input is not UTF-8: {error}")))?;
    let trimmed = text.trim();
    if trimmed.is_empty() {
        return Err(invalid("no working-intent records found"));
    }
    if trimmed.starts_with('[') {
        return serde_json::from_str(trimmed)
            .map_err(|error| invalid(format!("invalid Specification 8 intent array: {error}")));
    }
    if let Ok(value) = serde_json::from_str::<serde_json::Value>(trimmed)
        && value.is_object()
    {
        return serde_json::from_value(value)
            .map(|record| vec![record])
            .map_err(|error| invalid(format!("invalid Specification 8 intent record: {error}")));
    }
    trimmed
        .lines()
        .enumerate()
        .filter(|(_, line)| !line.trim().is_empty())
        .map(|(index, line)| {
            serde_json::from_str(line).map_err(|error| {
                invalid(format!(
                    "invalid Specification 8 intent record at line {}: {error}",
                    index + 1
                ))
            })
        })
        .collect()
}

/// Decode the canonical typed import request. Bare object, array, and JSONL
/// inputs remain supported direct-CLI conveniences, but capability consumers
/// can rely on this versioned wire shape.
pub fn parse_import_input(input: &[u8]) -> Result<Vec<V8IntentElement>, MachineError> {
    if let Ok(request) = serde_json::from_slice::<WorkingIntentImportRequest>(input) {
        if request.schema_version != WORKING_INTENT_IMPORT_REQUEST_SCHEMA {
            return Err(invalid(format!(
                "working-intent import expected schema_version {WORKING_INTENT_IMPORT_REQUEST_SCHEMA}"
            )));
        }
        return Ok(request.elements);
    }
    parse_mutation_input(input)
}

/// Validate a complete native Specification 8 working-intent stream using the
/// same element, store, and effective-view checks as the live working view.
#[must_use]
pub fn validate(elements: &[V8IntentElement]) -> WorkingIntentValidationResponse {
    let mut diagnostics = Vec::new();
    let mut identities = BTreeSet::new();
    for element in elements {
        let record_id = element.intent_element_id.to_string();
        for issue in validate_v8_intent_element(element).issues {
            diagnostics.push(WorkingIntentValidationDiagnostic {
                record_id: Some(record_id.clone()),
                code: issue.code.into(),
                field: Some(issue.field.into()),
                message: issue.message,
            });
        }
        if !identities.insert(record_id.clone()) {
            diagnostics.push(WorkingIntentValidationDiagnostic {
                record_id: Some(record_id),
                code: "working_intent.duplicate_identity".into(),
                field: Some("intent_element_id".into()),
                message: "working intent contains a duplicate stable identity".into(),
            });
        }
    }
    if elements.len() > elements_schema::MAX_V8_ELEMENTS {
        diagnostics.push(WorkingIntentValidationDiagnostic {
            record_id: None,
            code: "working_intent.bound_exceeded".into(),
            field: Some("elements".into()),
            message: format!(
                "working intent exceeds {} elements",
                elements_schema::MAX_V8_ELEMENTS
            ),
        });
    }
    if diagnostics.is_empty() {
        let applicable_validation =
            WorkingIntentWorkspace::in_memory(Path::new("."), elements.iter().cloned())
                .and_then(|workspace| workspace.view(Vec::new(), &IntentViewRequest::default()));
        if let Err(error) = applicable_validation {
            diagnostics.push(WorkingIntentValidationDiagnostic {
                record_id: None,
                code: "working_intent.invalid".into(),
                field: None,
                message: error.message,
            });
        }
    }
    WorkingIntentValidationResponse {
        schema_version: WORKING_INTENT_VALIDATION_RESPONSE_SCHEMA,
        operation: "intent.validate",
        valid: diagnostics.is_empty(),
        record_count: elements.len(),
        diagnostics,
    }
}

pub fn import(
    repository_root: &Path,
    elements: Vec<V8IntentElement>,
    dry_run: bool,
) -> Result<WorkingIntentMutationResponse, MachineError> {
    mutate(repository_root, elements, dry_run, "intent.import")
}

pub fn upsert(
    repository_root: &Path,
    element: V8IntentElement,
    dry_run: bool,
) -> Result<WorkingIntentMutationResponse, MachineError> {
    require_initialized_store(repository_root)?;
    mutate(repository_root, vec![element], dry_run, "intent.upsert")
}

fn require_initialized_store(repository_root: &Path) -> Result<(), MachineError> {
    let elements = repository_root.join(".elements");
    let working_intent = repository_root.join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE);
    if working_intent.is_file() {
        return Ok(());
    }
    let metadata = elements.join("elements.project.json");
    let initialized = metadata.is_file()
        && elements.join("elements.v6.jsonl").is_file()
        && elements.join("elements.changes.jsonl").is_file();
    if initialized {
        crate::change_provider::load_project_metadata(&metadata)?;
        return Ok(());
    }
    Err(MachineError::new(
        ErrorKind::NotFound,
        format!(
            "intent upsert requires an initialized Elements store at {}; run `elr init --project-id <ID> --repo {}` first",
            elements.display(),
            repository_root.display()
        ),
        false,
    ))
}

fn mutate(
    repository_root: &Path,
    incoming: Vec<V8IntentElement>,
    dry_run: bool,
    operation: &'static str,
) -> Result<WorkingIntentMutationResponse, MachineError> {
    if incoming.is_empty() {
        return Err(invalid("no working-intent records found"));
    }
    let mut incoming_ids = BTreeSet::new();
    for element in &incoming {
        if !incoming_ids.insert(element.intent_element_id.to_string()) {
            return Err(invalid(format!(
                "working-intent batch contains duplicate identity {}",
                element.intent_element_id
            )));
        }
    }
    // Validate the complete incoming batch before an applied mutation creates
    // or locks any repository artifact. Dry runs remain wholly read-only.
    WorkingIntentWorkspace::in_memory(repository_root, incoming.iter().cloned())?;
    let _lock = if dry_run {
        None
    } else {
        Some(acquire_mutation_lock(repository_root)?)
    };
    let mut workspace = WorkingIntentWorkspace::load(repository_root)?;
    #[cfg(test)]
    if !dry_run {
        after_mutation_lock(repository_root);
    }
    let existing = workspace
        .elements()
        .into_iter()
        .map(|element| (element.intent_element_id.to_string(), element))
        .collect::<BTreeMap<_, _>>();
    let mut prospective = existing.clone();
    let mut summary = WorkingIntentMutationSummary {
        dry_run,
        ..WorkingIntentMutationSummary::default()
    };
    for element in incoming {
        let id = element.intent_element_id.to_string();
        match existing.get(&id) {
            None => {
                summary.created += 1;
                summary.changed_ids.push(id.clone());
            }
            Some(current) if current == &element => summary.unchanged += 1,
            Some(current) if current.revision_id == element.revision_id => {
                return Err(MachineError::new(
                    ErrorKind::Conflict,
                    format!(
                        "working-intent revision {} for {} already identifies different content",
                        element.revision_id, element.intent_element_id
                    ),
                    false,
                ));
            }
            Some(_) => {
                summary.updated += 1;
                summary.changed_ids.push(id.clone());
            }
        }
        prospective.insert(id, element);
    }
    let elements = prospective.into_values().collect::<Vec<_>>();
    let snapshot = if dry_run {
        WorkingIntentWorkspace::in_memory(repository_root, elements.clone())?.snapshot()
    } else {
        workspace.replace_all(elements.clone())?
    };
    summary.element_count = elements.len();
    Ok(WorkingIntentMutationResponse {
        schema_version: WORKING_INTENT_MUTATION_RESPONSE_SCHEMA,
        operation,
        summary,
        snapshot,
    })
}

fn acquire_mutation_lock(repository_root: &Path) -> Result<fs::File, MachineError> {
    let path = repository_root.join(WORKING_INTENT_MUTATION_LOCK);
    let parent = path
        .parent()
        .ok_or_else(|| invalid("working-intent lock path has no parent"))?;
    fs::create_dir_all(parent).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!(
                "create working-intent lock directory {}: {error}",
                parent.display()
            ),
            true,
        )
    })?;
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&path)
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("open working-intent lock {}: {error}", path.display()),
                true,
            )
        })?;
    file.lock().map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("lock working-intent store {}: {error}", path.display()),
            true,
        )
    })?;
    Ok(file)
}

#[cfg(test)]
type MutationLockHook = (
    std::path::PathBuf,
    std::sync::Arc<std::sync::Barrier>,
    std::sync::Arc<std::sync::Barrier>,
);

#[cfg(test)]
static MUTATION_LOCK_HOOK: std::sync::Mutex<Option<MutationLockHook>> = std::sync::Mutex::new(None);

#[cfg(test)]
fn after_mutation_lock(repository_root: &Path) {
    let hook = {
        let mut hook = MUTATION_LOCK_HOOK.lock().unwrap();
        if hook
            .as_ref()
            .is_some_and(|(root, _, _)| root == repository_root)
        {
            hook.take()
        } else {
            None
        }
    };
    if let Some((_, acquired, release)) = hook {
        acquired.wait();
        release.wait();
    }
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
    if request.page.is_some() && is_pinned_request(request) {
        let (page, view) =
            select_completed_page(repository_root, request, page_request, "pinned-view")?;
        return Ok(WorkingIntentViewResponse {
            schema_version: WORKING_INTENT_VIEW_RESPONSE_SCHEMA,
            operation: "intent.view",
            view,
            page: Some(page),
        });
    }
    if request.page.is_some() && chunked_source(repository_root, request)?.is_none() {
        let (page, view) =
            select_completed_page(repository_root, request, page_request, "current-view")?;
        return Ok(WorkingIntentViewResponse {
            schema_version: WORKING_INTENT_VIEW_RESPONSE_SCHEMA,
            operation: "intent.view",
            view,
            page: Some(page),
        });
    }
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

fn is_pinned_request(request: &WorkingIntentViewRequest) -> bool {
    request.pin_id.is_some()
        || matches!(request.version, Some(IntentVersionSelection::Pinned { .. }))
}

/// Pinned views are immutable objects rather than indexed chunk sources. They
/// still need the same bounded response contract as current views when a
/// caller asks for a page. Reconstruct the pin once, retain its witness as the
/// page witness, and slice every value-bearing projection by the exact page
/// identities. The continuation is bound to that witness and page size, so a
/// later request cannot silently switch to current content or another pin.
fn select_completed_page(
    repository_root: &Path,
    request: &WorkingIntentViewRequest,
    page_request: &WorkingIntentViewPageRequest,
    token_kind: &str,
) -> Result<
    (
        crate::chunked_intent_store::IntentCompositionPage,
        EffectiveIntentView,
    ),
    MachineError,
> {
    if page_request.limit == 0 {
        return Err(invalid("intent view page limit must be positive"));
    }
    let complete = select_view(repository_root, request)?;
    let binding = view_page_binding(&complete.view_witness, request, page_request.limit);
    let offset = decode_offset(page_request.continuation.as_deref(), token_kind, &binding)?;
    let total_elements = complete.elements.len() as u64;
    if offset > total_elements {
        return Err(stale(
            "pinned intent continuation is beyond the selected pin",
        ));
    }
    let start = usize::try_from(offset).unwrap_or(usize::MAX);
    let limit = usize::try_from(page_request.limit).unwrap_or(usize::MAX);
    let end = start.saturating_add(limit).min(complete.elements.len());
    let elements = if start < complete.elements.len() {
        complete.elements[start..end].to_vec()
    } else {
        Vec::new()
    };
    let page_ids = elements
        .iter()
        .map(|element| element.intent_element_id.to_string())
        .collect::<BTreeSet<_>>();
    let assembly = complete
        .assembly
        .iter()
        .filter(|entry| page_ids.contains(&entry.intent_element_id))
        .cloned()
        .collect::<Vec<_>>();
    let history = complete
        .history
        .iter()
        .filter(|(identity, _)| page_ids.contains(identity.as_str()))
        .map(|(identity, revisions)| (identity.clone(), revisions.clone()))
        .collect::<BTreeMap<_, _>>();
    let sources = complete
        .sources
        .iter()
        .cloned()
        .map(|mut source| {
            source
                .elements
                .retain(|element| page_ids.contains(&element.intent_element_id.to_string()));
            source
        })
        .collect::<Vec<_>>();
    let total_history = complete
        .history
        .values()
        .map(|revisions| revisions.len() as u64)
        .sum();
    let total_roots = complete.roots.len() as u64;
    let mut roots = complete.roots.clone();
    roots.truncate(limit);
    let next_offset = (end < complete.elements.len()).then_some(end as u64);
    let continuation = next_offset.map(|next| encode_offset(token_kind, &binding, next));
    let page = crate::chunked_intent_store::IntentCompositionPage {
        snapshot_ids: Vec::new(),
        elements: elements.clone(),
        assembly: assembly.clone(),
        conflicts: complete.conflicts.clone(),
        roots: roots.clone(),
        scope: complete.scope.clone(),
        total_elements,
        total_roots,
        total_history,
        roots_truncated: total_roots > roots.len() as u64,
        next_offset,
        continuation,
        view_witness: complete.view_witness.clone(),
    };
    let view = EffectiveIntentView {
        schema_version: complete.schema_version,
        sources,
        elements,
        history,
        assembly,
        conflicts: complete.conflicts,
        roots,
        scope: complete.scope,
        view_witness: complete.view_witness,
    };
    Ok((page, view))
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
    store: &crate::chunked_intent_store::ChunkedIntentStore,
    source: &crate::chunked_intent_store::IndexedIntentSource,
    page: &crate::chunked_intent_store::IntentCompositionPage,
    request: &WorkingIntentViewRequest,
) -> Result<EffectiveIntentView, MachineError> {
    let mut value_source = source.source.clone();
    let mut history = BTreeMap::new();
    if request.include_history {
        let page_ids = page
            .elements
            .iter()
            .map(|element| element.intent_element_id.clone())
            .collect::<BTreeSet<_>>();
        let mut entries = store.lookup_identities(
            &source.manifest,
            &page_ids.iter().cloned().collect::<Vec<_>>(),
        )?;
        entries.sort_by(|left, right| {
            left.stable_id
                .cmp(&right.stable_id)
                .then(left.recorded_at.cmp(&right.recorded_at))
                .then(left.revision_id.cmp(&right.revision_id))
                .then(left.order_key.cmp(&right.order_key))
        });
        let values = store.load_entries(&source.manifest, &entries)?;
        let mut loaded = entries.into_iter().zip(values).collect::<Vec<_>>();
        loaded.sort_by(|(_, left), (_, right)| {
            left.intent_element_id
                .cmp(&right.intent_element_id)
                .then(left.recorded_at.cmp(&right.recorded_at))
                .then(left.revision_id.cmp(&right.revision_id))
                .then_with(|| {
                    serde_json::to_vec(left)
                        .unwrap_or_default()
                        .cmp(&serde_json::to_vec(right).unwrap_or_default())
                })
        });
        value_source.elements = loaded.iter().map(|(_, value)| value.clone()).collect();
        for (entry, value) in loaded {
            if crate::chunked_intent_store::entry_matches_version(&entry, request.version.as_ref())
                && crate::chunked_intent_store::entry_matches_version(
                    &entry,
                    source.source.version.as_ref(),
                )
                && crate::chunked_intent_store::scope_matches(
                    &entry,
                    &source.source.scope,
                    request.scope.as_ref(),
                )
            {
                history
                    .entry(value.intent_element_id.to_string())
                    .or_insert_with(Vec::new)
                    .push(value);
            }
        }
    } else {
        value_source.elements.clone_from(&page.elements);
    }
    Ok(EffectiveIntentView {
        schema_version: elements_schema::V8_INTENT_VIEW_SCHEMA_VERSION,
        sources: vec![value_source],
        elements: page.elements.clone(),
        history,
        assembly: page.assembly.clone(),
        conflicts: page.conflicts.clone(),
        roots: page.roots.clone(),
        scope: page.scope.clone(),
        view_witness: page.view_witness.clone(),
    })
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
    let binding = view_page_binding(&first.view_witness, request, page_request.limit);
    let offset = decode_offset(
        page_request.continuation.as_deref(),
        "chunked-view",
        &binding,
    )?;
    if offset > first.total_elements {
        return Err(stale(
            "chunked intent continuation is beyond the selected snapshot",
        ));
    }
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
    let view = view_from_chunked_page(&store, &source, &page, request)?;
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
        let view = view_from_chunked_page(store, source, &page, request)?;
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
    let first_view = view_from_chunked_page(store, source, &first_page, request)?;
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
        let view = view_from_chunked_page(store, source, &chunk_page, request)?;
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

fn view_page_binding(view_witness: &str, request: &WorkingIntentViewRequest, limit: u64) -> String {
    let bytes = serde_json::to_vec(&(
        view_witness,
        &request.version,
        &request.scope,
        request.include_history,
        &request.pin_id,
        &request.snapshot,
        limit,
    ))
    .unwrap_or_default();
    let mut digest = Sha256::new();
    digest.update(b"elements.intent-view-page/1\0");
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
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
    let view = select_view_for_pin(repository_root, &request.view)?;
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

/// Pinning a chunked current source must not fall back to the legacy 4096
/// element compositor. Assemble the immutable source through bounded pages,
/// then compute the canonical whole-view witness before writing the pin. The
/// paged path is deliberately restricted to a lossless one-record-per-
/// identity source: the page contract carries winning values, while a pin
/// must retain every source value and every requested history record.
#[allow(clippy::too_many_lines)]
fn select_view_for_pin(
    repository_root: &Path,
    request: &WorkingIntentViewRequest,
) -> Result<EffectiveIntentView, MachineError> {
    let Some((store, source)) = chunked_source(repository_root, request)? else {
        return select_view(repository_root, request);
    };
    let intent_request = core_view_request(request);
    let page_limit = elements_schema::MAX_V8_ELEMENTS as u64;
    let mut page = store.compose_page(
        std::slice::from_ref(&source),
        &intent_request,
        crate::chunked_intent_store::IntentPageRequest {
            offset: 0,
            limit: page_limit,
        },
    )?;
    if page.next_offset.is_none() {
        return select_view(repository_root, request);
    }
    if !large_pin_source_is_lossless(
        source.manifest.counts.item_count,
        page.total_elements,
        request.scope.is_some(),
    ) {
        return Err(invalid(
            "large pinned intent views require a lossless unscoped source without tombstones or replaced revisions",
        ));
    }
    let total_elements = page.total_elements;
    let total_roots = page.total_roots;
    let total_history = page.total_history;
    let page_witness = page.view_witness.clone();
    let page_snapshots = page.snapshot_ids.clone();
    let all_entries = store.indexed_entries(&source.manifest)?;
    let all_values = store.load_entries(&source.manifest, &all_entries)?;
    if all_values.len() as u64 != source.manifest.counts.item_count {
        return Err(stale("chunked pin source changed during bounded assembly"));
    }
    let history = if request.include_history {
        if all_values.len() as u64 != total_history {
            return Err(invalid(
                "large pinned history requires one retained revision per identity",
            ));
        }
        all_values
            .iter()
            .cloned()
            .fold(BTreeMap::new(), |mut history, value| {
                history
                    .entry(value.intent_element_id.to_string())
                    .or_insert_with(Vec::new)
                    .push(value);
                history
            })
    } else {
        BTreeMap::new()
    };
    let mut elements = std::mem::take(&mut page.elements);
    let mut assembly = std::mem::take(&mut page.assembly);
    let conflicts = page.conflicts;
    let first_roots = page.roots;
    let mut next = page.next_offset;
    while let Some(offset) = next {
        page = store.compose_page(
            std::slice::from_ref(&source),
            &intent_request,
            crate::chunked_intent_store::IntentPageRequest {
                offset,
                limit: page_limit,
            },
        )?;
        if page.total_elements != total_elements
            || page.total_roots != total_roots
            || page.total_history != total_history
            || page.view_witness != page_witness
            || page.snapshot_ids != page_snapshots
        {
            return Err(stale("chunked pin source changed during bounded assembly"));
        }
        elements.extend(page.elements);
        assembly.extend(page.assembly);
        next = page.next_offset;
    }
    if elements.len() as u64 != total_elements {
        return Err(stale("chunked pin source changed during bounded assembly"));
    }
    let mut roots = elements
        .iter()
        .filter(|element| element.explicit_root)
        .map(|element| elements_core::intent_view::IntentViewRoot {
            root_id: element.intent_element_id.to_string(),
            origin: RootOrigin::Explicit,
            element_id: Some(element.intent_element_id.to_string()),
        })
        .collect::<Vec<_>>();
    if roots.is_empty() {
        roots = first_roots;
    }
    roots.sort_by(|left, right| left.root_id.cmp(&right.root_id));
    let mut value_source = source.source.clone();
    value_source.elements = all_values;
    let mut view = EffectiveIntentView {
        schema_version: elements_schema::V8_INTENT_VIEW_SCHEMA_VERSION,
        sources: vec![value_source],
        elements,
        history,
        assembly,
        conflicts,
        roots,
        scope: intent_request.scope,
        view_witness: String::new(),
    };
    if view.roots.len() as u64 != total_roots && total_roots != 0 {
        return Err(invalid(
            "large pinned intent roots changed during bounded assembly",
        ));
    }
    view.view_witness = view.expected_view_witness();
    Ok(view)
}

fn large_pin_source_is_lossless(source_items: u64, effective_items: u64, has_scope: bool) -> bool {
    !has_scope && source_items == effective_items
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
        ContentWitness, IntentScope, IntentViewSource, IntentViewSourceKind, PlannedCorrespondence,
        PlannedCorrespondenceRevision, ProjectId, RootOrigin, SnapshotCompatibility,
        SnapshotQuotas, V6Record, V8_INTENT_ELEMENT_SCHEMA_VERSION, V8Finding, V8IntentElement,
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
            observed_kind: None,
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
    fn native_import_upsert_and_dry_run_are_atomic() {
        let preview_root = tempdir().unwrap();
        let error = upsert(preview_root.path(), element(), true).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
        assert!(
            error
                .message
                .contains("requires an initialized Elements store")
        );
        assert!(!preview_root.path().join(".elements").exists());

        let error = upsert(preview_root.path(), element(), false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
        assert!(!preview_root.path().join(".elements").exists());

        let empty_store = tempdir().unwrap();
        fs::create_dir(empty_store.path().join(".elements")).unwrap();
        let error = upsert(empty_store.path(), element(), true).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
        let error = upsert(empty_store.path(), element(), false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);
        assert_eq!(
            fs::read_dir(empty_store.path().join(".elements"))
                .unwrap()
                .count(),
            0
        );

        let root = tempdir().unwrap();
        crate::project_init::initialize(
            root.path(),
            elements_schema::ProjectId::new("project:upsert-test").unwrap(),
            false,
        )
        .unwrap();
        let first = element();
        let mut second = element();
        second.intent_element_id = V6Identity::new("intent:worker").unwrap();
        second.revision_id = V6Identity::new("revision:worker:1").unwrap();

        let imported = import(root.path(), vec![first.clone(), second], false).unwrap();
        assert_eq!(imported.summary.created, 2);
        let path = root
            .path()
            .join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE);
        let before_dry_run = fs::read(&path).unwrap();

        let mut update = first.clone();
        update.revision_id = V6Identity::new("revision:service:2").unwrap();
        update.name = Some("renamed service".into());
        let preview = upsert(root.path(), update.clone(), true).unwrap();
        assert_eq!(preview.summary.updated, 1);
        assert!(preview.summary.dry_run);
        assert_eq!(fs::read(&path).unwrap(), before_dry_run);

        let applied = upsert(root.path(), update, false).unwrap();
        assert_eq!(applied.summary.updated, 1);
        assert_eq!(preview.snapshot, applied.snapshot);
        assert_eq!(
            WorkingIntentWorkspace::load(root.path())
                .unwrap()
                .elements()[0]
                .name,
            Some("renamed service".into())
        );

        let mut conflicting = first;
        conflicting.name = Some("different bytes, reused revision".into());
        let before_conflict = fs::read(&path).unwrap();
        let error = import(root.path(), vec![conflicting.clone(), conflicting], false).unwrap_err();
        assert!(error.message.contains("duplicate identity"));
        assert_eq!(fs::read(&path).unwrap(), before_conflict);

        let mut reused_revision = WorkingIntentWorkspace::load(root.path())
            .unwrap()
            .elements()[0]
            .clone();
        reused_revision.name = Some("different content".into());
        let error = upsert(root.path(), reused_revision, false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert!(
            error
                .message
                .contains("already identifies different content")
        );
        assert_eq!(fs::read(&path).unwrap(), before_conflict);
    }

    #[test]
    fn concurrent_distinct_mutations_are_serialized_without_lost_updates() {
        let root = tempdir().unwrap();
        crate::project_init::initialize(
            root.path(),
            elements_schema::ProjectId::new("project:upsert-concurrent").unwrap(),
            false,
        )
        .unwrap();
        let acquired = std::sync::Arc::new(std::sync::Barrier::new(2));
        let release = std::sync::Arc::new(std::sync::Barrier::new(2));
        *MUTATION_LOCK_HOOK.lock().unwrap() =
            Some((root.path().to_path_buf(), acquired.clone(), release.clone()));

        let first_root = root.path().to_path_buf();
        let first = std::thread::spawn(move || {
            let mut value = element();
            value.intent_element_id = V6Identity::new("intent:first-writer").unwrap();
            value.revision_id = V6Identity::new("revision:first-writer:1").unwrap();
            upsert(&first_root, value, false)
        });
        acquired.wait();
        let probe = OpenOptions::new()
            .read(true)
            .write(true)
            .open(root.path().join(WORKING_INTENT_MUTATION_LOCK))
            .unwrap();
        assert!(matches!(
            probe.try_lock().unwrap_err(),
            std::fs::TryLockError::WouldBlock
        ));

        let second_root = root.path().to_path_buf();
        let (second_started_tx, second_started_rx) = std::sync::mpsc::channel();
        let second = std::thread::spawn(move || {
            second_started_tx.send(()).unwrap();
            let mut value = element();
            value.intent_element_id = V6Identity::new("intent:second-writer").unwrap();
            value.revision_id = V6Identity::new("revision:second-writer:1").unwrap();
            upsert(&second_root, value, false)
        });
        second_started_rx.recv().unwrap();
        release.wait();

        first.join().unwrap().unwrap();
        second.join().unwrap().unwrap();
        let elements = WorkingIntentWorkspace::load(root.path())
            .unwrap()
            .elements();
        assert_eq!(elements.len(), 2);
        assert_eq!(
            elements
                .iter()
                .map(|element| element.intent_element_id.as_str())
                .collect::<BTreeSet<_>>(),
            BTreeSet::from(["intent:first-writer", "intent:second-writer"])
        );
        assert!(
            fs::read_dir(root.path().join(".elements"))
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".working-intent."))
        );
    }

    #[test]
    fn mutation_input_accepts_v8_shapes_and_rejects_legacy_records() {
        let first = element();
        let object = serde_json::to_vec(&first).unwrap();
        assert_eq!(parse_mutation_input(&object).unwrap(), vec![first.clone()]);
        let array = serde_json::to_vec(&vec![first.clone()]).unwrap();
        assert_eq!(parse_mutation_input(&array).unwrap(), vec![first.clone()]);
        let jsonl = format!("{}\n", serde_json::to_string(&first).unwrap());
        assert_eq!(parse_mutation_input(jsonl.as_bytes()).unwrap(), vec![first]);
        let error = parse_mutation_input(br#"{"record_type":"planned_element","name":"legacy"}"#)
            .unwrap_err();
        assert!(error.message.contains("Specification 8"));

        let request = WorkingIntentImportRequest {
            schema_version: WORKING_INTENT_IMPORT_REQUEST_SCHEMA.into(),
            elements: vec![element()],
        };
        assert_eq!(
            parse_import_input(&serde_json::to_vec(&request).unwrap()).unwrap(),
            request.elements
        );
        let wrong_version = serde_json::json!({
            "schema_version": "elements.working-intent.import.request/9.0",
            "elements": [element()]
        });
        assert!(
            parse_import_input(&serde_json::to_vec(&wrong_version).unwrap())
                .unwrap_err()
                .message
                .contains(WORKING_INTENT_IMPORT_REQUEST_SCHEMA)
        );
    }

    #[test]
    fn native_validation_reports_stable_element_and_batch_diagnostics() {
        let mut invalid = element();
        invalid.tombstone = true;
        invalid.content = serde_json::json!({"purpose": "must be absent"});
        let duplicate = invalid.clone();

        let response = validate(&[invalid, duplicate]);
        assert!(!response.valid);
        assert_eq!(response.record_count, 2);
        assert_eq!(response.diagnostics.len(), 3);
        assert_eq!(response.diagnostics[0].code, "v8.tombstone_content");
        assert_eq!(response.diagnostics[0].field.as_deref(), Some("content"));
        assert_eq!(response.diagnostics[1].code, "v8.tombstone_content");
        assert_eq!(
            response.diagnostics[2].code,
            "working_intent.duplicate_identity"
        );
        assert_eq!(
            response.diagnostics[2].field.as_deref(),
            Some("intent_element_id")
        );
    }

    #[test]
    fn native_validation_accepts_the_same_records_as_the_working_view() {
        let record = element();
        let response = validate(std::slice::from_ref(&record));
        assert!(response.valid);
        assert!(response.diagnostics.is_empty());
        assert!(
            WorkingIntentWorkspace::in_memory(Path::new("."), [record])
                .unwrap()
                .view(Vec::new(), &IntentViewRequest::default())
                .is_ok()
        );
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
    #[allow(clippy::too_many_lines)]
    fn pinned_view_pages_exactly_across_more_than_the_legacy_limit() {
        let root = tempdir().unwrap();
        let mut elements = Vec::with_capacity(4097);
        for index in 0..4097 {
            let mut value = element();
            value.intent_element_id = V6Identity::new(format!("intent:item:{index:04}")).unwrap();
            value.revision_id = V6Identity::new(format!("revision:item:{index:04}")).unwrap();
            value.content_witness =
                Some(ContentWitness::new(format!("sha256:{:064x}", index + 1)).unwrap());
            value.name = Some(format!("item-{index:04}"));
            value.explicit_root = index == 0;
            elements.push(value);
        }
        let source = IntentViewSource {
            source_id: V6Identity::new("source:pinned-large").unwrap(),
            kind: IntentViewSourceKind::Working,
            precedence: 1,
            version: Some(IntentVersionSelection::Current),
            lifecycle: Some(WorkingIntentLifecycle::Working),
            elements: elements.clone(),
            scope: IntentScope::default(),
        };
        let history = [0_usize, 4095, 4096]
            .into_iter()
            .map(|index| {
                let mut revision = element();
                revision.intent_element_id =
                    V6Identity::new(format!("intent:item:{index:04}")).unwrap();
                revision.revision_id =
                    V6Identity::new(format!("revision:item:{index:04}:history")).unwrap();
                revision.content_witness =
                    Some(ContentWitness::new(format!("sha256:{:064x}", index + 10000)).unwrap());
                (format!("intent:item:{index:04}"), vec![revision])
            })
            .collect::<BTreeMap<_, _>>();
        let mut pinned_view = EffectiveIntentView {
            schema_version: elements_schema::V8_INTENT_VIEW_SCHEMA_VERSION,
            sources: vec![source],
            elements,
            history,
            assembly: Vec::new(),
            conflicts: Vec::new(),
            roots: vec![elements_core::intent_view::IntentViewRoot {
                root_id: "intent:item:0000".into(),
                origin: RootOrigin::Explicit,
                element_id: Some("intent:item:0000".into()),
            }],
            scope: None,
            view_witness: String::new(),
        };
        pinned_view.view_witness = pinned_view.expected_view_witness();
        let receipt = pin_intent_view(
            root.path(),
            &pinned_view,
            crate::intent_pinning::IntentPinProvenance {
                actor: V6Identity::new("agent:test").unwrap(),
                pinned_at: V6Identity::new("2026-09-29T00:00:00Z").unwrap(),
            },
        )
        .unwrap();
        let selection = IntentVersionSelection::Pinned {
            revision_id: receipt.pin_id.clone(),
            witness: receipt.view_witness.clone(),
            object_id: Some(receipt.object_id),
        };
        let selected_request = WorkingIntentViewRequest {
            version: Some(selection.clone()),
            pin_id: Some(receipt.pin_id.clone()),
            include_history: true,
            ..WorkingIntentViewRequest::default()
        };
        let selected_binding =
            view_page_binding(receipt.view_witness.as_str(), &selected_request, 128);
        let mut changed_selector = selected_request.clone();
        if let Some(IntentVersionSelection::Pinned { object_id, .. }) =
            changed_selector.version.as_mut()
        {
            *object_id = Some(V6Identity::new("intent-object:other").unwrap());
        }
        assert_ne!(
            selected_binding,
            view_page_binding(receipt.view_witness.as_str(), &changed_selector, 128)
        );
        let first = view(
            root.path(),
            &WorkingIntentViewRequest {
                version: Some(selection.clone()),
                pin_id: Some(receipt.pin_id.clone()),
                page: Some(WorkingIntentViewPageRequest {
                    continuation: None,
                    limit: 128,
                }),
                include_history: true,
                ..WorkingIntentViewRequest::default()
            },
        )
        .unwrap();
        assert_eq!(first.page.as_ref().unwrap().total_elements, 4097);
        assert_eq!(first.view.elements.len(), 128);
        assert_eq!(first.view.view_witness, receipt.view_witness.to_string());
        assert_eq!(
            first.view.elements[0].intent_element_id.as_str(),
            "intent:item:0000"
        );
        assert_eq!(first.view.history.len(), 1);
        assert!(
            first
                .view
                .sources
                .iter()
                .all(|source| source.elements.len() <= 128)
        );
        let mut seen = first.view.elements.len();
        let mut seen_ids = first
            .view
            .elements
            .iter()
            .map(|element| element.intent_element_id.to_string())
            .collect::<BTreeSet<_>>();
        let mut continuation = first.page.as_ref().unwrap().continuation.clone();
        while let Some(token) = continuation {
            let requested_token = token.clone();
            let response = view(
                root.path(),
                &WorkingIntentViewRequest {
                    version: Some(selection.clone()),
                    pin_id: Some(receipt.pin_id.clone()),
                    page: Some(WorkingIntentViewPageRequest {
                        continuation: Some(token),
                        limit: 128,
                    }),
                    include_history: true,
                    ..WorkingIntentViewRequest::default()
                },
            )
            .unwrap();
            assert!(response.view.elements.len() <= 128);
            assert_eq!(response.view.view_witness, receipt.view_witness.to_string());
            assert!(
                response
                    .view
                    .sources
                    .iter()
                    .all(|source| source.elements.len() <= 128)
            );
            assert!(response.view.assembly.len() <= 128);
            assert!(response.view.history.len() <= 1);
            for element in &response.view.elements {
                assert!(seen_ids.insert(element.intent_element_id.to_string()));
            }
            if response
                .view
                .elements
                .iter()
                .any(|element| element.intent_element_id.as_str() == "intent:item:4095")
            {
                assert_eq!(response.view.history.len(), 1);
                assert_eq!(
                    response.view.history["intent:item:4095"][0]
                        .revision_id
                        .as_str(),
                    "revision:item:4095:history"
                );
            }
            if response
                .view
                .elements
                .iter()
                .any(|element| element.intent_element_id.as_str() == "intent:item:4096")
            {
                assert_eq!(response.view.history.len(), 1);
                assert_eq!(
                    response.view.history["intent:item:4096"][0]
                        .content_witness
                        .as_ref()
                        .unwrap()
                        .to_string(),
                    format!("sha256:{:064x}", 14096)
                );
            }
            seen += response.view.elements.len();
            continuation = response.page.unwrap().continuation;
            if continuation.is_none() {
                let wrong_limit = view(
                    root.path(),
                    &WorkingIntentViewRequest {
                        version: Some(selection.clone()),
                        pin_id: Some(receipt.pin_id.clone()),
                        page: Some(WorkingIntentViewPageRequest {
                            continuation: Some(requested_token),
                            limit: 64,
                        }),
                        include_history: true,
                        ..WorkingIntentViewRequest::default()
                    },
                )
                .unwrap_err();
                assert_eq!(wrong_limit.kind, ErrorKind::StaleState);
            }
        }
        assert_eq!(seen, 4097);
        assert_eq!(seen_ids.len(), 4097);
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
    fn legacy_jsonl_pages_are_bounded_and_history_is_exact() {
        let root = tempdir().unwrap();
        let mut elements = Vec::with_capacity(129);
        for index in 0..129 {
            let mut value = element();
            value.intent_element_id = V6Identity::new(format!("intent:jsonl:{index:03}")).unwrap();
            value.revision_id = V6Identity::new(format!("revision:jsonl:{index:03}")).unwrap();
            value.content_witness =
                Some(ContentWitness::new(format!("sha256:{:064x}", index + 1)).unwrap());
            value.name = Some(format!("jsonl-{index:03}"));
            value.explicit_root = index == 0;
            elements.push(value);
        }
        let mut workspace =
            WorkingIntentWorkspace::in_memory(root.path(), elements.clone()).unwrap();
        workspace.replace_all(elements).unwrap();

        let mut request = WorkingIntentViewRequest {
            include_history: true,
            page: Some(WorkingIntentViewPageRequest {
                continuation: None,
                limit: 64,
            }),
            ..WorkingIntentViewRequest::default()
        };
        let first = view(root.path(), &request).unwrap();
        let first_page = first.page.as_ref().unwrap();
        assert_eq!(first_page.total_elements, 129);
        assert_eq!(first_page.total_history, 129);
        assert_eq!(first.view.elements.len(), 64);
        assert_eq!(first.view.history.len(), 64);
        assert!(
            first
                .view
                .sources
                .iter()
                .all(|source| source.elements.len() == 64)
        );
        let first_continuation = first_page.continuation.clone().unwrap();
        assert!(first_continuation.starts_with("current-view:"));
        for element in &first.view.elements {
            let history = first
                .view
                .history
                .get(element.intent_element_id.as_str())
                .unwrap();
            assert_eq!(history.len(), 1);
            assert_eq!(history[0], *element);
        }

        request.page.as_mut().unwrap().continuation = Some(first_continuation.clone());
        let second = view(root.path(), &request).unwrap();
        assert_eq!(second.view.elements.len(), 64);
        assert_eq!(second.view.history.len(), 64);
        assert_ne!(
            first.view.elements[0].intent_element_id,
            second.view.elements[0].intent_element_id
        );
        let final_token = second.page.as_ref().unwrap().continuation.clone().unwrap();

        request.page.as_mut().unwrap().continuation = Some(final_token);
        let last = view(root.path(), &request).unwrap();
        assert_eq!(last.view.elements.len(), 1);
        assert_eq!(last.view.history.len(), 1);
        assert!(last.page.as_ref().unwrap().continuation.is_none());

        request.page.as_mut().unwrap().continuation = Some(first_continuation.clone());
        request.page.as_mut().unwrap().limit = 32;
        let wrong_limit = view(root.path(), &request).unwrap_err();
        assert_eq!(wrong_limit.kind, ErrorKind::StaleState);

        request.page.as_mut().unwrap().limit = 64;
        request.include_history = false;
        let changed_history = view(root.path(), &request).unwrap_err();
        assert_eq!(changed_history.kind, ErrorKind::StaleState);

        request.include_history = true;
        request.page.as_mut().unwrap().continuation =
            Some(first_continuation.replacen("current-view:", "pinned-view:", 1));
        let wrong_context = view(root.path(), &request).unwrap_err();
        assert_eq!(wrong_context.kind, ErrorKind::StaleState);
    }

    #[test]
    fn chunked_history_matches_canonical_selection_for_roots_tombstones_and_scope() {
        let root = tempdir().unwrap();
        let mut root_old = element();
        root_old.intent_element_id = V6Identity::new("intent:root").unwrap();
        root_old.revision_id = V6Identity::new("revision:root:01").unwrap();
        root_old.lifecycle = WorkingIntentLifecycle::Retired;
        root_old.explicit_root = true;
        root_old.recorded_at = "2026-09-01T00:00:00Z".into();
        let mut root_current = root_old.clone();
        root_current.revision_id = V6Identity::new("revision:root:02").unwrap();
        root_current.lifecycle = WorkingIntentLifecycle::Working;
        root_current.name = Some("root-current".into());

        let mut second_root = element();
        second_root.intent_element_id = V6Identity::new("intent:second-root").unwrap();
        second_root.revision_id = V6Identity::new("revision:second-root:01").unwrap();
        second_root.explicit_root = true;
        second_root.recorded_at = "2026-09-02T00:00:00Z".into();

        let mut gone_old = element();
        gone_old.intent_element_id = V6Identity::new("intent:gone").unwrap();
        gone_old.revision_id = V6Identity::new("revision:gone:01").unwrap();
        gone_old.recorded_at = "2026-09-03T00:00:00Z".into();
        let mut gone = gone_old.clone();
        gone.revision_id = V6Identity::new("revision:gone:02").unwrap();
        gone.lifecycle = WorkingIntentLifecycle::Superseded;
        gone.tombstone = true;
        gone.content = serde_json::Value::Null;

        let mut scoped = element();
        scoped.intent_element_id = V6Identity::new("intent:scoped").unwrap();
        scoped.revision_id = V6Identity::new("revision:scoped:01").unwrap();
        scoped.scope.path_patterns = vec![V6Identity::new("src/selected/*").unwrap()];
        scoped.repo_relative_path = Some(V6Identity::new("src/selected/item.rs").unwrap());
        scoped.recorded_at = "2026-09-04T00:00:00Z".into();

        let elements = vec![root_old, root_current, second_root, gone_old, gone, scoped];
        let store = crate::chunked_intent_store::ChunkedIntentStore::open(
            root.path()
                .join(crate::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE),
        )
        .unwrap();
        let source = IntentViewSource {
            source_id: V6Identity::new("source:history-parity").unwrap(),
            kind: IntentViewSourceKind::Working,
            precedence: 1,
            version: Some(IntentVersionSelection::Current),
            lifecycle: Some(WorkingIntentLifecycle::Working),
            elements: elements.clone(),
            scope: IntentScope::default(),
        };
        let draft = crate::chunked_intent_store::IntentSnapshotDraft {
            manifest_id: V6Identity::new("manifest:history-parity").unwrap(),
            snapshot_id: V6Identity::new("snapshot:history-parity").unwrap(),
            project_id: ProjectId::new("project:history-parity").unwrap(),
            source,
            parent_snapshot: None,
            producer_id: V6Identity::new("producer:history-parity").unwrap(),
            producer_version: V6Identity::new("version:1").unwrap(),
            created_at: V6Identity::new("2026-09-05T00:00:00Z").unwrap(),
            input_witnesses: BTreeMap::new(),
            compatibility: SnapshotCompatibility {
                reader_schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
                export_formats: Vec::new(),
                features: Vec::new(),
            },
            quotas: SnapshotQuotas {
                max_chunk_items: 2,
                ..SnapshotQuotas::default()
            },
        };
        store.publish_source(&draft, None).unwrap();

        let request = WorkingIntentViewRequest {
            include_history: true,
            page: Some(WorkingIntentViewPageRequest {
                continuation: None,
                limit: 8,
            }),
            ..WorkingIntentViewRequest::default()
        };
        let expected = store
            .compose(
                &[store.selected_source().unwrap().unwrap()],
                &core_view_request(&request),
            )
            .unwrap();
        let actual = view(root.path(), &request).unwrap();
        assert_eq!(actual.view.elements, expected.elements);
        assert_eq!(actual.view.history, expected.history);
        assert_eq!(actual.view.roots, expected.roots);
        assert_eq!(actual.view.assembly, expected.assembly);
        assert_eq!(actual.page.as_ref().unwrap().total_history, 6);
        assert_eq!(
            actual.view.history["intent:root"][0].revision_id.as_str(),
            "revision:root:01"
        );
        assert_eq!(
            actual.view.history["intent:root"][1].revision_id.as_str(),
            "revision:root:02"
        );
        assert!(actual.view.history["intent:gone"][1].tombstone);

        let scoped_request = WorkingIntentViewRequest {
            include_history: true,
            scope: Some(IntentScope {
                path_patterns: vec![V6Identity::new("src/selected/*").unwrap()],
                ..IntentScope::default()
            }),
            page: Some(WorkingIntentViewPageRequest {
                continuation: None,
                limit: 8,
            }),
            ..WorkingIntentViewRequest::default()
        };
        let scoped_expected = store
            .compose(
                &[store.selected_source().unwrap().unwrap()],
                &core_view_request(&scoped_request),
            )
            .unwrap();
        let scoped_actual = view(root.path(), &scoped_request).unwrap();
        assert_eq!(scoped_actual.view.elements, scoped_expected.elements);
        assert_eq!(scoped_actual.view.history, scoped_expected.history);
        assert_eq!(scoped_actual.view.roots, scoped_expected.roots);
        assert_eq!(scoped_actual.page.as_ref().unwrap().total_history, 1);

        let mut beyond = scoped_request.clone();
        let page = scoped_actual.page.as_ref().unwrap();
        let binding = view_page_binding(&page.view_witness, &beyond, 8);
        beyond.page.as_mut().unwrap().continuation = Some(encode_offset(
            "chunked-view",
            &binding,
            page.total_elements + 1,
        ));
        let beyond_error = view(root.path(), &beyond).unwrap_err();
        assert_eq!(beyond_error.kind, ErrorKind::StaleState);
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

    fn scaffold_go_packages() -> (tempfile::TempDir, ApplicabilityContext, V6Identity) {
        let root = tempdir().unwrap();
        crate::project_init::initialize(
            root.path(),
            elements_schema::ProjectId::new("project:go-scaffold-test").unwrap(),
            false,
        )
        .unwrap();
        fs::create_dir_all(root.path().join("internal/apply")).unwrap();
        fs::create_dir_all(root.path().join("other/apply")).unwrap();
        fs::write(
            root.path().join("internal/apply/apply.go"),
            "package apply\n\nfunc Apply() {}\n",
        )
        .unwrap();
        fs::write(
            root.path().join("other/apply/apply.go"),
            "package apply\n\nfunc Apply() {}\n",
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
        let package_id = scaffold
            .semantic_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value)
                    if value.element_kind.as_str() == "package"
                        && value
                            .semantic_locator
                            .as_ref()
                            .is_some_and(|locator| locator.package_path == "internal/apply") =>
                {
                    Some(value.id.clone())
                }
                _ => None,
            })
            .unwrap();
        let applicability = ApplicabilityContext {
            project_id,
            ..serde_json::from_value(json!({"project_id": "project:test"})).unwrap()
        };
        (root, applicability, package_id)
    }

    #[test]
    fn native_go_package_intent_resolves_persisted_scaffold_in_all_views() {
        let (root, applicability, package_id) = scaffold_go_packages();
        let mut intent = element();
        intent.kind = V6Identity::new("package").unwrap();
        intent.observed_kind = None;
        intent.project_id = Some(applicability.project_id.clone());
        intent.content_witness = None;
        intent.repo_relative_path = Some(V6Identity::new("internal/apply").unwrap());
        intent.language = Some(V6Identity::new("go").unwrap());
        upsert(root.path(), intent.clone(), false).unwrap();
        let observation = Some(WorkingIntentObservationSelector {
            source: WorkingIntentObservationSource::RepositoryCurrent,
        });
        let single = resolve(
            root.path(),
            &WorkingIntentResolveRequest {
                intent_element_id: intent.intent_element_id.clone(),
                applicability: applicability.clone(),
                observed: None,
                observation,
                options: V8ResolutionOptions::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap();
        assert_eq!(single.result.finding, V8Finding::Matched);
        assert_eq!(single.result.candidates[0].element_id, package_id);
        assert_eq!(
            single.result.candidates[0].repo_relative_path,
            Some(V6Identity::new("internal/apply").unwrap())
        );
        assert_eq!(
            single.result.intent_version_status,
            elements_schema::IntentVersionStatus::WorkingUnpinned
        );

        let batch = resolve_batch(
            root.path(),
            &WorkingIntentBatchRequest {
                applicability: applicability.clone(),
                observed: None,
                observation,
                options: V8ResolutionOptions::default(),
                page: V8BatchPageRequest::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap();
        assert_eq!(batch.response.results[0].finding, V8Finding::Matched);
        assert_eq!(
            batch.response.results[0].candidates[0].element_id,
            package_id
        );

        let reconciliation = reconcile(
            root.path(),
            &WorkingIntentReconcileRequest {
                applicability: applicability.clone(),
                observed: None,
                observation,
                options: V8ResolutionOptions::default(),
                page: V8BatchPageRequest::default(),
                root_bindings: RootBindingInput::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap();
        assert_eq!(
            reconciliation.report.batch.results[0].finding,
            V8Finding::Matched
        );
        assert_eq!(
            reconciliation.report.batch.results[0].candidates[0].element_id,
            package_id
        );

        intent.revision_id = V6Identity::new("revision:service:2").unwrap();
        intent.repo_relative_path = Some(V6Identity::new("missing/apply").unwrap());
        upsert(root.path(), intent, false).unwrap();
        let wrong = resolve(
            root.path(),
            &WorkingIntentResolveRequest {
                intent_element_id: V6Identity::new("intent:service").unwrap(),
                applicability,
                observed: None,
                observation,
                options: V8ResolutionOptions::default(),
                view: WorkingIntentViewRequest::default(),
            },
        )
        .unwrap();
        assert_eq!(wrong.result.finding, V8Finding::Unknown);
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
