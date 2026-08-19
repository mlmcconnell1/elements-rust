//! Unified Specification 8 resolution, reconciliation, and bounded evidence.
//!
//! This service is intentionally independent of the v6 accepted-assertion
//! evaluator. A selected effective view is the input population, and every
//! read remains write-free unless a caller explicitly stores a disposable
//! bundle or durable pin.

#![allow(
    clippy::ignored_unit_patterns,
    clippy::items_after_statements,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

use std::{collections::BTreeMap, fs, io, path::Path};

use elements_core::{
    V8ObservedState, V8ResolutionOptions,
    intent_view::{EffectiveIntentView, IntentViewStructure, RootBindingInput},
    resolve_v8_correspondence,
};
use elements_schema::{
    ContentWitness, V6Identity, V8_INTENT_VIEW_SCHEMA_VERSION, V8CorrespondenceResult,
    V8PlannedCorrespondence,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError, intent_pinning::IntentPin};

pub const V8_RECONCILIATION_BATCH_SCHEMA_VERSION: &str = "elements.v8-reconciliation-batch/1.0";
pub const V8_RECONCILIATION_BUNDLE_SCHEMA_VERSION: &str = "elements.v8-reconciliation-bundle/1.0";
pub const DEFAULT_V8_RECONCILIATION_BUNDLE: &str =
    ".elements/elements.v8-reconciliation-bundle.json";
pub const DEFAULT_V8_RETAINED_CHECKPOINTS: &str =
    ".elements/elements.v8-reconciliation-checkpoints.jsonl";
pub const MAX_V8_BATCH_PAGE: usize = 128;

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8BatchPageRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
}

const fn default_page_limit() -> usize {
    32
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8BatchCounts {
    pub total: usize,
    pub by_finding: BTreeMap<String, usize>,
    pub pinned: usize,
    pub unpinned: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8BatchResponse {
    pub schema_version: String,
    pub view_witness: String,
    pub observation_witness: ContentWitness,
    pub counts: V8BatchCounts,
    pub results: Vec<V8CorrespondenceResult>,
    pub returned: usize,
    pub has_more: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub view_conflicts: usize,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V8BatchError {
    Invalid(String),
    StaleContinuation,
}

impl std::fmt::Display for V8BatchError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Invalid(message) => f.write_str(message),
            Self::StaleContinuation => f.write_str(
                "v8 reconciliation continuation is stale for the selected view, observation, policy, or page size",
            ),
        }
    }
}

impl std::error::Error for V8BatchError {}

impl From<V8BatchError> for MachineError {
    fn from(error: V8BatchError) -> Self {
        let kind = if matches!(error, V8BatchError::StaleContinuation) {
            ErrorKind::StaleState
        } else {
            ErrorKind::InvalidInput
        };
        MachineError::new(kind, error.to_string(), true)
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8ReconciliationReport {
    pub schema_version: String,
    pub view_witness: String,
    pub structure: IntentViewStructure,
    pub batch: V8BatchResponse,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8IntentViewEvidence {
    pub view_witness: String,
    pub pinned: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub pin_id: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub object_id: Option<String>,
    pub source_ids: Vec<String>,
    pub working_unpinned: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8ReconciliationInputs {
    pub planned: Vec<V8PlannedCorrespondence>,
    pub options: V8ResolutionOptions,
    pub page: V8BatchPageRequest,
    pub root_bindings: RootBindingInput,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct V8ReconciliationBundle {
    pub schema_version: String,
    pub bundle_id: V6Identity,
    pub view: V8IntentViewEvidence,
    pub observation: V8ObservedState,
    pub inputs: V8ReconciliationInputs,
    pub report: V8ReconciliationReport,
    pub content_witness: ContentWitness,
}

/// Build the correspondence population directly from the selected view. The
/// generated records are ephemeral selectors; they are not accepted intent.
pub fn planned_correspondences_for_view(
    view: &EffectiveIntentView,
    applicability: &elements_schema::ApplicabilityContext,
) -> Vec<V8PlannedCorrespondence> {
    view.elements
        .iter()
        .map(|element| V8PlannedCorrespondence {
            schema_version: elements_schema::V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new(format!(
                "planned-correspondence:{}",
                element.intent_element_id
            ))
            .expect("view element identity produces correspondence identity"),
            intent_element_id: element.intent_element_id.clone(),
            intent_version: selected_intent_version(view, element),
            applicability: applicability.clone(),
            match_expectation: elements_schema::V8MatchExpectation {
                element_kind: element.kind.clone(),
                repo_relative_path: element.repo_relative_path.clone(),
                language: element.language.clone(),
                selector: element.selector.clone(),
                cardinality: elements_schema::V8Cardinality::One,
            },
            transition: None,
            advisory: None,
            guardrail_policy: None,
        })
        .collect()
}

fn selected_intent_version(
    view: &EffectiveIntentView,
    element: &elements_schema::V8IntentElement,
) -> elements_schema::IntentVersionSelection {
    let Some(assembly) = view.assembly.iter().find(|entry| {
        entry.intent_element_id == element.intent_element_id.as_str() && entry.selected_pinned
    }) else {
        return elements_schema::IntentVersionSelection::Current;
    };
    let Some(content_witness) = element.content_witness.clone() else {
        return elements_schema::IntentVersionSelection::Current;
    };
    let object_id = view
        .sources
        .iter()
        .find(|source| source.source_id.as_str() == assembly.selected_source_id)
        .and_then(|source| match &source.version {
            Some(elements_schema::IntentVersionSelection::Pinned { object_id, .. }) => {
                object_id.clone()
            }
            Some(elements_schema::IntentVersionSelection::Current) | None => None,
        });
    elements_schema::IntentVersionSelection::Pinned {
        revision_id: element.revision_id.clone(),
        witness: content_witness,
        object_id,
    }
}

/// Reconcile every element in a selected view without requiring a separately
/// accepted assertion or a separately retained correspondence record.
pub fn reconcile_selected_view(
    view: &EffectiveIntentView,
    applicability: &elements_schema::ApplicabilityContext,
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    page: &V8BatchPageRequest,
    root_bindings: &RootBindingInput,
) -> Result<V8ReconciliationReport, MachineError> {
    let planned = planned_correspondences_for_view(view, applicability);
    reconcile_v8(view, &planned, observed, options, page, root_bindings)
}

/// Resolve every selected planned correspondence with aggregate accounting
/// independent of the returned detail page.
pub fn resolve_v8_correspondence_batch(
    view: &EffectiveIntentView,
    planned: &[V8PlannedCorrespondence],
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    page: &V8BatchPageRequest,
) -> Result<V8BatchResponse, MachineError> {
    if page.limit == 0 || page.limit > MAX_V8_BATCH_PAGE {
        return Err(V8BatchError::Invalid(format!(
            "v8 batch page limit must be between 1 and {MAX_V8_BATCH_PAGE}"
        ))
        .into());
    }
    let observation_witness = witness(observed);
    let binding = continuation_binding(view, planned, observed, options, page.limit);
    let offset = match &page.continuation {
        None => 0,
        Some(token) => decode_continuation(token, &binding)?,
    };
    if offset > planned.len() {
        return Err(V8BatchError::StaleContinuation.into());
    }
    let mut all = Vec::with_capacity(planned.len());
    for correspondence in planned {
        let validation = elements_schema::validate_v8_planned_correspondence(correspondence);
        if !validation.is_valid() {
            return Err(V8BatchError::Invalid(validation.issues[0].to_string()).into());
        }
        let result = resolve_v8_correspondence(view, correspondence, observed, options)
            .map_err(|error| MachineError::from(elements_core::DomainError::from(error)))?;
        all.push(result);
    }
    let mut by_finding = BTreeMap::new();
    let mut pinned = 0;
    for result in &all {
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
    }
    let end = offset.saturating_add(page.limit).min(all.len());
    let results = all[offset..end].to_vec();
    let has_more = end < all.len();
    Ok(V8BatchResponse {
        schema_version: V8_RECONCILIATION_BATCH_SCHEMA_VERSION.into(),
        view_witness: view.view_witness.clone(),
        observation_witness,
        counts: V8BatchCounts {
            total: all.len(),
            by_finding,
            pinned,
            unpinned: all.len().saturating_sub(pinned),
        },
        returned: results.len(),
        results,
        has_more,
        continuation: has_more.then(|| encode_continuation(&binding, end)),
        view_conflicts: view.conflicts.len(),
    })
}

/// One pipeline for correspondence, containment, evidence, and guardrails.
pub fn reconcile_v8(
    view: &EffectiveIntentView,
    planned: &[V8PlannedCorrespondence],
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    page: &V8BatchPageRequest,
    root_bindings: &RootBindingInput,
) -> Result<V8ReconciliationReport, MachineError> {
    let structure = view.containment_structure_with_bindings(root_bindings);
    let batch = resolve_v8_correspondence_batch(view, planned, observed, options, page)?;
    Ok(V8ReconciliationReport {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION.into(),
        view_witness: view.view_witness.clone(),
        structure,
        batch,
    })
}

pub fn build_v8_bundle(
    view: &EffectiveIntentView,
    planned: &[V8PlannedCorrespondence],
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    page: &V8BatchPageRequest,
    root_bindings: &RootBindingInput,
    pin: Option<&IntentPin>,
) -> Result<V8ReconciliationBundle, MachineError> {
    if let Some(pin) = pin {
        validate_pin_for_view(view, pin)?;
    }
    let report = reconcile_v8(view, planned, observed, options, page, root_bindings)?;
    let working_unpinned = pin.is_none()
        && view.assembly.iter().any(|entry| {
            entry.selected_source_kind == elements_schema::IntentViewSourceKind::Working
                && !entry.selected_pinned
        });
    let evidence = V8IntentViewEvidence {
        view_witness: view.view_witness.clone(),
        pinned: pin.is_some(),
        pin_id: pin.map(|value| value.pin_id.to_string()),
        object_id: pin.map(|value| value.object_id.to_string()),
        source_ids: view
            .sources
            .iter()
            .map(|source| source.source_id.to_string())
            .collect(),
        working_unpinned,
    };
    let inputs = V8ReconciliationInputs {
        planned: planned.to_vec(),
        options: options.clone(),
        page: page.clone(),
        root_bindings: root_bindings.clone(),
    };
    let mut bundle = V8ReconciliationBundle {
        schema_version: V8_RECONCILIATION_BUNDLE_SCHEMA_VERSION.into(),
        bundle_id: V6Identity::new("v8-reconciliation-bundle:pending")
            .expect("pending v8 bundle identity"),
        view: evidence,
        observation: observed.clone(),
        inputs,
        report,
        content_witness: zero_witness(),
    };
    bundle.bundle_id = expected_bundle_id(&bundle);
    bundle.content_witness = witness(&bundle_without_witness(&bundle));
    Ok(bundle)
}

fn validate_pin_for_view(view: &EffectiveIntentView, pin: &IntentPin) -> Result<(), MachineError> {
    let expected = IntentPin::from_view(view, pin.provenance.clone());
    if pin != &expected {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "supplied intent pin does not reproduce the selected intent view",
            true,
        ));
    }
    Ok(())
}

/// Explicitly persist one disposable bundle using create-new semantics.
pub fn write_v8_bundle(
    repository_root: &Path,
    bundle: &V8ReconciliationBundle,
) -> Result<(), MachineError> {
    validate_v8_bundle(bundle)?;
    let path = repository_root.join(DEFAULT_V8_RECONCILIATION_BUNDLE);
    if path.exists() {
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "v8 reconciliation bundle already exists",
            false,
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            crate::io_machine_error("create v8 bundle directory", parent, &error)
        })?;
    }
    let bytes = serde_json::to_vec(bundle).map_err(|error| invalid(error.to_string()))?;
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&path)
        .map_err(|error| {
            crate::io_machine_error("create v8 reconciliation bundle", &path, &error)
        })?;
    use io::Write;
    file.write_all(&bytes)
        .and_then(|_| file.write_all(b"\n"))
        .map_err(|error| crate::io_machine_error("write v8 reconciliation bundle", &path, &error))
}

pub fn explain_v8_bundle(path: &Path) -> Result<V8ReconciliationReport, MachineError> {
    let bytes = fs::read(path)
        .map_err(|error| crate::io_machine_error("read v8 reconciliation bundle", path, &error))?;
    let bundle: V8ReconciliationBundle = serde_json::from_slice(&bytes)
        .map_err(|error| invalid(format!("decode v8 reconciliation bundle: {error}")))?;
    validate_v8_bundle(&bundle)?;
    Ok(bundle.report)
}

/// Promote one explicitly selected v8 bundle to append-only checkpoint
/// evidence. This does not create an accepted intent or architecture record.
pub fn retain_v8_bundle(
    repository_root: &Path,
    bundle: &V8ReconciliationBundle,
) -> Result<&'static str, MachineError> {
    validate_v8_bundle(bundle)?;
    let path = repository_root.join(DEFAULT_V8_RETAINED_CHECKPOINTS);
    let existing = match fs::read(&path) {
        Ok(bytes) => std::str::from_utf8(&bytes)
            .map_err(|error| invalid(format!("v8 checkpoint history is not UTF-8: {error}")))?
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                serde_json::from_str::<V8ReconciliationBundle>(line)
                    .map_err(|error| invalid(format!("decode v8 checkpoint: {error}")))
            })
            .collect::<Result<Vec<_>, _>>()?,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(crate::io_machine_error(
                "read v8 checkpoint history",
                &path,
                &error,
            ));
        }
    };
    for previous in &existing {
        validate_v8_bundle(previous)?;
    }
    if let Some(previous) = existing
        .iter()
        .find(|value| value.bundle_id == bundle.bundle_id)
    {
        if previous == bundle {
            return Ok("already_retained");
        }
        return Err(MachineError::new(
            ErrorKind::Conflict,
            "v8 checkpoint identity is bound to different evidence",
            false,
        ));
    }
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            crate::io_machine_error("create v8 checkpoint directory", parent, &error)
        })?;
    }
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(&path)
        .map_err(|error| crate::io_machine_error("append v8 checkpoint", &path, &error))?;
    use io::Write;
    serde_json::to_writer(&mut file, bundle).map_err(|error| invalid(error.to_string()))?;
    file.write_all(b"\n")
        .map_err(|error| crate::io_machine_error("append v8 checkpoint", &path, &error))?;
    Ok("retained")
}

pub fn explain_retained_v8_bundle(
    repository_root: &Path,
    bundle_id: &V6Identity,
) -> Result<V8ReconciliationReport, MachineError> {
    let path = repository_root.join(DEFAULT_V8_RETAINED_CHECKPOINTS);
    let bytes = fs::read(&path)
        .map_err(|error| crate::io_machine_error("read v8 checkpoint history", &path, &error))?;
    for line in std::str::from_utf8(&bytes)
        .map_err(|error| invalid(error.to_string()))?
        .lines()
        .filter(|line| !line.trim().is_empty())
    {
        let bundle: V8ReconciliationBundle = serde_json::from_str(line)
            .map_err(|error| invalid(format!("decode v8 checkpoint: {error}")))?;
        if &bundle.bundle_id == bundle_id {
            validate_v8_bundle(&bundle)?;
            return Ok(bundle.report);
        }
    }
    Err(MachineError::new(
        ErrorKind::NotFound,
        "v8 checkpoint was not found",
        false,
    ))
}

#[derive(Serialize)]
struct ContinuationBinding<'a> {
    view: &'a str,
    observation: String,
    planned: String,
    policy: String,
    limit: usize,
}

fn continuation_binding(
    view: &EffectiveIntentView,
    planned: &[V8PlannedCorrespondence],
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    limit: usize,
) -> String {
    witness(&ContinuationBinding {
        view: &view.view_witness,
        observation: witness(observed).to_string(),
        planned: witness(&planned).to_string(),
        policy: witness(options).to_string(),
        limit,
    })
    .to_string()
}

fn encode_continuation(binding: &str, offset: usize) -> String {
    format!("v8:{binding}:{offset}")
}

fn decode_continuation(token: &str, binding: &str) -> Result<usize, MachineError> {
    let Some(rest) = token.strip_prefix("v8:") else {
        return Err(V8BatchError::StaleContinuation.into());
    };
    let Some((actual, offset)) = rest.rsplit_once(':') else {
        return Err(V8BatchError::StaleContinuation.into());
    };
    if actual != binding {
        return Err(V8BatchError::StaleContinuation.into());
    }
    offset
        .parse()
        .map_err(|_| V8BatchError::StaleContinuation.into())
}

fn bundle_without_witness(bundle: &V8ReconciliationBundle) -> V8ReconciliationBundle {
    let mut copy = bundle.clone();
    copy.content_witness = zero_witness();
    copy
}

fn expected_bundle_id(bundle: &V8ReconciliationBundle) -> V6Identity {
    identity(
        "v8-reconciliation-bundle",
        &(
            bundle.schema_version.as_str(),
            &bundle.view,
            &bundle.observation,
            &bundle.inputs,
            &bundle.report,
        ),
    )
}

fn validate_v8_bundle(bundle: &V8ReconciliationBundle) -> Result<(), MachineError> {
    if bundle.schema_version != V8_RECONCILIATION_BUNDLE_SCHEMA_VERSION {
        return Err(invalid("unsupported v8 reconciliation bundle schema"));
    }
    if bundle.bundle_id != expected_bundle_id(bundle) {
        return Err(invalid("v8 reconciliation bundle identity mismatch"));
    }
    if bundle.content_witness != witness(&bundle_without_witness(bundle)) {
        return Err(invalid("v8 reconciliation bundle content witness mismatch"));
    }
    Ok(())
}

fn witness<T: Serialize>(value: &T) -> ContentWitness {
    let bytes = serde_json::to_vec(value).expect("v8 evidence serializes");
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-8.reconciliation/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("v8 witness")
}

fn identity<T: Serialize>(prefix: &str, value: &T) -> V6Identity {
    V6Identity::new(format!("{prefix}:{}", witness(value))).expect("v8 bundle identity")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent_pinning::{
        DEFAULT_INTENT_PIN_STORE, IntentAcceptanceRequest, IntentReviewProfile, accept_intent_pin,
        pin_intent_view, reproduce_intent_pin,
    };
    use elements_core::{
        guardrails_v8::V8Operation,
        intent_view::{IntentViewRequest, compose_intent_view},
    };
    use elements_schema::{
        IntentVersionSelection, IntentViewSource, IntentViewSourceKind, V8Finding,
        WorkingIntentLifecycle,
    };
    use serde_json::json;

    fn witness(fill: char) -> String {
        format!("sha256:{}", fill.to_string().repeat(64))
    }

    fn intent(
        intent_id: &str,
        revision_id: &str,
        content_fill: char,
        lifecycle: &str,
        path: &str,
    ) -> elements_schema::V8IntentElement {
        serde_json::from_value(json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": intent_id,
            "revision_id": revision_id,
            "content_witness": witness(content_fill),
            "lifecycle": lifecycle,
            "project_id": "project:test",
            "kind": "file",
            "name": intent_id,
            "repo_relative_path": path,
            "language": "rust",
            "content": {"origin": "authored"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap()
    }

    fn source(
        source_id: &str,
        kind: IntentViewSourceKind,
        precedence: u32,
        elements: Vec<elements_schema::V8IntentElement>,
    ) -> IntentViewSource {
        IntentViewSource {
            source_id: V6Identity::new(source_id).unwrap(),
            kind,
            precedence,
            version: None,
            lifecycle: None,
            elements,
            scope: elements_schema::IntentScope::default(),
        }
    }

    fn compose(sources: &[IntentViewSource], request: &IntentViewRequest) -> EffectiveIntentView {
        compose_intent_view(sources, request).unwrap()
    }

    fn view() -> EffectiveIntentView {
        compose_intent_view(
            &[source(
                "working:intent",
                IntentViewSourceKind::Working,
                1,
                vec![intent(
                    "intent:a",
                    "intent-revision:a:1",
                    'a',
                    "working",
                    "src/a.rs",
                )],
            )],
            &IntentViewRequest::default(),
        )
        .unwrap()
    }

    fn planned_for(intent_id: &str, path: &str) -> V8PlannedCorrespondence {
        serde_json::from_value(json!({
            "schema_version": "elements.planned-correspondence/2.0",
            "record_type": "planned_correspondence",
            "planned_correspondence_id": format!("planned:{intent_id}"),
            "intent_element_id": intent_id,
            "intent_version": {"mode": "current"},
            "applicability": {"project_id": "project:test"},
            "match": {
                "element_kind": "file",
                "repo_relative_path": path,
                "language": "rust",
                "cardinality": "one"
            }
        }))
        .unwrap()
    }

    fn planned() -> V8PlannedCorrespondence {
        planned_for("intent:a", "src/a.rs")
    }

    fn observed_element(
        element_id: &str,
        path: &str,
        content_fill: char,
    ) -> elements_schema::ObservedElementRecord {
        serde_json::from_value(json!({
            "schema_version": "elements.graph/2.0",
            "record_type": "observed_element",
            "id": element_id,
            "revision_id": format!("observed-revision:{element_id}:1"),
            "element_kind": "file",
            "content_witness": witness(content_fill),
            "semantic_locator": {"repo_relative_path": path, "language": "rust"},
            "snapshot": {
                "snapshot_id": "snapshot:test",
                "content_witness": witness('c'),
                "observed_at": "2026-08-18T00:00:00Z",
                "provider_id": "provider:test"
            },
            "applicability": {"project_id": "project:test"},
            "provenance": {"kind": "observed", "actor": "provider:test"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap()
    }

    fn observed() -> V8ObservedState {
        V8ObservedState::complete(vec![observed_element("observed:a", "src/a.rs", 'b')])
    }

    fn provenance() -> crate::intent_pinning::IntentPinProvenance {
        crate::intent_pinning::IntentPinProvenance {
            actor: V6Identity::new("actor:test").unwrap(),
            pinned_at: V6Identity::new("2026-08-18T00:00:00Z").unwrap(),
        }
    }

    #[test]
    fn batch_counts_cover_all_results_and_continuations_bind_the_view() {
        let view = view();
        let planned = vec![planned(), planned()];
        let observed = observed();
        let first = resolve_v8_correspondence_batch(
            &view,
            &planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 1,
            },
        )
        .unwrap();
        assert_eq!(first.counts.total, 2);
        assert_eq!(first.counts.by_finding["matched"], 2);
        assert_eq!(first.returned, 1);
        let token = first.continuation.clone().unwrap();
        let second = resolve_v8_correspondence_batch(
            &view,
            &planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: Some(token.clone()),
                limit: 1,
            },
        )
        .unwrap();
        assert_eq!(second.returned, 1);
        assert!(!second.has_more);
        let stale = resolve_v8_correspondence_batch(
            &view,
            &planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: Some(token),
                limit: 2,
            },
        )
        .unwrap_err();
        assert_eq!(stale.kind, ErrorKind::StaleState);
    }

    #[test]
    fn continuations_are_stale_when_any_request_binding_changes() {
        let selected = view();
        let planned = vec![planned(), planned()];
        let observed = observed();
        let first = resolve_v8_correspondence_batch(
            &selected,
            &planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 1,
            },
        )
        .unwrap();
        let token = first.continuation.unwrap();
        let page = || V8BatchPageRequest {
            continuation: Some(token.clone()),
            limit: 1,
        };

        let changed_view = compose(
            &[source(
                "working:replacement",
                IntentViewSourceKind::Working,
                1,
                selected.elements.clone(),
            )],
            &IntentViewRequest::default(),
        );
        let changed_observation =
            V8ObservedState::complete(vec![observed_element("observed:a", "src/a.rs", 'd')]);
        let mut changed_scope = planned.clone();
        changed_scope[0].applicability.scope_path_patterns =
            vec![V6Identity::new("src/**").unwrap()];
        let changed_policy = V8ResolutionOptions {
            guardrail_context: elements_core::guardrails_v8::V8GuardrailContext {
                operation: Some(V8Operation::Observe),
                ..Default::default()
            },
            ..Default::default()
        };

        for error in [
            resolve_v8_correspondence_batch(
                &changed_view,
                &planned,
                &observed,
                &V8ResolutionOptions::default(),
                &page(),
            ),
            resolve_v8_correspondence_batch(
                &selected,
                &planned,
                &changed_observation,
                &V8ResolutionOptions::default(),
                &page(),
            ),
            resolve_v8_correspondence_batch(
                &selected,
                &changed_scope,
                &observed,
                &V8ResolutionOptions::default(),
                &page(),
            ),
            resolve_v8_correspondence_batch(
                &selected,
                &planned,
                &observed,
                &changed_policy,
                &page(),
            ),
            resolve_v8_correspondence_batch(
                &selected,
                &planned,
                &observed,
                &V8ResolutionOptions::default(),
                &V8BatchPageRequest {
                    continuation: Some(token),
                    limit: 2,
                },
            ),
        ] {
            assert_eq!(error.unwrap_err().kind, ErrorKind::StaleState);
        }
    }

    #[test]
    fn empty_greenfield_state_returns_not_yet_realized_without_acceptance() {
        let view = view();
        let result = resolve_v8_correspondence_batch(
            &view,
            &[planned()],
            &V8ObservedState {
                coverage: elements_schema::ObservationCoverage::Complete,
                greenfield: true,
                ..V8ObservedState::default()
            },
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
        )
        .unwrap();
        assert_eq!(result.results[0].finding, V8Finding::NotYetRealized);
        assert_eq!(
            result.results[0].intent_lifecycle,
            elements_schema::WorkingIntentLifecycle::Working
        );
    }

    #[test]
    fn proposed_intent_is_reconciled_without_a_lifecycle_gate() {
        let proposed = compose(
            &[source(
                "working:proposed",
                IntentViewSourceKind::Working,
                1,
                vec![intent(
                    "intent:a",
                    "intent-revision:a:proposed",
                    'a',
                    "proposed",
                    "src/a.rs",
                )],
            )],
            &IntentViewRequest::default(),
        );
        let report = reconcile_selected_view(
            &proposed,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &observed(),
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(report.batch.results[0].finding, V8Finding::Matched);
        assert_eq!(
            report.batch.results[0].intent_version_status,
            elements_schema::IntentVersionStatus::ProposedUnpinned
        );
    }

    #[test]
    fn reconciliation_covers_empty_and_partially_realized_greenfield_views() {
        let empty = compose(&[], &IntentViewRequest::default());
        let empty_report = reconcile_selected_view(
            &empty,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &V8ObservedState {
                coverage: elements_schema::ObservationCoverage::Complete,
                greenfield: true,
                ..V8ObservedState::default()
            },
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(empty_report.batch.counts.total, 0);
        assert!(empty_report.batch.results.is_empty());

        let partial_view = compose(
            &[source(
                "working:greenfield",
                IntentViewSourceKind::Working,
                1,
                vec![
                    intent(
                        "intent:a",
                        "intent-revision:a:1",
                        'a',
                        "working",
                        "src/a.rs",
                    ),
                    intent(
                        "intent:b",
                        "intent-revision:b:1",
                        'b',
                        "working",
                        "src/b.rs",
                    ),
                ],
            )],
            &IntentViewRequest::default(),
        );
        let mut partial_observation = observed();
        partial_observation.greenfield = true;
        let report = reconcile_selected_view(
            &partial_view,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &partial_observation,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(report.batch.counts.total, 2);
        assert_eq!(report.batch.counts.by_finding["matched"], 1);
        assert_eq!(report.batch.counts.by_finding["notyetrealized"], 1);
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn accepted_base_overlay_and_pinned_history_select_the_exact_revision() {
        let root = tempfile::tempdir().unwrap();
        let accepted = source(
            "accepted:base",
            IntentViewSourceKind::Accepted,
            1,
            vec![intent(
                "intent:a",
                "intent-revision:a:accepted",
                'a',
                "accepted",
                "src/accepted.rs",
            )],
        );
        let accepted_view = compose(
            std::slice::from_ref(&accepted),
            &IntentViewRequest::default(),
        );
        let accepted_pin = pin_intent_view(root.path(), &accepted_view, provenance()).unwrap();
        let pin_path = root.path().join(DEFAULT_INTENT_PIN_STORE);
        let accepted_bytes = fs::read(&pin_path).unwrap();
        accept_intent_pin(
            root.path(),
            &IntentAcceptanceRequest {
                pin_id: accepted_pin.pin_id.clone(),
                expected_view_witness: accepted_pin.view_witness.clone(),
                profile: IntentReviewProfile::Lightweight,
                actor: V6Identity::new("reviewer:test").unwrap(),
                decided_at: V6Identity::new("2026-08-18T00:01:00Z").unwrap(),
                rationale: V6Identity::new("accept base intent").unwrap(),
                predecessor_pin_id: None,
                current_authority_witness: None,
            },
        )
        .unwrap();
        let working = source(
            "working:overlay",
            IntentViewSourceKind::Working,
            2,
            vec![intent(
                "intent:a",
                "intent-revision:a:working",
                'b',
                "working",
                "src/working.rs",
            )],
        );
        let live = compose(
            &[accepted.clone(), working.clone()],
            &IntentViewRequest::default(),
        );
        let live_report = reconcile_selected_view(
            &live,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &V8ObservedState::complete(vec![observed_element(
                "observed:working",
                "src/working.rs",
                'd',
            )]),
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(
            live_report.batch.results[0].intent_revision_id,
            V6Identity::new("intent-revision:a:working").unwrap()
        );
        assert_eq!(
            live_report.batch.results[0].intent_version_status,
            elements_schema::IntentVersionStatus::WorkingUnpinned
        );
        assert_eq!(fs::read(&pin_path).unwrap(), accepted_bytes);
        let reproduced = reproduce_intent_pin(
            root.path(),
            &accepted_pin.pin_id,
            &accepted_pin.view_witness,
        )
        .unwrap();
        assert_eq!(reproduced, accepted_view);

        let mut historical = accepted;
        historical.elements[0].lifecycle = WorkingIntentLifecycle::Superseded;
        let historical_view = compose(
            &[historical, working],
            &IntentViewRequest {
                version: Some(IntentVersionSelection::Pinned {
                    revision_id: V6Identity::new("intent-revision:a:accepted").unwrap(),
                    witness: ContentWitness::new(witness('a')).unwrap(),
                    object_id: None,
                }),
                include_history: true,
                ..IntentViewRequest::default()
            },
        );
        let historical_report = reconcile_selected_view(
            &historical_view,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &V8ObservedState::complete(vec![observed_element(
                "observed:accepted",
                "src/accepted.rs",
                'e',
            )]),
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(
            historical_report.batch.results[0].intent_revision_id,
            V6Identity::new("intent-revision:a:accepted").unwrap()
        );
        assert_eq!(
            historical_report.batch.results[0].intent_version_status,
            elements_schema::IntentVersionStatus::HistoricalPinned
        );
    }

    #[test]
    fn bundle_and_retained_checkpoint_preserve_unpinned_working_evidence() {
        let root = tempfile::tempdir().unwrap();
        let view = view();
        let observed = observed();
        let bundle = build_v8_bundle(
            &view,
            &[planned()],
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
            None,
        )
        .unwrap();
        assert!(bundle.view.working_unpinned);
        write_v8_bundle(root.path(), &bundle).unwrap();
        assert_eq!(retain_v8_bundle(root.path(), &bundle).unwrap(), "retained");
        assert_eq!(
            retain_v8_bundle(root.path(), &bundle).unwrap(),
            "already_retained"
        );
        let explained = explain_retained_v8_bundle(root.path(), &bundle.bundle_id).unwrap();
        assert_eq!(explained.batch.counts.total, 1);
    }

    #[test]
    fn bundles_accept_only_the_exact_pin_for_the_selected_view() {
        let selected = view();
        let observed = observed();
        let pin = IntentPin::from_view(&selected, provenance());
        assert_eq!(pin.view().unwrap(), selected);
        let bundle = build_v8_bundle(
            &selected,
            &[planned()],
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
            Some(&pin),
        )
        .unwrap();
        assert!(bundle.view.pinned);
        assert!(!bundle.view.working_unpinned);
        assert_eq!(bundle.view.pin_id.as_deref(), Some(pin.pin_id.as_str()));

        let mut mismatches = Vec::new();
        let mut wrong_witness = pin.clone();
        wrong_witness.view_witness = ContentWitness::new(witness('f')).unwrap();
        mismatches.push(wrong_witness);
        let mut wrong_object = pin.clone();
        wrong_object.object_id = V6Identity::new("intent-object:wrong").unwrap();
        mismatches.push(wrong_object);
        let mut wrong_content = pin;
        wrong_content.elements[0].content = json!({"origin": "different"});
        mismatches.push(wrong_content);

        for mismatch in mismatches {
            let error = build_v8_bundle(
                &selected,
                &[planned()],
                &observed,
                &V8ResolutionOptions::default(),
                &V8BatchPageRequest {
                    continuation: None,
                    limit: 8,
                },
                &RootBindingInput::default(),
                Some(&mismatch),
            )
            .unwrap_err();
            assert_eq!(error.kind, ErrorKind::Conflict);
        }
    }

    #[test]
    fn bundle_identity_binds_observation_policy_page_and_result_evidence() {
        let selected = view();
        let planned = vec![planned()];
        let observed = observed();
        let build = |observed: &V8ObservedState, options: &V8ResolutionOptions, limit: usize| {
            build_v8_bundle(
                &selected,
                &planned,
                observed,
                options,
                &V8BatchPageRequest {
                    continuation: None,
                    limit,
                },
                &RootBindingInput::default(),
                None,
            )
            .unwrap()
        };
        let baseline = build(&observed, &V8ResolutionOptions::default(), 8);
        let changed_observation =
            V8ObservedState::complete(vec![observed_element("observed:a", "src/a.rs", 'd')]);
        let observed_bundle = build(&changed_observation, &V8ResolutionOptions::default(), 8);
        let changed_policy = V8ResolutionOptions {
            guardrail_context: elements_core::guardrails_v8::V8GuardrailContext {
                operation: Some(V8Operation::Observe),
                ..Default::default()
            },
            ..Default::default()
        };
        let policy_bundle = build(&observed, &changed_policy, 8);
        let page_bundle = build(&observed, &V8ResolutionOptions::default(), 9);

        assert_ne!(baseline.bundle_id, observed_bundle.bundle_id);
        assert_ne!(baseline.bundle_id, policy_bundle.bundle_id);
        assert_ne!(baseline.bundle_id, page_bundle.bundle_id);
        assert_eq!(baseline.report, policy_bundle.report);
        assert_eq!(baseline.report, page_bundle.report);

        let mut forged_result = baseline.clone();
        forged_result.report.batch.results[0].finding = V8Finding::Absent;
        forged_result.content_witness = super::witness(&bundle_without_witness(&forged_result));
        assert!(validate_v8_bundle(&forged_result).is_err());
    }

    #[test]
    fn reconcile_bundle_visualization_and_explanation_do_not_write_intent_authority() {
        let root = tempfile::tempdir().unwrap();
        let acceptance_path = root
            .path()
            .join(crate::intent_pinning::DEFAULT_INTENT_ACCEPTANCE_STORE);
        fs::create_dir_all(acceptance_path.parent().unwrap()).unwrap();
        fs::write(&acceptance_path, b"existing accepted authority\n").unwrap();
        let authority_before = fs::read(&acceptance_path).unwrap();
        let selected = view();
        let observed = observed();
        let report = reconcile_selected_view(
            &selected,
            &serde_json::from_value(json!({"project_id": "project:test"})).unwrap(),
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
        )
        .unwrap();
        assert_eq!(report.view_witness, selected.view_witness);
        let bundle = build_v8_bundle(
            &selected,
            &[planned()],
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest {
                continuation: None,
                limit: 8,
            },
            &RootBindingInput::default(),
            None,
        )
        .unwrap();
        write_v8_bundle(root.path(), &bundle).unwrap();
        assert_eq!(retain_v8_bundle(root.path(), &bundle).unwrap(), "retained");
        let explained =
            explain_v8_bundle(&root.path().join(DEFAULT_V8_RECONCILIATION_BUNDLE)).unwrap();
        assert_eq!(explained, bundle.report);
        assert_eq!(fs::read(&acceptance_path).unwrap(), authority_before);
        assert!(
            !root
                .path()
                .join(crate::intent_pinning::DEFAULT_INTENT_PIN_STORE)
                .exists()
        );
    }
}
