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
pub struct V8ReconciliationBundle {
    pub schema_version: String,
    pub bundle_id: V6Identity,
    pub view: V8IntentViewEvidence,
    pub observation: V8ObservedState,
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
            intent_version: elements_schema::IntentVersionSelection::Current,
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
    let report = reconcile_v8(view, planned, observed, options, page, root_bindings)?;
    let working_unpinned = view.assembly.iter().any(|entry| {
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
    let bundle_id = identity(
        "v8-reconciliation-bundle",
        &(view.view_witness.as_str(), &report.batch.counts),
    );
    let mut bundle = V8ReconciliationBundle {
        schema_version: V8_RECONCILIATION_BUNDLE_SCHEMA_VERSION.into(),
        bundle_id,
        view: evidence,
        observation: observed.clone(),
        report,
        content_witness: zero_witness(),
    };
    bundle.content_witness = witness(&bundle_without_witness(&bundle));
    Ok(bundle)
}

/// Explicitly persist one disposable bundle using create-new semantics.
pub fn write_v8_bundle(
    repository_root: &Path,
    bundle: &V8ReconciliationBundle,
) -> Result<(), MachineError> {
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
    if bundle.content_witness != witness(&bundle_without_witness(&bundle)) {
        return Err(invalid("v8 reconciliation bundle content witness mismatch"));
    }
    Ok(bundle.report)
}

/// Promote one explicitly selected v8 bundle to append-only checkpoint
/// evidence. This does not create an accepted intent or architecture record.
pub fn retain_v8_bundle(
    repository_root: &Path,
    bundle: &V8ReconciliationBundle,
) -> Result<&'static str, MachineError> {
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
            if bundle.content_witness != witness(&bundle_without_witness(&bundle)) {
                return Err(invalid("v8 checkpoint content witness mismatch"));
            }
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
    use elements_core::intent_view::{IntentViewRequest, compose_intent_view};
    use elements_schema::{IntentViewSource, IntentViewSourceKind, V8Finding};
    use serde_json::json;

    fn witness(fill: char) -> String {
        format!("sha256:{}", fill.to_string().repeat(64))
    }

    fn view() -> EffectiveIntentView {
        let element = serde_json::from_value(json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:a",
            "revision_id": "intent-revision:a:1",
            "content_witness": witness('a'),
            "lifecycle": "working",
            "project_id": "project:test",
            "kind": "file",
            "name": "a",
            "repo_relative_path": "src/a.rs",
            "language": "rust",
            "content": {"origin": "authored"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap();
        compose_intent_view(
            &[IntentViewSource {
                source_id: V6Identity::new("working:intent").unwrap(),
                kind: IntentViewSourceKind::Working,
                precedence: 1,
                version: None,
                lifecycle: None,
                elements: vec![element],
                scope: elements_schema::IntentScope::default(),
            }],
            &IntentViewRequest::default(),
        )
        .unwrap()
    }

    fn planned() -> V8PlannedCorrespondence {
        serde_json::from_value(json!({
            "schema_version": "elements.planned-correspondence/2.0",
            "record_type": "planned_correspondence",
            "planned_correspondence_id": "planned:a",
            "intent_element_id": "intent:a",
            "intent_version": {"mode": "current"},
            "applicability": {"project_id": "project:test"},
            "match": {
                "element_kind": "file",
                "repo_relative_path": "src/a.rs",
                "language": "rust",
                "cardinality": "one"
            }
        }))
        .unwrap()
    }

    fn observed() -> V8ObservedState {
        V8ObservedState::complete(vec![
            serde_json::from_value(json!({
                "schema_version": "elements.graph/2.0",
                "record_type": "observed_element",
                "id": "observed:a",
                "revision_id": "observed-revision:a:1",
                "element_kind": "file",
                "content_witness": witness('b'),
                "semantic_locator": {"repo_relative_path": "src/a.rs", "language": "rust"},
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
            .unwrap(),
        ])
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
}
