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

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use elements_core::{
    V8ObservedState, V8ResolutionOptions,
    correspondence_v8::{
        resolve_v8_correspondence_and_validate, resolve_v8_correspondence_with_validated_state,
    },
    intent_view::{
        EffectiveIntentView, IntentStructureFinding, IntentStructureFindingKind, IntentViewRequest,
        IntentViewStructure, RootBindingConfidence, RootBindingEvidence, RootBindingEvidenceSource,
        RootBindingInput, compose_intent_view,
    },
    planned_assertions::RetainedAssertions,
    resolve_v8_correspondence,
};
use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, AssertionLifecycle, ContentWitness, CoverageState,
    IntentScope, IntentVersionSelection, IntentViewSource, IntentViewSourceKind,
    MappingCardinality, ObservationCoverage, ObservedElementRecord, PlannedArchitectureAssertion,
    PlannedAssertionTarget, PlannedCorrespondenceLifecycle, PlannedCorrespondenceRevision,
    SnapshotWitness, V6Identity, V6Record, V8_INTENT_ELEMENT_SCHEMA_VERSION,
    V8_INTENT_VIEW_SCHEMA_VERSION, V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION, V8Cardinality,
    V8CorrespondenceResult, V8IntentElement, V8MatchExpectation, V8PlannedCorrespondence,
    V8Selector, WorkingIntentLifecycle,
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

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8BatchPageRequest {
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    #[serde(default = "default_page_limit")]
    pub limit: usize,
}

impl Default for V8BatchPageRequest {
    fn default() -> Self {
        Self {
            continuation: None,
            limit: default_page_limit(),
        }
    }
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

/// Read-only compatibility projection of retained v6/v7 authority into the
/// lifecycle-neutral v8 evaluator. The source records remain byte-for-byte
/// untouched and continue to be available through their native operations.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct LegacyV8Inputs {
    pub view: EffectiveIntentView,
    pub planned: Vec<V8PlannedCorrespondence>,
}

/// Load the repository-owned current observation projection for a read-only
/// Specification 8 operation.  This function never invokes scaffold or
/// changes any canonical artifact; the caller receives exactly the persisted
/// snapshot and its evidence coverage.
pub fn repository_current_observed_state(
    repository_root: &Path,
    applicability: &ApplicabilityContext,
) -> Result<V8ObservedState, MachineError> {
    let path = repository_root.join(crate::scaffold::DEFAULT_OBSERVATIONS_OUTPUT);
    let records = crate::change_provider::load_current_observation_records(&path)?;
    let mut snapshots = BTreeMap::<String, SnapshotWitness>::new();
    let mut elements = BTreeMap::<String, ObservedElementRecord>::new();
    let mut saw_complete = false;
    let mut saw_partial = false;

    for record in records {
        match record {
            crate::change_provider::CurrentObservationRecord::Element(value)
                if value.applicability.project_id == applicability.project_id =>
            {
                snapshots.insert(
                    value.snapshot.snapshot_id.to_string(),
                    value.snapshot.clone(),
                );
                elements.insert(value.id.to_string(), value);
            }
            crate::change_provider::CurrentObservationRecord::Coverage(value)
                if value.applicability.project_id == applicability.project_id =>
            {
                snapshots.insert(value.snapshot.snapshot_id.to_string(), value.snapshot);
                match value.state {
                    CoverageState::Complete => saw_complete = true,
                    CoverageState::Partial | CoverageState::Indeterminate => saw_partial = true,
                    CoverageState::NotObserved | CoverageState::NotApplicable => {}
                }
            }
            _ => {}
        }
    }

    let snapshot = match snapshots.len() {
        0 => {
            return Err(MachineError::new(
                ErrorKind::NotFound,
                format!(
                    "repository-current observation is unavailable for project {}",
                    applicability.project_id
                ),
                true,
            )
            .with_detail("path", path.display().to_string()));
        }
        1 => snapshots.into_values().next().expect("one snapshot exists"),
        _ => {
            return Err(MachineError::new(
                ErrorKind::Conflict,
                "repository-current observation contains multiple snapshots",
                false,
            )
            .with_detail("path", path.display().to_string()));
        }
    };

    let mut coverage = if saw_partial {
        ObservationCoverage::Partial
    } else if saw_complete {
        ObservationCoverage::Complete
    } else if elements.is_empty() {
        ObservationCoverage::Missing
    } else {
        ObservationCoverage::Partial
    };
    let scaffold = repository_root.join(crate::scaffold::DEFAULT_OUTPUT);
    if scaffold.is_file()
        && crate::scaffold::freshness_status(Some(repository_root), &scaffold) == "stale"
    {
        coverage = ObservationCoverage::Stale;
    }
    let greenfield = coverage == ObservationCoverage::Complete && elements.is_empty();
    let elements = elements.into_values().collect::<Vec<_>>();
    Ok(V8ObservedState {
        elements,
        coverage,
        snapshot: Some(snapshot),
        scope: Some(IntentScope {
            element_ids: applicability.scope_element_ids.clone(),
            path_patterns: applicability.scope_path_patterns.clone(),
            repository: applicability.repository.clone(),
            project_id: Some(applicability.project_id.clone()),
        }),
        greenfield,
    })
}

/// Compose current v6 planned-node heads and retained accepted history into a
/// v8 intent view, then translate active current v7 plans without discarding
/// exact assertion pins.
pub fn legacy_v6_v7_inputs(
    records: &[V6Record],
    revisions: &[PlannedCorrespondenceRevision],
    request: &IntentViewRequest,
) -> Result<LegacyV8Inputs, MachineError> {
    let sources = legacy_v6_intent_sources(records)?;
    let view = compose_intent_view(&sources, request)
        .map_err(|error| invalid(format!("compose legacy v6 intent view: {error}")))?;
    let planned = legacy_v7_planned_correspondences(revisions)?;
    Ok(LegacyV8Inputs { view, planned })
}

/// Decode immutable v6 node assertions as v8 view sources. Accepted revisions
/// form a pinned base; current proposed/deferred revisions form an ordinary
/// overlay; terminal current heads become non-authoritative tombstones.
pub fn legacy_v6_intent_sources(
    records: &[V6Record],
) -> Result<Vec<IntentViewSource>, MachineError> {
    let assertions = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    if assertions.is_empty() {
        return Ok(Vec::new());
    }
    let retained = RetainedAssertions::try_from_records(assertions.clone())?;
    let current = retained
        .current_revisions()
        .map(|assertion| (assertion.assertion_id.to_string(), assertion))
        .collect::<BTreeMap<_, _>>();
    let parents = legacy_v6_parent_ids(current.values().copied())?;

    let mut accepted = assertions
        .iter()
        .filter(|assertion| {
            assertion.lifecycle == AssertionLifecycle::Accepted
                && matches!(assertion.target, PlannedAssertionTarget::Node { .. })
        })
        .map(|assertion| legacy_v6_element(assertion, &parents, false))
        .collect::<Result<Vec<_>, _>>()?;
    accepted.sort_by(|left, right| {
        left.intent_element_id
            .cmp(&right.intent_element_id)
            .then(left.recorded_at.cmp(&right.recorded_at))
            .then(left.revision_id.cmp(&right.revision_id))
    });

    let mut overlay = current
        .values()
        .filter(|assertion| {
            assertion.lifecycle != AssertionLifecycle::Accepted
                && matches!(assertion.target, PlannedAssertionTarget::Node { .. })
        })
        .map(|assertion| {
            let terminal = matches!(
                assertion.lifecycle,
                AssertionLifecycle::Withdrawn
                    | AssertionLifecycle::NotApplicable
                    | AssertionLifecycle::Superseded
            );
            legacy_v6_element(assertion, &parents, terminal)
        })
        .collect::<Result<Vec<_>, _>>()?;
    overlay.sort_by(|left, right| left.intent_element_id.cmp(&right.intent_element_id));

    let mut sources = Vec::new();
    if !accepted.is_empty() {
        sources.push(IntentViewSource {
            source_id: V6Identity::new("legacy-v6-accepted-base")
                .expect("static v6 compatibility source identity"),
            kind: IntentViewSourceKind::Accepted,
            precedence: 0,
            version: None,
            lifecycle: Some(WorkingIntentLifecycle::Accepted),
            elements: accepted,
            scope: IntentScope::default(),
        });
    }
    if !overlay.is_empty() {
        sources.push(IntentViewSource {
            source_id: V6Identity::new("legacy-v6-current-overlay")
                .expect("static v6 compatibility source identity"),
            kind: IntentViewSourceKind::Working,
            precedence: 1,
            version: Some(IntentVersionSelection::Current),
            lifecycle: None,
            elements: overlay,
            scope: IntentScope::default(),
        });
    }
    Ok(sources)
}

fn legacy_v6_element(
    assertion: &PlannedArchitectureAssertion,
    parents: &BTreeMap<String, V6Identity>,
    tombstone: bool,
) -> Result<V8IntentElement, MachineError> {
    let PlannedAssertionTarget::Node {
        name,
        description,
        element_kind,
        ..
    } = &assertion.target
    else {
        return Err(invalid(
            "only v6 node assertions can become v8 intent elements",
        ));
    };
    let lifecycle = if tombstone {
        WorkingIntentLifecycle::Working
    } else {
        match assertion.lifecycle {
            AssertionLifecycle::Accepted => WorkingIntentLifecycle::Accepted,
            AssertionLifecycle::Proposed | AssertionLifecycle::Deferred => {
                WorkingIntentLifecycle::Proposed
            }
            AssertionLifecycle::Withdrawn
            | AssertionLifecycle::NotApplicable
            | AssertionLifecycle::Superseded => WorkingIntentLifecycle::Retired,
        }
    };
    let mut extensions = BTreeMap::new();
    extensions.insert(
        "legacy_v6_lifecycle".into(),
        serde_json::to_value(assertion.lifecycle)
            .map_err(|error| invalid(format!("encode v6 lifecycle: {error}")))?,
    );
    extensions.insert(
        "legacy_v6_assertion".into(),
        serde_json::to_value(assertion)
            .map_err(|error| invalid(format!("encode v6 assertion: {error}")))?,
    );
    Ok(V8IntentElement {
        schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
        record_type: "intent_element".into(),
        intent_element_id: assertion.assertion_id.clone(),
        revision_id: assertion.id.clone(),
        content_witness: Some(assertion.content_witness.clone()),
        lifecycle,
        project_id: Some(assertion.project_id.clone()),
        parent_id: parents.get(assertion.assertion_id.as_str()).cloned(),
        explicit_root: element_kind.as_str() == "semantic/codebase",
        kind: element_kind.clone(),
        observed_kind: None,
        name: Some(name.to_string()),
        repo_relative_path: None,
        language: None,
        selector: Some(V8Selector {
            element_ids: Vec::new(),
            element_kinds: vec![element_kind.clone()],
            path_patterns: Vec::new(),
            languages: Vec::new(),
            tags: Vec::new(),
        }),
        scope: IntentScope {
            project_id: Some(assertion.project_id.clone()),
            ..IntentScope::default()
        },
        tombstone,
        content: serde_json::json!({
            "description": description,
            "rationale": assertion.rationale,
            "target": assertion.target,
        }),
        recorded_at: assertion.recorded_at.to_string(),
        extensions,
    })
}

fn legacy_v6_parent_ids<'a>(
    assertions: impl IntoIterator<Item = &'a PlannedArchitectureAssertion>,
) -> Result<BTreeMap<String, V6Identity>, MachineError> {
    let mut candidates = BTreeMap::<String, BTreeSet<V6Identity>>::new();
    for assertion in assertions {
        if !matches!(
            assertion.lifecycle,
            AssertionLifecycle::Proposed
                | AssertionLifecycle::Accepted
                | AssertionLifecycle::Deferred
        ) {
            continue;
        }
        let pair = match &assertion.target {
            PlannedAssertionTarget::Placement {
                ancestor,
                descendant,
                match_semantics: elements_schema::PlacementMatch::Direct,
                ..
            } => endpoint_id(descendant).zip(endpoint_id(ancestor)),
            PlannedAssertionTarget::Relationship {
                source,
                target,
                relationship_type_id: Some(relationship),
                strength: elements_schema::AssertionStrength::Required,
                match_semantics: elements_schema::RelationshipMatch::Direct,
                ..
            } if relationship.as_str() == "elements.core/semantic_member_of" => {
                endpoint_id(source).zip(endpoint_id(target))
            }
            _ => None,
        };
        if let Some((child, parent)) = pair {
            candidates
                .entry(child.to_string())
                .or_default()
                .insert(parent.clone());
        }
    }
    let mut parents = BTreeMap::new();
    for (child, values) in candidates {
        if values.len() != 1 {
            return Err(invalid(format!(
                "legacy v6 current view has ambiguous parents for {child}"
            )));
        }
        parents.insert(child, values.into_iter().next().expect("one parent"));
    }
    Ok(parents)
}

fn endpoint_id(endpoint: &AssertionEndpoint) -> Option<&V6Identity> {
    match endpoint {
        AssertionEndpoint::PlannedElement(value) => Some(&value.planned_element_id),
        AssertionEndpoint::Selector(_) => None,
    }
}

/// Translate active current v7 plans to the v8 read contract. Exact v7
/// assertion revision/witness anchors remain exact pins; unpinned records use
/// the current selected v8 intent element.
#[allow(clippy::too_many_lines)] // Lossless v7 field mapping keeps all compatibility checks together.
pub fn legacy_v7_planned_correspondences(
    revisions: &[PlannedCorrespondenceRevision],
) -> Result<Vec<V8PlannedCorrespondence>, MachineError> {
    let mut histories = BTreeMap::<String, Vec<&PlannedCorrespondenceRevision>>::new();
    for revision in revisions {
        revision
            .validate()
            .map_err(|error| invalid(format!("validate v7 planned correspondence: {error}")))?;
        histories
            .entry(revision.planned_correspondence_id.to_string())
            .or_default()
            .push(revision);
    }
    let mut current = Vec::new();
    for history in histories.values_mut() {
        history.sort_by_key(|revision| revision.revision);
        for (index, revision) in history.iter().enumerate() {
            let expected = (index + 1) as u64;
            if revision.revision != expected {
                return Err(invalid("v7 planned correspondence revision gap"));
            }
            if let Some(previous) = index.checked_sub(1).map(|prior| history[prior])
                && (revision.previous_revision_id.as_ref() != Some(&previous.revision_id)
                    || revision.previous_content_witness.as_ref()
                        != Some(&previous.content_witness))
            {
                return Err(invalid(
                    "v7 planned correspondence predecessor does not match retained history",
                ));
            }
        }
        if let Some(revision) = history.last() {
            current.push(*revision);
        }
    }
    let mut planned = Vec::new();
    for revision in current {
        if revision
            .record
            .lifecycle
            .is_some_and(|lifecycle| lifecycle != PlannedCorrespondenceLifecycle::Active)
        {
            continue;
        }
        let version = match (
            &revision.record.planned_assertion_revision_id,
            &revision.record.planned_assertion_witness,
        ) {
            (Some(revision_id), Some(witness)) => IntentVersionSelection::Pinned {
                revision_id: revision_id.clone(),
                witness: witness.clone(),
                object_id: None,
            },
            (None, None) => IntentVersionSelection::Current,
            _ => {
                return Err(invalid(
                    "v7 assertion pin must contain both revision and witness",
                ));
            }
        };
        let selector = revision
            .record
            .selection
            .as_ref()
            .map(|selection| {
                if !selection.selector.semantic_locators.is_empty() {
                    return Err(invalid(
                        "v7 semantic-locator selectors require the native v7 resolver",
                    ));
                }
                if selection.selector.path_patterns.len() > 1 {
                    return Err(invalid(
                        "v7 conjunctive multi-path selectors require the native v7 resolver",
                    ));
                }
                if selection.selector.element_kinds.len() != 1
                    || selection.selector.element_kinds[0]
                        != revision.record.match_expectation.element_kind
                {
                    return Err(invalid(
                        "v7 broad-kind selectors require the native v7 resolver",
                    ));
                }
                Ok(V8Selector {
                    element_ids: Vec::new(),
                    element_kinds: selection.selector.element_kinds.clone(),
                    path_patterns: selection.selector.path_patterns.clone(),
                    languages: revision
                        .record
                        .match_expectation
                        .language
                        .clone()
                        .into_iter()
                        .collect(),
                    tags: selection.selector.tags.clone(),
                })
            })
            .transpose()?;
        let cardinality =
            revision
                .record
                .selection
                .as_ref()
                .map_or(V8Cardinality::One, |selection| {
                    match selection.cardinality {
                        MappingCardinality::One => V8Cardinality::One,
                        MappingCardinality::OneOrMore => V8Cardinality::OneOrMore,
                        MappingCardinality::ZeroOrOne => V8Cardinality::ZeroOrOne,
                        MappingCardinality::Any => V8Cardinality::Any,
                    }
                });
        planned.push(V8PlannedCorrespondence {
            schema_version: V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: revision.record.planned_correspondence_id.clone(),
            intent_element_id: revision.record.planned_assertion_id.clone(),
            intent_version: version,
            applicability: revision.record.applicability.clone(),
            match_expectation: V8MatchExpectation {
                element_kind: revision.record.match_expectation.element_kind.clone(),
                repo_relative_path: revision
                    .record
                    .selection
                    .is_none()
                    .then(|| revision.record.match_expectation.repo_relative_path.clone()),
                language: revision.record.match_expectation.language.clone(),
                selector,
                cardinality,
            },
            transition: revision.record.transition.clone(),
            advisory: revision.record.advisory.clone(),
            guardrail_policy: None,
        });
    }
    planned.sort_by(|left, right| {
        left.planned_correspondence_id
            .cmp(&right.planned_correspondence_id)
    });
    Ok(planned)
}

/// Select one exact native-v6 observation population for the v8 evaluator.
/// Coverage remains a separate dimension and an empty complete population is
/// represented as greenfield rather than as unavailable evidence.
pub fn legacy_v6_observed_state(
    records: &[V6Record],
    applicability: &ApplicabilityContext,
    snapshot: &SnapshotWitness,
) -> V8ObservedState {
    let mut observed = BTreeMap::new();
    for element in records.iter().filter_map(|record| match record {
        V6Record::ObservedElement(value)
            if value.snapshot == *snapshot
                && value.applicability.project_id == applicability.project_id =>
        {
            Some(value)
        }
        _ => None,
    }) {
        observed
            .entry(element.id.to_string())
            .and_modify(|current: &mut &elements_schema::ObservedElementRecord| {
                if (
                    element.recorded_at.as_str(),
                    element.revision_id.as_str(),
                    element.content_witness.as_str(),
                ) > (
                    current.recorded_at.as_str(),
                    current.revision_id.as_str(),
                    current.content_witness.as_str(),
                ) {
                    *current = element;
                }
            })
            .or_insert(element);
    }
    let mut saw_partial = false;
    let mut saw_complete = false;
    for state in records.iter().filter_map(|record| match record {
        V6Record::ObservationCoverage(value)
            if value.snapshot == *snapshot
                && value.applicability == *applicability
                && value.relationship_type_id.is_none()
                && value.relationship_family_id.is_none() =>
        {
            Some(value.state)
        }
        _ => None,
    }) {
        match state {
            CoverageState::Complete => saw_complete = true,
            CoverageState::Partial | CoverageState::Indeterminate => saw_partial = true,
            CoverageState::NotObserved | CoverageState::NotApplicable => {}
        }
    }
    let elements = observed.into_values().cloned().collect::<Vec<_>>();
    let coverage = if saw_complete {
        ObservationCoverage::Complete
    } else if saw_partial || !elements.is_empty() {
        ObservationCoverage::Partial
    } else {
        ObservationCoverage::Missing
    };
    V8ObservedState {
        greenfield: coverage == ObservationCoverage::Complete && elements.is_empty(),
        elements,
        coverage,
        snapshot: Some(snapshot.clone()),
        scope: Some(IntentScope {
            element_ids: applicability.scope_element_ids.clone(),
            path_patterns: applicability.scope_path_patterns.clone(),
            repository: applicability.repository.clone(),
            project_id: Some(applicability.project_id.clone()),
        }),
    }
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
                // Architectural intent and observed source elements use
                // different kind vocabularies. A direct package intent may
                // opt into its source kind explicitly; semantic kinds are
                // never translated by prefix stripping or other guessing.
                element_kind: elements_schema::v8_intent_observed_kind(element)
                    .unwrap_or_else(|| element.kind.clone()),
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

/// Merge retained active v7 correspondences with ephemeral fallbacks for
/// selected intent elements that have no retained mapping. The retained store
/// remains read-only and its complete history is validated before current
/// heads are projected.
pub fn planned_correspondences_for_repository_view(
    repository_root: &Path,
    view: &EffectiveIntentView,
    applicability: &elements_schema::ApplicabilityContext,
) -> Result<Vec<V8PlannedCorrespondence>, MachineError> {
    let history =
        crate::planned_correspondence_gate::load_planned_correspondence_history(repository_root)?;
    let mut retained = legacy_v7_planned_correspondences(&history)?
        .into_iter()
        .filter(|planned| planned.applicability.project_id == applicability.project_id)
        .collect::<Vec<_>>();
    let retained_intent_ids = retained
        .iter()
        .map(|planned| planned.intent_element_id.clone())
        .collect::<BTreeSet<_>>();
    retained.extend(
        planned_correspondences_for_view(view, applicability)
            .into_iter()
            .filter(|planned| !retained_intent_ids.contains(&planned.intent_element_id)),
    );
    retained.sort_by(|left, right| {
        left.planned_correspondence_id
            .cmp(&right.planned_correspondence_id)
    });
    Ok(retained)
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
    let binding = continuation_binding(view, planned, &observation_witness, options, page.limit);
    let offset = match &page.continuation {
        None => 0,
        Some(token) => decode_continuation(token, &binding)?,
    };
    if offset > planned.len() {
        return Err(V8BatchError::StaleContinuation.into());
    }
    let mut all = Vec::with_capacity(planned.len());
    let mut validated_observation = None;
    for correspondence in planned {
        let validation = elements_schema::validate_v8_planned_correspondence(correspondence);
        if !validation.is_valid() {
            return Err(V8BatchError::Invalid(validation.issues[0].to_string()).into());
        }
        let result = if let Some(validated) = &validated_observation {
            resolve_v8_correspondence_with_validated_state(view, correspondence, validated, options)
        } else {
            match resolve_v8_correspondence_and_validate(view, correspondence, observed, options) {
                Ok((result, validated)) => {
                    validated_observation = Some(validated);
                    Ok(result)
                }
                Err(error) => Err(error),
            }
        }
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
    let mut structure = view.containment_structure_with_bindings(root_bindings);
    reconcile_exact_root_correspondence(
        view,
        planned,
        observed,
        options,
        root_bindings,
        &mut structure,
    )?;
    let batch = resolve_v8_correspondence_batch(view, planned, observed, options, page)?;
    Ok(V8ReconciliationReport {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION.into(),
        view_witness: view.view_witness.clone(),
        structure,
        batch,
    })
}

fn reconcile_exact_root_correspondence(
    view: &EffectiveIntentView,
    planned: &[V8PlannedCorrespondence],
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
    requested_bindings: &RootBindingInput,
    structure: &mut IntentViewStructure,
) -> Result<(), MachineError> {
    if structure.root_binding != RootBindingConfidence::Indeterminate
        || !requested_bindings.explicit.is_empty()
        || !requested_bindings.observed_candidates.is_empty()
    {
        return Ok(());
    }
    let explicit_roots = structure
        .roots
        .iter()
        .filter(|root| root.origin == elements_schema::RootOrigin::Explicit)
        .filter_map(|root| root.element_id.as_deref())
        .collect::<Vec<_>>();
    if let [intent_root_id] = explicit_roots.as_slice()
        && let Some(correspondence) = planned
            .iter()
            .find(|planned| planned.intent_element_id.as_str() == *intent_root_id)
    {
        let result = resolve_v8_correspondence(view, correspondence, observed, options)
            .map_err(|error| MachineError::from(elements_core::DomainError::from(error)))?;
        if result.finding == elements_schema::V8Finding::Matched
            && result.confidence == elements_schema::V8Confidence::Exact
            && !result.candidates_truncated
            && let [candidate] = result.candidates.as_slice()
        {
            structure.root_binding = RootBindingConfidence::Exact;
            structure.root_bindings.push(RootBindingEvidence {
                intent_root_id: (*intent_root_id).into(),
                observed_root_id: candidate.element_id.to_string(),
                confidence: RootBindingConfidence::Exact,
                source: RootBindingEvidenceSource::Correspondence,
            });
            return Ok(());
        }
    }
    record_indeterminate_root_binding(structure);
    Ok(())
}

fn record_indeterminate_root_binding(structure: &mut IntentViewStructure) {
    structure.total_findings = structure.total_findings.saturating_add(1);
    if structure.findings.len() >= elements_core::intent_view::MAX_INTENT_STRUCTURE_FINDINGS {
        structure.findings_truncated = true;
        return;
    }
    let mut element_ids = structure
        .roots
        .iter()
        .map(|root| root.root_id.clone())
        .collect::<Vec<_>>();
    element_ids.sort();
    element_ids.dedup();
    let element_ids_truncated =
        element_ids.len() > elements_core::intent_view::MAX_INTENT_STRUCTURE_RELATED_IDS;
    element_ids.truncate(elements_core::intent_view::MAX_INTENT_STRUCTURE_RELATED_IDS);
    structure.findings.push(IntentStructureFinding {
        kind: IntentStructureFindingKind::IndeterminateRootBinding,
        element_ids,
        element_ids_truncated,
        message: "root binding remains indeterminate because no exact single-candidate correspondence or explicit binding was available".into(),
    });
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
    observation_witness: &ContentWitness,
    options: &V8ResolutionOptions,
    limit: usize,
) -> String {
    witness(&ContinuationBinding {
        view: &view.view_witness,
        observation: observation_witness.to_string(),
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
        AssertionLifecycle, ContentWitness, IntentVersionSelection, IntentViewSource,
        IntentViewSourceKind, PlannedArchitectureAssertion, PlannedCorrespondence,
        PlannedCorrespondenceRevision, V6Record, V8Finding, WorkingIntentLifecycle,
        compute_planned_correspondence_witness, compute_v6_content_witness, decode_v6_record,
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

    #[test]
    fn mutable_accepted_labels_do_not_manufacture_pinned_versions() {
        let accepted_element = intent(
            "intent:mutable-accepted",
            "intent-revision:mutable-accepted:1",
            'a',
            "accepted",
            "src/accepted.rs",
        );
        for kind in [
            IntentViewSourceKind::Working,
            IntentViewSourceKind::Accepted,
        ] {
            let selected = compose(
                &[source(
                    "mutable:accepted",
                    kind,
                    1,
                    vec![accepted_element.clone()],
                )],
                &IntentViewRequest::default(),
            );
            let applicability =
                serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
            let planned = planned_correspondences_for_view(&selected, &applicability);
            assert_eq!(planned[0].intent_version, IntentVersionSelection::Current);
        }
    }

    #[test]
    fn authored_semantic_kind_uses_explicit_observed_kind_for_correspondence() {
        let mut authored = intent(
            "intent:package",
            "intent-revision:package:1",
            'a',
            "working",
            "internal/apply",
        );
        authored.kind = V6Identity::new("semantic/package").unwrap();
        authored.observed_kind = Some(V6Identity::new("package").unwrap());
        let selected = compose(
            &[source(
                "working:package",
                IntentViewSourceKind::Working,
                1,
                vec![authored],
            )],
            &IntentViewRequest::default(),
        );
        let applicability = serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
        let planned = planned_correspondences_for_view(&selected, &applicability);
        assert_eq!(
            planned[0].match_expectation.element_kind.as_str(),
            "package"
        );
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

    #[test]
    fn authored_observed_kinds_preserve_lifecycle_and_resolution_parity() {
        let applicability = serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
        let options = V8ResolutionOptions::default();
        let page = V8BatchPageRequest::default();
        for lifecycle in ["working", "proposed", "accepted"] {
            let mut package = intent(
                "intent:apply",
                "revision:apply:1",
                'a',
                lifecycle,
                "internal/apply",
            );
            package.kind = V6Identity::new("semantic/package").unwrap();
            package.observed_kind = Some(V6Identity::new("package").unwrap());
            package.language = Some(V6Identity::new("go").unwrap());
            package.parent_id = Some(V6Identity::new("intent:subsystem").unwrap());
            let mut grouping = intent(
                "intent:subsystem",
                "revision:subsystem:1",
                'b',
                lifecycle,
                "internal",
            );
            grouping.kind = V6Identity::new("semantic/subsystem").unwrap();
            grouping.observed_kind = Some(V6Identity::new("directory").unwrap());
            grouping.language = None;
            let selected = compose(
                &[source(
                    "working:authored",
                    IntentViewSourceKind::Working,
                    1,
                    vec![package, grouping],
                )],
                &IntentViewRequest::default(),
            );
            let mut package_observation = observed_element("observed:apply", "internal/apply", 'c');
            package_observation.element_kind = V6Identity::new("package").unwrap();
            package_observation
                .semantic_locator
                .as_mut()
                .unwrap()
                .language = "go".into();
            let mut directory = observed_element("observed:internal", "internal", 'd');
            directory.element_kind = V6Identity::new("directory").unwrap();
            let observations = V8ObservedState {
                elements: vec![package_observation, directory],
                coverage: ObservationCoverage::Partial,
                ..V8ObservedState::default()
            };
            let plans = planned_correspondences_for_view(&selected, &applicability);
            let direct = plans
                .iter()
                .map(|plan| {
                    resolve_v8_correspondence(&selected, plan, &observations, &options).unwrap()
                })
                .collect::<Vec<_>>();
            assert!(
                direct
                    .iter()
                    .all(|result| result.finding == V8Finding::Matched)
            );
            assert!(direct.iter().all(|result| result.diagnostics.is_empty()));
            assert!(
                direct
                    .iter()
                    .all(|result| result.observation.coverage == ObservationCoverage::Partial)
            );
            let batch =
                resolve_v8_correspondence_batch(&selected, &plans, &observations, &options, &page)
                    .unwrap();
            let reconciled = reconcile_selected_view(
                &selected,
                &applicability,
                &observations,
                &options,
                &page,
                &RootBindingInput::default(),
            )
            .unwrap();
            assert_eq!(direct, batch.results);
            assert_eq!(batch, reconciled.batch);
            assert_eq!(batch.counts.unpinned, 2);
            assert_eq!(selected.elements[0].kind.as_str(), "semantic/package");
        }
    }

    #[test]
    fn explicit_observed_kind_keeps_other_constraints_conjunctive() {
        let mut authored = intent("intent:a", "revision:a:1", 'a', "working", "internal/apply");
        authored.kind = V6Identity::new("semantic/package").unwrap();
        authored.observed_kind = Some(V6Identity::new("package").unwrap());
        authored.language = Some(V6Identity::new("go").unwrap());
        authored.selector =
            Some(serde_json::from_value(json!({"element_ids": ["observed:apply"]})).unwrap());
        let selected = compose(
            &[source(
                "working:a",
                IntentViewSourceKind::Working,
                1,
                vec![authored],
            )],
            &IntentViewRequest::default(),
        );
        let applicability = serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
        let plan = planned_correspondences_for_view(&selected, &applicability).remove(0);
        let mut counterpart = observed_element("observed:apply", "internal/apply", 'b');
        counterpart.element_kind = V6Identity::new("package").unwrap();
        counterpart.semantic_locator.as_mut().unwrap().language = "go".into();
        for mismatch in ["none", "kind", "path", "language", "identity"] {
            let mut candidate = counterpart.clone();
            match mismatch {
                "kind" => candidate.element_kind = V6Identity::new("directory").unwrap(),
                "path" => {
                    candidate
                        .semantic_locator
                        .as_mut()
                        .unwrap()
                        .repo_relative_path = "other/apply".into();
                }
                "language" => candidate.semantic_locator.as_mut().unwrap().language = "rust".into(),
                "identity" => candidate.id = V6Identity::new("observed:other").unwrap(),
                _ => {}
            }
            let observations = V8ObservedState {
                elements: vec![candidate],
                coverage: ObservationCoverage::Partial,
                ..V8ObservedState::default()
            };
            let resolved = resolve_v8_correspondence(
                &selected,
                &plan,
                &observations,
                &V8ResolutionOptions::default(),
            )
            .unwrap();
            assert_eq!(
                resolved.finding,
                if mismatch == "none" {
                    V8Finding::Matched
                } else {
                    V8Finding::Unknown
                },
                "{mismatch}"
            );
        }
    }

    fn explicit_codebase_view_and_observation() -> (EffectiveIntentView, V8ObservedState) {
        let mut root = intent(
            "intent:codebase",
            "intent-revision:codebase:1",
            'a',
            "working",
            "repository",
        );
        root.kind = V6Identity::new("codebase").unwrap();
        root.repo_relative_path = None;
        root.language = None;
        root.explicit_root = true;
        root.selector = Some(elements_schema::V8Selector {
            element_ids: vec![V6Identity::new("observed:codebase").unwrap()],
            element_kinds: vec![V6Identity::new("codebase").unwrap()],
            path_patterns: Vec::new(),
            languages: Vec::new(),
            tags: Vec::new(),
        });
        let selected = compose(
            &[source(
                "working:codebase",
                IntentViewSourceKind::Working,
                1,
                vec![root],
            )],
            &IntentViewRequest::default(),
        );
        let mut observed_root = observed_element("observed:codebase", "repository", 'b');
        observed_root.element_kind = V6Identity::new("codebase").unwrap();
        observed_root.semantic_locator = None;
        let mut observed = V8ObservedState::complete(vec![observed_root]);
        observed.coverage = elements_schema::ObservationCoverage::Partial;
        (selected, observed)
    }

    fn provenance() -> crate::intent_pinning::IntentPinProvenance {
        crate::intent_pinning::IntentPinProvenance {
            actor: V6Identity::new("actor:test").unwrap(),
            pinned_at: V6Identity::new("2026-08-18T00:00:00Z").unwrap(),
        }
    }

    fn v6_compatibility_records() -> Vec<V6Record> {
        let line = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .find(|line| line.contains("assertion-revision:system:1"))
            .unwrap();
        let V6Record::PlannedAssertion(accepted) = decode_v6_record(line).unwrap() else {
            unreachable!()
        };
        let mut proposed = accepted.clone();
        proposed.id = V6Identity::new("assertion-revision:proposed-file:1").unwrap();
        proposed.assertion_id = V6Identity::new("plan:proposed-file").unwrap();
        proposed.lifecycle = AssertionLifecycle::Proposed;
        proposed.lifecycle_decision = None;
        proposed.recorded_at = V6Identity::new("2026-08-19T00:00:00Z").unwrap();
        proposed.target = serde_json::from_value(json!({
            "kind": "node",
            "name": "Proposed file",
            "element_kind": "file",
            "direct_realization": "required"
        }))
        .unwrap();
        proposed.content_witness = ContentWitness::new(witness('0')).unwrap();
        proposed.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(proposed.clone())).unwrap();
        vec![
            V6Record::PlannedAssertion(accepted),
            V6Record::PlannedAssertion(proposed),
        ]
    }

    fn v7_revision(
        stable_id: &str,
        assertion_id: &str,
        pin: Option<(&str, &ContentWitness)>,
        path: &str,
        kind: &str,
    ) -> PlannedCorrespondenceRevision {
        let mut record: PlannedCorrespondence = serde_json::from_value(json!({
            "schema_version": "elements.planned-correspondence/1.0",
            "record_type": "planned_correspondence",
            "planned_correspondence_id": stable_id,
            "planned_assertion_id": assertion_id,
            "applicability": {"project_id": "project:test"},
            "match": {
                "element_kind": kind,
                "repo_relative_path": path,
                "language": "rust"
            }
        }))
        .unwrap();
        if let Some((revision_id, witness)) = pin {
            record.planned_assertion_revision_id = Some(V6Identity::new(revision_id).unwrap());
            record.planned_assertion_witness = Some(witness.clone());
        }
        let content_witness = compute_planned_correspondence_witness(&record).unwrap();
        PlannedCorrespondenceRevision {
            record_type: "planned_correspondence_revision".into(),
            schema_version: "elements.planned-correspondence/1.0".into(),
            planned_correspondence_id: record.planned_correspondence_id.clone(),
            revision_id: V6Identity::new(format!("revision:{stable_id}:1")).unwrap(),
            revision: 1,
            content_witness,
            previous_revision_id: None,
            previous_content_witness: None,
            record,
        }
    }

    fn v6_assertion<'a>(records: &'a [V6Record], id: &str) -> &'a PlannedArchitectureAssertion {
        records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(assertion) if assertion.assertion_id.as_str() == id => {
                    Some(assertion)
                }
                _ => None,
            })
            .unwrap()
    }

    #[test]
    fn v6_proposed_and_unpinned_v7_records_are_live_without_mutating_legacy_bytes() {
        let records = v6_compatibility_records();
        let before = serde_json::to_vec(&records).unwrap();
        let revision = v7_revision(
            "planned:proposed-file",
            "plan:proposed-file",
            None,
            "src/proposed.rs",
            "file",
        );
        let v7_before = serde_json::to_vec(&revision).unwrap();
        let inputs = legacy_v6_v7_inputs(
            &records,
            std::slice::from_ref(&revision),
            &IntentViewRequest::default(),
        )
        .unwrap();
        assert_eq!(before, serde_json::to_vec(&records).unwrap());
        assert_eq!(v7_before, serde_json::to_vec(&revision).unwrap());
        assert_eq!(inputs.view.elements.len(), 2);
        assert_eq!(
            inputs.planned[0].intent_version,
            IntentVersionSelection::Current
        );

        let observed = V8ObservedState::complete(vec![observed_element(
            "observed:proposed-file",
            "src/proposed.rs",
            'd',
        )]);
        let batch = resolve_v8_correspondence_batch(
            &inputs.view,
            &inputs.planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap();
        assert_eq!(batch.results[0].finding, V8Finding::Matched);
        assert_eq!(
            batch.results[0]
                .legacy_projection
                .as_ref()
                .unwrap()
                .projection,
            "derived_v7_read_projection"
        );
        assert_eq!(
            batch.results[0].intent_version_status,
            elements_schema::IntentVersionStatus::ProposedUnpinned
        );

        let applicability = serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
        let generated = planned_correspondences_for_view(&inputs.view, &applicability);
        assert!(generated.iter().any(|planned| {
            planned.intent_element_id.as_str() == "plan:system"
                && planned.intent_version == IntentVersionSelection::Current
        }));
    }

    #[test]
    fn exact_v7_pins_preserve_typed_unavailable_and_mismatch_failures() {
        let records = v6_compatibility_records();
        let accepted = v6_assertion(&records, "plan:system");
        let valid = v7_revision(
            "planned:system",
            "plan:system",
            Some((accepted.id.as_str(), &accepted.content_witness)),
            "src/system.rs",
            "semantic/codebase",
        );
        let inputs = legacy_v6_v7_inputs(
            &records,
            std::slice::from_ref(&valid),
            &IntentViewRequest::default(),
        )
        .unwrap();
        let mut system = observed_element("observed:system", "src/system.rs", 'e');
        system.element_kind = V6Identity::new("semantic/codebase").unwrap();
        let observed = V8ObservedState::complete(vec![system]);
        let valid_batch = resolve_v8_correspondence_batch(
            &inputs.view,
            &inputs.planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap();
        assert_eq!(
            valid_batch.results[0].intent_version_status,
            elements_schema::IntentVersionStatus::AcceptedPinned
        );

        let missing = v7_revision(
            "planned:missing",
            "plan:system",
            Some(("assertion-revision:missing:1", &accepted.content_witness)),
            "src/system.rs",
            "semantic/codebase",
        );
        let missing = legacy_v7_planned_correspondences(&[missing]).unwrap();
        let error = resolve_v8_correspondence_batch(
            &inputs.view,
            &missing,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);

        let wrong_witness = ContentWitness::new(witness('f')).unwrap();
        let mismatch = v7_revision(
            "planned:mismatch",
            "plan:system",
            Some((accepted.id.as_str(), &wrong_witness)),
            "src/system.rs",
            "semantic/codebase",
        );
        let mismatch = legacy_v7_planned_correspondences(&[mismatch]).unwrap();
        let error = resolve_v8_correspondence_batch(
            &inputs.view,
            &mismatch,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
    }

    #[test]
    fn live_comparison_acceptance_filter_inventory_is_empty() {
        fn production(source: &str) -> &str {
            source.split("#[cfg(test)]").next().unwrap_or(source)
        }
        let live_consumers = [
            (
                "legacy reconciliation",
                production(include_str!(
                    "../../elements-core/src/analysis/reconciliation.rs"
                )),
            ),
            (
                "robot reconciliation",
                production(include_str!("robot_reconcile.rs")),
            ),
            ("robot planning", production(include_str!("robot_plan.rs"))),
            (
                "change provider",
                production(include_str!("change_provider.rs")),
            ),
            (
                "session adapter",
                production(include_str!("../../elements-session-server/src/lib.rs")),
            ),
        ];
        for (name, source) in live_consumers {
            for forbidden in [
                "lifecycle == IntentLifecycle::Accepted",
                "lifecycle != IntentLifecycle::Accepted",
            ] {
                assert!(
                    !source.contains(forbidden),
                    "{name} still contains accepted-only live eligibility: {forbidden}"
                );
            }
        }

        // These remaining filters are deliberately native historical
        // semantics: v6 normative projections and exact v7 assertion pins.
        let native_v6 = production(include_str!("workflow_v6.rs"));
        assert!(native_v6.contains("assertion.lifecycle != AssertionLifecycle::Accepted"));
        let native_v7 = production(include_str!(
            "../../elements-core/src/planned_correspondence.rs"
        ));
        assert!(native_v7.contains("assertion.lifecycle == AssertionLifecycle::Accepted"));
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
        let expected_binding = super::witness(&ContinuationBinding {
            view: &view.view_witness,
            observation: super::witness(&observed).to_string(),
            planned: super::witness(&planned).to_string(),
            policy: super::witness(&V8ResolutionOptions::default()).to_string(),
            limit: 1,
        });
        let expected_token = format!("v8:{expected_binding}:1");
        assert_eq!(first.continuation.as_deref(), Some(expected_token.as_str()));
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
    fn batches_match_individual_resolution_and_preserve_validation_behavior() {
        let selected = view();
        let planned = vec![planned(), planned()];
        let observed = observed();
        let batch = resolve_v8_correspondence_batch(
            &selected,
            &planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap();
        let individual = planned
            .iter()
            .map(|correspondence| {
                resolve_v8_correspondence(
                    &selected,
                    correspondence,
                    &observed,
                    &V8ResolutionOptions::default(),
                )
                .unwrap()
            })
            .collect::<Vec<_>>();
        assert_eq!(batch.results, individual);

        let mut mixed_snapshot = observed.clone();
        let mut other_snapshot = mixed_snapshot.elements[0].clone();
        other_snapshot.snapshot.snapshot_id = V6Identity::new("snapshot:other").unwrap();
        mixed_snapshot.elements.push(other_snapshot);
        let error = resolve_v8_correspondence_batch(
            &selected,
            &planned,
            &mixed_snapshot,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);

        let mut unavailable = planned[0].clone();
        unavailable.intent_element_id = V6Identity::new("intent:missing").unwrap();
        let error = resolve_v8_correspondence_batch(
            &selected,
            &[unavailable],
            &mixed_snapshot,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::NotFound);

        let empty = resolve_v8_correspondence_batch(
            &selected,
            &[],
            &mixed_snapshot,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
        )
        .unwrap();
        assert_eq!(empty.counts.total, 0);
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
    fn exact_codebase_correspondence_binds_an_explicit_root_without_caller_binding() {
        let (selected, observed) = explicit_codebase_view_and_observation();
        let applicability = serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
        let planned = planned_correspondences_for_view(&selected, &applicability);
        let report = reconcile_v8(
            &selected,
            &planned,
            &observed,
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
            &RootBindingInput::default(),
        )
        .unwrap();

        assert_eq!(report.batch.counts.by_finding["matched"], 1);
        assert_eq!(report.structure.root_binding, RootBindingConfidence::Exact);
        assert_eq!(report.structure.root_bindings.len(), 1);
        assert_eq!(
            report.structure.root_bindings[0].source,
            RootBindingEvidenceSource::Correspondence
        );
        assert_eq!(
            report.structure.root_bindings[0].observed_root_id,
            "observed:codebase"
        );
        assert!(report.structure.findings.is_empty());
    }

    #[test]
    fn indeterminate_explicit_root_binding_always_has_a_structural_finding() {
        let (selected, _) = explicit_codebase_view_and_observation();
        let applicability = serde_json::from_value(json!({"project_id": "project:test"})).unwrap();
        let planned = planned_correspondences_for_view(&selected, &applicability);
        let report = reconcile_v8(
            &selected,
            &planned,
            &V8ObservedState::missing(),
            &V8ResolutionOptions::default(),
            &V8BatchPageRequest::default(),
            &RootBindingInput::default(),
        )
        .unwrap();

        assert_eq!(
            report.structure.root_binding,
            RootBindingConfidence::Indeterminate
        );
        assert!(report.structure.root_bindings.is_empty());
        assert_eq!(report.structure.total_findings, 1);
        assert_eq!(
            report.structure.findings[0].kind,
            IntentStructureFindingKind::IndeterminateRootBinding
        );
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
    fn specification_8_scenarios_share_one_lifecycle_neutral_resolver() {
        let selected = compose(
            &[source(
                "working:scenario-matrix",
                IntentViewSourceKind::Working,
                1,
                vec![
                    intent(
                        "intent:a",
                        "intent-revision:a:working",
                        'a',
                        "working",
                        "src/a.rs",
                    ),
                    intent(
                        "intent:b",
                        "intent-revision:b:working",
                        'b',
                        "working",
                        "src/b.rs",
                    ),
                ],
            )],
            &IntentViewRequest::default(),
        );
        let planned = vec![
            planned_for("intent:a", "src/a.rs"),
            planned_for("intent:b", "src/b.rs"),
        ];
        let resolve = |observed: V8ObservedState| {
            resolve_v8_correspondence_batch(
                &selected,
                &planned,
                &observed,
                &V8ResolutionOptions::default(),
                &V8BatchPageRequest {
                    continuation: None,
                    limit: 8,
                },
            )
            .unwrap()
        };

        // Brownfield: the same unaccepted working view reports one realized
        // target and one absent target under complete observation.
        let brownfield = resolve(V8ObservedState::complete(vec![observed_element(
            "observed:a",
            "src/a.rs",
            'c',
        )]));
        assert_eq!(brownfield.counts.by_finding["matched"], 1);
        assert_eq!(brownfield.counts.by_finding["absent"], 1);
        assert!(brownfield.results.iter().all(|result| {
            result.intent_lifecycle == WorkingIntentLifecycle::Working
                && result.observation.coverage == elements_schema::ObservationCoverage::Complete
        }));

        // Greenfield progression: complete empty coverage is an honest
        // not-yet-realized result, then the same resolver observes progress.
        let greenfield = |elements| V8ObservedState {
            elements,
            coverage: elements_schema::ObservationCoverage::Complete,
            greenfield: true,
            ..V8ObservedState::default()
        };
        let empty = resolve(greenfield(Vec::new()));
        assert_eq!(empty.counts.by_finding["notyetrealized"], 2);
        let partial = resolve(greenfield(vec![observed_element(
            "observed:a",
            "src/a.rs",
            'd',
        )]));
        assert_eq!(partial.counts.by_finding["matched"], 1);
        assert_eq!(partial.counts.by_finding["notyetrealized"], 1);
        let complete = resolve(greenfield(vec![
            observed_element("observed:a", "src/a.rs", 'd'),
            observed_element("observed:b", "src/b.rs", 'e'),
        ]));
        assert_eq!(complete.counts.by_finding["matched"], 2);
        assert!(
            complete
                .results
                .iter()
                .all(|result| result.intent_lifecycle == WorkingIntentLifecycle::Working)
        );

        // Incomplete coverage is localized to the claim that needs it: the
        // exact observed candidate remains useful while the unseen target is
        // unknown rather than absent.
        let mut localized =
            V8ObservedState::complete(vec![observed_element("observed:a", "src/a.rs", 'f')]);
        localized.coverage = elements_schema::ObservationCoverage::Partial;
        let localized = resolve(localized);
        assert_eq!(localized.counts.by_finding["matched"], 1);
        assert_eq!(localized.counts.by_finding["unknown"], 1);

        // Root construction is derived and deterministic; it does not turn
        // the working view into accepted authority.
        let first_structure = selected.containment_structure(&[]);
        let second_structure = selected.containment_structure(&[]);
        assert_eq!(first_structure, second_structure);
        assert_eq!(first_structure.roots.len(), 1);
        assert_eq!(
            first_structure.roots[0].origin,
            elements_schema::RootOrigin::Virtual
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
