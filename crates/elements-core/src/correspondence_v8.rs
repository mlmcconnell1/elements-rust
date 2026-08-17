//! Lifecycle-neutral Specification 8 correspondence resolution.
//!
//! This evaluator consumes only a selected effective intent view and a
//! selected observed state.  It does not consult acceptance state and cannot
//! authorize a mutation.

use std::collections::BTreeSet;

use elements_schema::{
    IntentScope, IntentVersionSelection, IntentVersionStatus, MAX_V8_CANDIDATES,
    ObservationCoverage, ObservedElementRecord, PlannedCorrespondenceTransitionKind,
    SnapshotWitness, V6Identity, V7LegacyFinding, V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION,
    V8Cardinality, V8Confidence, V8CorrespondenceCandidate, V8CorrespondenceResult, V8Finding,
    V8IntentElement, V8LegacyProjection, V8MatchExpectation, V8ObservationEvidence,
    V8PlannedCorrespondence, WorkingIntentLifecycle,
};
use serde::{Deserialize, Serialize};

use crate::{
    DomainError, DomainErrorKind,
    guardrails_v8::{V8GuardrailContext, evaluate_v8_guardrail},
    intent_view::EffectiveIntentView,
};

/// The observed input is explicit so an empty greenfield snapshot is distinct
/// from an unavailable or partially observed snapshot.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct V8ObservedState {
    pub elements: Vec<ObservedElementRecord>,
    pub coverage: ObservationCoverage,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotWitness>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub scope: Option<IntentScope>,
    pub greenfield: bool,
}

impl Default for V8ObservedState {
    fn default() -> Self {
        Self {
            elements: Vec::new(),
            coverage: ObservationCoverage::Missing,
            snapshot: None,
            scope: None,
            greenfield: false,
        }
    }
}

impl V8ObservedState {
    #[must_use]
    pub fn complete(elements: Vec<ObservedElementRecord>) -> Self {
        Self {
            elements,
            coverage: ObservationCoverage::Complete,
            ..Self::default()
        }
    }

    #[must_use]
    pub const fn missing() -> Self {
        Self {
            elements: Vec::new(),
            coverage: ObservationCoverage::Missing,
            snapshot: None,
            scope: None,
            greenfield: false,
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V8ResolutionOptions {
    /// Preserve the Specification 7 interpretation of `any` when requested.
    #[serde(default)]
    pub legacy_any_non_empty: bool,
    #[serde(default)]
    pub guardrail_context: V8GuardrailContext,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum V8ResolutionError {
    IntentUnavailable {
        intent_element_id: String,
    },
    PinnedVersionUnavailable {
        revision_id: String,
        witness: String,
    },
    PinnedVersionMismatch {
        revision_id: String,
        witness: String,
    },
    UnsupportedSelector {
        field: &'static str,
    },
    InvalidInput(String),
}

impl std::fmt::Display for V8ResolutionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::IntentUnavailable { intent_element_id } => {
                write!(
                    formatter,
                    "intent element {intent_element_id} is unavailable"
                )
            }
            Self::PinnedVersionUnavailable {
                revision_id,
                witness,
            } => write!(
                formatter,
                "pinned intent version {revision_id} with witness {witness} is unavailable"
            ),
            Self::PinnedVersionMismatch {
                revision_id,
                witness,
            } => write!(
                formatter,
                "pinned intent version {revision_id} does not match witness {witness}"
            ),
            Self::UnsupportedSelector { field } => {
                write!(
                    formatter,
                    "Specification 8 selector field {field} is unsupported"
                )
            }
            Self::InvalidInput(message) => formatter.write_str(message),
        }
    }
}

impl std::error::Error for V8ResolutionError {}

fn path_matches(pattern: &str, path: &str) -> bool {
    let (pattern, path) = (pattern.as_bytes(), path.as_bytes());
    let (mut pi, mut si, mut star, mut checkpoint) = (0, 0, None, 0);
    while si < path.len() {
        if pi < pattern.len() && (pattern[pi] == b'?' || pattern[pi] == path[si]) {
            pi += 1;
            si += 1;
        } else if pi < pattern.len() && pattern[pi] == b'*' {
            while pi < pattern.len() && pattern[pi] == b'*' {
                pi += 1;
            }
            star = Some(pi);
            checkpoint = si;
        } else if let Some(after_star) = star {
            checkpoint += 1;
            si = checkpoint;
            pi = after_star;
        } else {
            return false;
        }
    }
    pattern[pi..].iter().all(|byte| *byte == b'*')
}

fn observed_path(element: &ObservedElementRecord) -> Option<&str> {
    element
        .semantic_locator
        .as_ref()
        .map(|locator| locator.repo_relative_path.as_str())
        .or_else(|| {
            element
                .source_fragments
                .first()
                .map(|fragment| fragment.repo_relative_path.as_str())
        })
}

fn selector_matches(
    element: &ObservedElementRecord,
    expectation: &V8MatchExpectation,
) -> Result<bool, V8ResolutionError> {
    let Some(selector) = &expectation.selector else {
        return Ok(true);
    };
    if !selector.tags.is_empty() {
        return Err(V8ResolutionError::UnsupportedSelector { field: "tags" });
    }
    if !selector.element_kinds.is_empty()
        && !selector
            .element_kinds
            .iter()
            .any(|kind| kind == &element.element_kind)
    {
        return Ok(false);
    }
    if !selector.languages.is_empty()
        && !element.semantic_locator.as_ref().is_some_and(|locator| {
            selector
                .languages
                .iter()
                .any(|language| language.as_str() == locator.language)
        })
    {
        return Ok(false);
    }
    if !selector.path_patterns.is_empty()
        && !selector.path_patterns.iter().any(|pattern| {
            observed_path(element).is_some_and(|path| path_matches(pattern.as_str(), path))
        })
    {
        return Ok(false);
    }
    Ok(true)
}

fn matches_expectation(
    element: &ObservedElementRecord,
    expectation: &V8MatchExpectation,
) -> Result<bool, V8ResolutionError> {
    if element.element_kind != expectation.element_kind {
        return Ok(false);
    }
    if let Some(path) = &expectation.repo_relative_path
        && observed_path(element) != Some(path.as_str())
    {
        return Ok(false);
    }
    if let Some(language) = &expectation.language
        && element
            .semantic_locator
            .as_ref()
            .is_none_or(|locator| locator.language != language.as_str())
    {
        return Ok(false);
    }
    selector_matches(element, expectation)
}

fn in_scope(path: Option<&str>, scope: Option<&IntentScope>) -> bool {
    let Some(scope) = scope else { return true };
    if scope.path_patterns.is_empty() {
        return true;
    }
    path.is_some_and(|path| {
        scope
            .path_patterns
            .iter()
            .any(|pattern| path_matches(pattern.as_str(), path))
    })
}

fn candidate(element: &ObservedElementRecord) -> V8CorrespondenceCandidate {
    V8CorrespondenceCandidate {
        element_id: element.id.clone(),
        revision_id: Some(element.revision_id.clone()),
        content_witness: Some(element.content_witness.clone()),
        repo_relative_path: observed_path(element).and_then(|path| V6Identity::new(path).ok()),
    }
}

fn exact_transition_match(
    element: &ObservedElementRecord,
    source: &elements_schema::PlannedSourceMatch,
) -> bool {
    element.element_kind == source.element_kind
        && observed_path(element) == Some(source.repo_relative_path.as_str())
        && source.language.as_ref().is_none_or(|language| {
            element
                .semantic_locator
                .as_ref()
                .is_some_and(|locator| locator.language == language.as_str())
        })
}

fn transition_finding<'a>(
    planned: &V8PlannedCorrespondence,
    observed: &'a V8ObservedState,
    target: &[&'a ObservedElementRecord],
) -> Option<(V8Finding, V8Confidence, Vec<&'a ObservedElementRecord>)> {
    let transition = planned.transition.as_ref()?;
    let sources = std::iter::once(&transition.source)
        .chain(transition.additional_sources.iter())
        .collect::<Vec<_>>();
    let source_candidates = observed
        .elements
        .iter()
        .filter(|element| {
            sources
                .iter()
                .any(|source| exact_transition_match(element, source))
        })
        .collect::<Vec<_>>();
    let output_count = transition
        .expected_output_paths
        .iter()
        .filter(|path| {
            observed.elements.iter().any(|element| {
                observed_path(element) == Some(path.as_str())
                    && element.element_kind == planned.match_expectation.element_kind
            })
        })
        .count();
    let source_count = sources
        .iter()
        .filter(|source| {
            source_candidates
                .iter()
                .any(|element| exact_transition_match(element, source))
        })
        .count();
    let target_present = !target.is_empty();
    let complete = observed.coverage == ObservationCoverage::Complete;
    let partial_transition = match transition.kind {
        PlannedCorrespondenceTransitionKind::Merge => {
            source_count > 0 && source_count < sources.len()
        }
        PlannedCorrespondenceTransitionKind::Split => {
            output_count > 0 && output_count < transition.expected_output_paths.len()
        }
        PlannedCorrespondenceTransitionKind::Move => false,
    };
    let source_must_disappear = transition.legacy_source_policy
        == Some(elements_schema::PlannedCorrespondenceLegacySourcePolicy::MustDisappear);
    let identity_conflict = transition.identity_policy
        == Some(elements_schema::PlannedCorrespondenceIdentityPolicy::Preserve)
        && target.len() == 1
        && source_candidates.len() == 1
        && target[0].id != source_candidates[0].id;
    let finding =
        if identity_conflict || (source_must_disappear && target_present && source_count > 0) {
            Some((V8Finding::Conflicting, V8Confidence::Exact))
        } else if partial_transition || (complete && !target_present && source_count > 0) {
            Some((V8Finding::PartiallyRealized, V8Confidence::Inferred))
        } else {
            None
        }?;
    Some((finding.0, finding.1, source_candidates))
}

fn version_status(element: &V8IntentElement, pinned: bool) -> IntentVersionStatus {
    if !pinned {
        return match element.lifecycle {
            WorkingIntentLifecycle::Working => IntentVersionStatus::WorkingUnpinned,
            _ => IntentVersionStatus::Unknown,
        };
    }
    match element.lifecycle {
        WorkingIntentLifecycle::Working => IntentVersionStatus::WorkingPinned,
        WorkingIntentLifecycle::Proposed => IntentVersionStatus::ProposedPinned,
        WorkingIntentLifecycle::Accepted => IntentVersionStatus::AcceptedPinned,
        WorkingIntentLifecycle::Superseded | WorkingIntentLifecycle::Retired => {
            IntentVersionStatus::HistoricalPinned
        }
        WorkingIntentLifecycle::Unknown => IntentVersionStatus::Unknown,
    }
}

fn select_intent<'a>(
    view: &'a EffectiveIntentView,
    planned: &V8PlannedCorrespondence,
) -> Result<(&'a V8IntentElement, bool), V8ResolutionError> {
    let id = planned.intent_element_id.as_str();
    match &planned.intent_version {
        IntentVersionSelection::Current => view
            .element(id)
            .map(|element| (element, false))
            .ok_or_else(|| V8ResolutionError::IntentUnavailable {
                intent_element_id: id.into(),
            }),
        IntentVersionSelection::Pinned {
            revision_id,
            witness,
            ..
        } => {
            let mut seen_revision = false;
            let candidates = view.history.get(id).into_iter().flatten().chain(
                view.elements
                    .iter()
                    .filter(move |element| element.intent_element_id.as_str() == id),
            );
            for element in candidates {
                if element.revision_id == *revision_id {
                    seen_revision = true;
                    if element.content_witness.as_ref() == Some(witness) {
                        return Ok((element, true));
                    }
                }
            }
            if seen_revision {
                Err(V8ResolutionError::PinnedVersionMismatch {
                    revision_id: revision_id.to_string(),
                    witness: witness.to_string(),
                })
            } else {
                Err(V8ResolutionError::PinnedVersionUnavailable {
                    revision_id: revision_id.to_string(),
                    witness: witness.to_string(),
                })
            }
        }
    }
}

fn legacy_projection(finding: V8Finding) -> V8LegacyProjection {
    let state = match finding {
        V8Finding::Matched => V7LegacyFinding::Satisfied,
        V8Finding::Absent | V8Finding::NotYetRealized => V7LegacyFinding::Missing,
        V8Finding::Ambiguous => V7LegacyFinding::Ambiguous,
        V8Finding::PartiallyRealized
        | V8Finding::Conflicting
        | V8Finding::OutsideScope
        | V8Finding::Unknown
        | V8Finding::Unsupported => V7LegacyFinding::Indeterminate,
    };
    V8LegacyProjection {
        schema_version: elements_schema::V8_LEGACY_PROJECTION_SCHEMA_VERSION.into(),
        state,
        projection: "derived_v7_read_projection".into(),
    }
}

fn finding_for_empty(observed: &V8ObservedState) -> V8Finding {
    if observed.greenfield {
        V8Finding::NotYetRealized
    } else {
        V8Finding::Absent
    }
}

fn finding_for_cardinality(
    cardinality: V8Cardinality,
    count: usize,
    observed: &V8ObservedState,
    legacy_any_non_empty: bool,
    candidates_truncated: bool,
    exact_selection: bool,
) -> (V8Finding, V8Confidence) {
    if observed.coverage == ObservationCoverage::Conflicting {
        return (V8Finding::Conflicting, V8Confidence::Indeterminate);
    }
    match cardinality {
        V8Cardinality::Any if !legacy_any_non_empty => (
            V8Finding::Matched,
            if exact_selection {
                V8Confidence::Exact
            } else {
                V8Confidence::Inferred
            },
        ),
        V8Cardinality::One | V8Cardinality::ZeroOrOne if count > 1 => {
            (V8Finding::Ambiguous, V8Confidence::Ambiguous)
        }
        V8Cardinality::One if count == 1 => (V8Finding::Matched, V8Confidence::Exact),
        V8Cardinality::ZeroOrOne if count <= 1 => (V8Finding::Matched, V8Confidence::Exact),
        V8Cardinality::OneOrMore | V8Cardinality::Any if count > 0 => (
            V8Finding::Matched,
            if exact_selection {
                V8Confidence::Exact
            } else {
                V8Confidence::Inferred
            },
        ),
        _ if candidates_truncated => (V8Finding::Unknown, V8Confidence::Indeterminate),
        _ if observed.coverage == ObservationCoverage::Complete => {
            (finding_for_empty(observed), V8Confidence::Indeterminate)
        }
        _ => (V8Finding::Unknown, V8Confidence::Indeterminate),
    }
}

/// Resolve one v8 planned correspondence against the selected view and
/// observed state.  No accepted record is required or consulted.
///
/// # Errors
/// Returns a typed error when the requested intent version is unavailable or
/// mismatched, or when a selector dimension is unsupported.
#[allow(clippy::too_many_lines)]
pub fn resolve_v8_correspondence(
    view: &EffectiveIntentView,
    planned: &V8PlannedCorrespondence,
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
) -> Result<V8CorrespondenceResult, V8ResolutionError> {
    let (intent, pinned) = select_intent(view, planned)?;
    if planned
        .match_expectation
        .selector
        .as_ref()
        .is_some_and(|selector| !selector.tags.is_empty())
    {
        return Err(V8ResolutionError::UnsupportedSelector { field: "tags" });
    }
    let planned_scope = planned_scope(planned);
    if !in_scope(
        planned
            .match_expectation
            .repo_relative_path
            .as_ref()
            .map(V6Identity::as_str),
        observed.scope.as_ref().or(Some(&planned_scope)),
    ) {
        return Ok(result(
            intent,
            pinned,
            V8Finding::OutsideScope,
            V8Confidence::Indeterminate,
            V8ObservationEvidence {
                coverage: observed.coverage,
                snapshot: observed.snapshot.clone(),
                snapshot_id: observed
                    .snapshot
                    .as_ref()
                    .map(|snapshot| snapshot.snapshot_id.clone()),
                candidate_ids: Vec::new(),
                candidate_witnesses: Vec::new(),
                scope: observed.scope.clone(),
            },
            Vec::new(),
            false,
            planned,
            options,
        ));
    }
    let mut matching = Vec::new();
    let mut all_ids = BTreeSet::new();
    for element in &observed.elements {
        if !all_ids.insert(element.id.clone()) {
            continue;
        }
        if element.applicability.project_id != planned.applicability.project_id {
            continue;
        }
        if matches_expectation(element, &planned.match_expectation)? {
            matching.push(element);
        }
    }
    matching.sort_by(|left, right| left.id.cmp(&right.id));
    let candidates_truncated = matching.len() > MAX_V8_CANDIDATES;
    matching.truncate(MAX_V8_CANDIDATES);
    let (mut finding, mut confidence) = finding_for_cardinality(
        planned.match_expectation.cardinality,
        matching.len(),
        observed,
        options.legacy_any_non_empty,
        candidates_truncated,
        planned.match_expectation.repo_relative_path.is_some()
            && planned.match_expectation.selector.is_none(),
    );
    let mut all_candidates = matching.clone();
    if let Some((transition_finding, transition_confidence, transition_candidates)) =
        transition_finding(planned, observed, &matching)
    {
        finding = transition_finding;
        confidence = transition_confidence;
        all_candidates.extend(transition_candidates);
        all_candidates.sort_by(|left, right| left.id.cmp(&right.id));
        all_candidates.dedup_by(|left, right| left.id == right.id);
    }
    let transition_truncated = all_candidates.len() > MAX_V8_CANDIDATES;
    all_candidates.truncate(MAX_V8_CANDIDATES);
    let candidates_truncated = candidates_truncated || transition_truncated;
    let candidates = all_candidates
        .iter()
        .map(|element| candidate(element))
        .collect::<Vec<_>>();
    let evidence = V8ObservationEvidence {
        coverage: observed.coverage,
        snapshot: observed.snapshot.clone(),
        snapshot_id: observed
            .snapshot
            .as_ref()
            .map(|snapshot| snapshot.snapshot_id.clone()),
        candidate_ids: candidates
            .iter()
            .map(|candidate| candidate.element_id.clone())
            .collect(),
        candidate_witnesses: candidates
            .iter()
            .filter_map(|candidate| candidate.content_witness.clone())
            .collect(),
        scope: observed.scope.clone(),
    };
    Ok(result(
        intent,
        pinned,
        finding,
        confidence,
        evidence,
        candidates,
        candidates_truncated,
        planned,
        options,
    ))
}

fn planned_scope(planned: &V8PlannedCorrespondence) -> IntentScope {
    IntentScope {
        element_ids: planned.applicability.scope_element_ids.clone(),
        path_patterns: planned.applicability.scope_path_patterns.clone(),
        repository: planned.applicability.repository.clone(),
        project_id: Some(planned.applicability.project_id.clone()),
    }
}

#[allow(clippy::too_many_arguments)]
fn result(
    intent: &V8IntentElement,
    pinned: bool,
    finding: V8Finding,
    confidence: V8Confidence,
    observation: V8ObservationEvidence,
    candidates: Vec<V8CorrespondenceCandidate>,
    candidates_truncated: bool,
    planned: &V8PlannedCorrespondence,
    options: &V8ResolutionOptions,
) -> V8CorrespondenceResult {
    let mut guardrail_context = options.guardrail_context.clone();
    if guardrail_context.candidate_target_count == 0 {
        guardrail_context.candidate_target_count = candidates.len();
    }
    let policy = planned
        .guardrail_policy
        .unwrap_or(elements_schema::GuardrailPolicy::Informational);
    let guardrail = evaluate_v8_guardrail(policy, &guardrail_context);
    V8CorrespondenceResult {
        schema_version: V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION.into(),
        intent_element_id: intent.intent_element_id.clone(),
        intent_version_status: version_status(intent, pinned),
        intent_lifecycle: intent.lifecycle,
        intent_revision_id: Some(intent.revision_id.clone()),
        intent_content_witness: intent.content_witness.clone(),
        finding,
        confidence,
        observation,
        candidates,
        guardrail,
        candidates_truncated,
        legacy_projection: Some(legacy_projection(finding)),
    }
}

impl From<V8ResolutionError> for DomainError {
    fn from(error: V8ResolutionError) -> Self {
        let kind = match error {
            V8ResolutionError::IntentUnavailable { .. }
            | V8ResolutionError::PinnedVersionUnavailable { .. } => DomainErrorKind::NotFound,
            V8ResolutionError::PinnedVersionMismatch { .. } => DomainErrorKind::Conflict,
            V8ResolutionError::UnsupportedSelector { .. } | V8ResolutionError::InvalidInput(_) => {
                DomainErrorKind::InvalidInput
            }
        };
        DomainError::new(kind, error.to_string(), true)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent_view::{IntentViewRequest, compose_intent_view};
    use elements_schema::{
        ApplicabilityContext, ContentWitness, IntentViewSource, IntentViewSourceKind,
        PlannedCorrespondenceTransition, PlannedCorrespondenceTransitionKind, PlannedSourceMatch,
        ProjectId, SemanticLocator, SnapshotWitness, V6_SEMANTIC_GRAPH_SCHEMA_VERSION,
        V6Provenance, V6ProvenanceKind, V8_INTENT_ELEMENT_SCHEMA_VERSION,
        V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
    };
    use serde_json::json;
    use std::collections::BTreeMap;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }
    fn intent(path: &str, lifecycle: WorkingIntentLifecycle) -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: id("intent:service"),
            revision_id: id("revision:1"),
            content_witness: Some(witness('a')),
            lifecycle,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: id("file"),
            name: None,
            repo_relative_path: Some(id(path)),
            language: Some(id("rust")),
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: json!({"path":path}),
            recorded_at: "now".into(),
            extensions: BTreeMap::new(),
        }
    }
    fn planned(cardinality: V8Cardinality) -> V8PlannedCorrespondence {
        V8PlannedCorrespondence {
            schema_version: V8_PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: id("planned:service"),
            intent_element_id: id("intent:service"),
            intent_version: IntentVersionSelection::Current,
            applicability: ApplicabilityContext {
                project_id: elements_schema::ProjectId::new("project:one").unwrap(),
                semantic_plane: None,
                repository: None,
                revision: None,
                branch: None,
                scope_element_ids: Vec::new(),
                scope_path_patterns: Vec::new(),
                language: None,
                analyzer_id: None,
                analyzer_version: None,
                build_profile: None,
                build_features: Vec::new(),
                build_target: None,
                dependency_resolution_witness: None,
                environment: None,
                configuration_witness: None,
                deployment_target: None,
                runtime_interval: None,
                extensions: BTreeMap::new(),
            },
            match_expectation: V8MatchExpectation {
                element_kind: id("file"),
                repo_relative_path: Some(id("src/service.rs")),
                language: Some(id("rust")),
                selector: None,
                cardinality,
            },
            transition: None,
            advisory: None,
            guardrail_policy: None,
        }
    }

    fn applicability() -> ApplicabilityContext {
        ApplicabilityContext {
            project_id: ProjectId::new("project:one").unwrap(),
            semantic_plane: None,
            repository: None,
            revision: None,
            branch: None,
            scope_element_ids: Vec::new(),
            scope_path_patterns: Vec::new(),
            language: None,
            analyzer_id: None,
            analyzer_version: None,
            build_profile: None,
            build_features: Vec::new(),
            build_target: None,
            dependency_resolution_witness: None,
            environment: None,
            configuration_witness: None,
            deployment_target: None,
            runtime_interval: None,
            extensions: BTreeMap::new(),
        }
    }

    fn observed_element(id_value: &str, path: &str) -> ObservedElementRecord {
        let applicability = applicability();
        ObservedElementRecord {
            schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_element".into(),
            id: id(id_value),
            revision_id: id(&format!("observed-revision:{id_value}")),
            element_kind: id("file"),
            name: Some("service".into()),
            semantic_locator: Some(SemanticLocator {
                kind: "file".into(),
                language: "rust".into(),
                repo_relative_path: path.into(),
                ..SemanticLocator::default()
            }),
            source_fragments: Vec::new(),
            content_witness: witness('b'),
            snapshot: SnapshotWitness {
                snapshot_id: id("snapshot:1"),
                content_witness: witness('c'),
                observed_at: id("2026-08-17T00:00:00Z"),
                provider_id: id("provider:test"),
                input_witnesses: Vec::new(),
            },
            applicability,
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Observed,
                actor: id("actor:test"),
                authority_witness: None,
            },
            recorded_at: id("2026-08-17T00:00:00Z"),
        }
    }
    fn view() -> EffectiveIntentView {
        compose_intent_view(
            &[IntentViewSource {
                source_id: id("working"),
                kind: IntentViewSourceKind::Working,
                precedence: 1,
                version: None,
                lifecycle: None,
                elements: vec![intent("src/service.rs", WorkingIntentLifecycle::Working)],
                scope: IntentScope::default(),
            }],
            &IntentViewRequest::default(),
        )
        .unwrap()
    }

    #[test]
    fn greenfield_empty_complete_scope_is_not_yet_realized() {
        let mut observed = V8ObservedState::complete(Vec::new());
        observed.greenfield = true;
        let result = resolve_v8_correspondence(
            &view(),
            &planned(V8Cardinality::One),
            &observed,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::NotYetRealized);
        assert_eq!(
            result.intent_version_status,
            IntentVersionStatus::WorkingUnpinned
        );
    }

    #[test]
    fn exact_match_survives_unrelated_partial_coverage() {
        let mut observed = V8ObservedState {
            coverage: ObservationCoverage::Partial,
            ..V8ObservedState::default()
        };
        observed
            .elements
            .push(observed_element("observed:service", "src/service.rs"));
        let result = resolve_v8_correspondence(
            &view(),
            &planned(V8Cardinality::One),
            &observed,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert_eq!(result.confidence, V8Confidence::Exact);
    }

    #[test]
    fn cardinality_and_coverage_matrix_is_independent_of_lifecycle() {
        let cases = [
            (
                V8Cardinality::One,
                ObservationCoverage::Complete,
                false,
                V8Finding::Absent,
            ),
            (
                V8Cardinality::OneOrMore,
                ObservationCoverage::Partial,
                false,
                V8Finding::Unknown,
            ),
            (
                V8Cardinality::ZeroOrOne,
                ObservationCoverage::Complete,
                false,
                V8Finding::Matched,
            ),
        ];
        for (cardinality, coverage, greenfield, expected) in cases {
            let mut state = V8ObservedState::complete(Vec::new());
            state.coverage = coverage;
            state.greenfield = greenfield;
            let result = resolve_v8_correspondence(
                &view(),
                &planned(cardinality),
                &state,
                &V8ResolutionOptions::default(),
            )
            .unwrap();
            assert_eq!(result.finding, expected);
        }
    }

    #[test]
    fn multiple_candidates_and_unsupported_selectors_are_typed() {
        let mut state = V8ObservedState::complete(vec![
            observed_element("observed:one", "src/service.rs"),
            observed_element("observed:two", "src/service.rs"),
        ]);
        let result = resolve_v8_correspondence(
            &view(),
            &planned(V8Cardinality::One),
            &state,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::Ambiguous);
        let mut selector_plan = planned(V8Cardinality::Any);
        selector_plan.match_expectation.selector = Some(elements_schema::V8Selector {
            element_kinds: Vec::new(),
            path_patterns: Vec::new(),
            languages: Vec::new(),
            tags: vec![id("tag:unsupported")],
        });
        assert!(matches!(
            resolve_v8_correspondence(
                &view(),
                &selector_plan,
                &state,
                &V8ResolutionOptions::default()
            ),
            Err(V8ResolutionError::UnsupportedSelector { field: "tags" })
        ));
        state.scope = Some(IntentScope {
            path_patterns: vec![id("other/**")],
            ..IntentScope::default()
        });
        assert_eq!(
            resolve_v8_correspondence(
                &view(),
                &planned(V8Cardinality::One),
                &state,
                &V8ResolutionOptions::default()
            )
            .unwrap()
            .finding,
            V8Finding::OutsideScope
        );
    }

    #[test]
    fn any_allows_zero_but_legacy_any_does_not() {
        let mut any = planned(V8Cardinality::Any);
        let observed = V8ObservedState::complete(Vec::new());
        assert_eq!(
            resolve_v8_correspondence(&view(), &any, &observed, &V8ResolutionOptions::default())
                .unwrap()
                .finding,
            V8Finding::Matched
        );
        let options = V8ResolutionOptions {
            legacy_any_non_empty: true,
            ..V8ResolutionOptions::default()
        };
        assert_eq!(
            resolve_v8_correspondence(&view(), &any, &observed, &options)
                .unwrap()
                .finding,
            V8Finding::Absent
        );
        any.intent_version = IntentVersionSelection::Pinned {
            revision_id: id("missing"),
            witness: witness('b'),
            object_id: None,
        };
        assert!(matches!(
            resolve_v8_correspondence(&view(), &any, &observed, &V8ResolutionOptions::default()),
            Err(V8ResolutionError::PinnedVersionUnavailable { .. })
        ));
    }

    #[test]
    fn declared_move_reports_partial_without_inventing_cleanup_constraints() {
        let mut plan = planned(V8Cardinality::One);
        plan.match_expectation.repo_relative_path = Some(id("src/new.rs"));
        plan.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Move,
            group_id: id("transition:service"),
            source: PlannedSourceMatch {
                element_kind: id("file"),
                repo_relative_path: id("src/old.rs"),
                language: Some(id("rust")),
            },
            additional_sources: Vec::new(),
            expected_output_paths: vec![id("src/new.rs")],
            legacy_source_policy: None,
            identity_policy: None,
        });
        let result = resolve_v8_correspondence(
            &view(),
            &plan,
            &V8ObservedState::complete(vec![observed_element("observed:old", "src/old.rs")]),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::PartiallyRealized);
    }
}
