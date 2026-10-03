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
    V8Cardinality, V8Confidence, V8CorrespondenceCandidate, V8CorrespondenceDiagnostic,
    V8CorrespondenceResult, V8Finding, V8IntentElement, V8LegacyProjection, V8MatchExpectation,
    V8ObservationEvidence, V8PlannedCorrespondence, WorkingIntentLifecycle,
};
use serde::{Deserialize, Serialize};

use crate::{
    DomainError, DomainErrorKind,
    guardrails_v8::{
        V8GuardrailContext, default_v8_policy_profile, evaluate_v8_guardrail,
        v8_guardrail_policy_profile,
    },
    intent_view::EffectiveIntentView,
};

/// The observed input is explicit so an empty greenfield snapshot is distinct
/// from an unavailable or partially observed snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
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
    #[serde(default)]
    pub guardrail_context: V8GuardrailContext,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub guardrail_policy_profile: Option<V6Identity>,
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

/// Return the repository-relative path represented by an observation.
///
/// Package observations emitted by the Go scaffold use `package_path` for
/// their repository location and omit `repo_relative_path`.
/// This interpretation is deliberately limited to Go
/// package locators produced by the repository extractor: for other
/// languages, other Go element kinds, or foreign providers, a package/import
/// name is not evidence of a repository path.
fn locator_path(locator: &elements_schema::SemanticLocator, extractor_owned: bool) -> Option<&str> {
    (!locator.repo_relative_path.trim().is_empty())
        .then_some(locator.repo_relative_path.as_str())
        .or_else(|| {
            (locator.kind == "package"
                && locator.language == "go"
                && extractor_owned
                && !locator.package_path.trim().is_empty()
                && !locator.package_path.contains('\\')
                && locator
                    .package_path
                    .split('/')
                    .all(|part| !matches!(part, "" | "." | "..")))
            .then_some(locator.package_path.as_str())
        })
}

fn observed_path(element: &ObservedElementRecord) -> Option<&str> {
    element
        .semantic_locator
        .as_ref()
        .and_then(|locator| {
            locator_path(
                locator,
                element.provenance.actor.as_str() == "elements.source-extractors",
            )
        })
        .or_else(|| {
            element
                .source_fragments
                .iter()
                .map(|fragment| fragment.repo_relative_path.as_str())
                .find(|path| !path.trim().is_empty())
        })
}

fn observed_paths(element: &ObservedElementRecord) -> impl Iterator<Item = &str> {
    element
        .semantic_locator
        .iter()
        .filter_map(|locator| {
            locator_path(
                locator,
                element.provenance.actor.as_str() == "elements.source-extractors",
            )
        })
        .chain(
            element
                .source_fragments
                .iter()
                .map(|fragment| fragment.repo_relative_path.as_str()),
        )
        .filter(|path| !path.trim().is_empty())
}

fn selector_matches(element: &ObservedElementRecord, expectation: &V8MatchExpectation) -> bool {
    let Some(selector) = &expectation.selector else {
        return true;
    };
    if !selector.tags.is_empty() {
        return false;
    }
    if !selector.element_ids.is_empty() && !selector.element_ids.contains(&element.id) {
        return false;
    }
    if !selector.element_kinds.is_empty()
        && !selector
            .element_kinds
            .iter()
            .any(|kind| kind == &element.element_kind)
    {
        return false;
    }
    if !selector.languages.is_empty()
        && !element.semantic_locator.as_ref().is_some_and(|locator| {
            selector
                .languages
                .iter()
                .any(|language| language.as_str() == locator.language)
        })
    {
        return false;
    }
    if !selector.path_patterns.is_empty()
        && !selector
            .path_patterns
            .iter()
            .any(|pattern| observed_paths(element).any(|path| path_matches(pattern.as_str(), path)))
    {
        return false;
    }
    true
}

fn matches_expectation(element: &ObservedElementRecord, expectation: &V8MatchExpectation) -> bool {
    if element.element_kind != expectation.element_kind {
        return false;
    }
    if let Some(path) = &expectation.repo_relative_path
        && observed_path(element) != Some(path.as_str())
    {
        return false;
    }
    if let Some(language) = &expectation.language
        && element
            .semantic_locator
            .as_ref()
            .is_none_or(|locator| locator.language != language.as_str())
    {
        return false;
    }
    selector_matches(element, expectation)
}

fn element_in_scope(element: &ObservedElementRecord, scope: Option<&IntentScope>) -> bool {
    let Some(scope) = scope else { return true };
    scope
        .project_id
        .as_ref()
        .is_none_or(|project_id| project_id == &element.applicability.project_id)
        && scope
            .repository
            .as_ref()
            .is_none_or(|repository| element.applicability.repository.as_ref() == Some(repository))
        && (scope.element_ids.is_empty() || scope.element_ids.contains(&element.id))
        && (scope.path_patterns.is_empty()
            || scope.path_patterns.iter().any(|pattern| {
                observed_paths(element).any(|path| path_matches(pattern.as_str(), path))
            }))
}

fn patterns_may_overlap(left: &str, right: &str) -> bool {
    left == right
        || left == "**"
        || right == "**"
        || path_matches(left, right)
        || path_matches(right, left)
        || left
            .strip_suffix("/**")
            .zip(right.strip_suffix("/**"))
            .is_some_and(|(left, right)| left.starts_with(right) || right.starts_with(left))
}

fn scopes_may_overlap(left: &IntentScope, right: &IntentScope) -> bool {
    if left
        .project_id
        .as_ref()
        .zip(right.project_id.as_ref())
        .is_some_and(|(left, right)| left != right)
        || left
            .repository
            .as_ref()
            .zip(right.repository.as_ref())
            .is_some_and(|(left, right)| left != right)
    {
        return false;
    }
    if !left.element_ids.is_empty()
        && !right.element_ids.is_empty()
        && !left
            .element_ids
            .iter()
            .any(|element_id| right.element_ids.contains(element_id))
    {
        return false;
    }
    left.path_patterns.is_empty()
        || right.path_patterns.is_empty()
        || left.path_patterns.iter().any(|left| {
            right
                .path_patterns
                .iter()
                .any(|right| patterns_may_overlap(left.as_str(), right.as_str()))
        })
}

fn question_may_overlap_observed_scope(
    planned: &V8PlannedCorrespondence,
    observed_scope: &IntentScope,
) -> bool {
    if !scopes_may_overlap(&planned_scope(planned), observed_scope) {
        return false;
    }
    let selection_paths = if let Some(path) = &planned.match_expectation.repo_relative_path {
        vec![path.clone()]
    } else {
        planned
            .match_expectation
            .selector
            .as_ref()
            .map_or_else(Vec::new, |selector| selector.path_patterns.clone())
    };
    selection_paths.is_empty()
        || scopes_may_overlap(
            &IntentScope {
                path_patterns: selection_paths,
                ..IntentScope::default()
            },
            observed_scope,
        )
}

fn validate_observed_state(observed: &V8ObservedState) -> Result<(), V8ResolutionError> {
    let selected_snapshot = observed
        .snapshot
        .as_ref()
        .or_else(|| observed.elements.first().map(|element| &element.snapshot));
    if let Some(selected_snapshot) = selected_snapshot
        && observed
            .elements
            .iter()
            .any(|element| &element.snapshot != selected_snapshot)
    {
        return Err(V8ResolutionError::InvalidInput(
            "observed state contains records outside its selected snapshot".into(),
        ));
    }
    Ok(())
}

/// A proof that one observed state passed the snapshot consistency check.
/// The borrowed state keeps the proof bound to the input that was checked.
pub struct ValidatedV8ObservedState<'state> {
    observed: &'state V8ObservedState,
}

fn candidate(element: &ObservedElementRecord) -> V8CorrespondenceCandidate {
    V8CorrespondenceCandidate {
        element_id: element.id.clone(),
        revision_id: Some(element.revision_id.clone()),
        content_witness: Some(element.content_witness.clone()),
        repo_relative_path: observed_path(element).and_then(|path| V6Identity::new(path).ok()),
    }
}

fn observation_evidence(
    observed: &V8ObservedState,
    candidates: &[V8CorrespondenceCandidate],
) -> V8ObservationEvidence {
    let snapshot = observed.snapshot.clone().or_else(|| {
        observed
            .elements
            .first()
            .map(|element| element.snapshot.clone())
    });
    V8ObservationEvidence {
        coverage: observed.coverage,
        snapshot_id: snapshot
            .as_ref()
            .map(|snapshot| snapshot.snapshot_id.clone()),
        snapshot,
        candidate_ids: candidates
            .iter()
            .map(|candidate| candidate.element_id.clone())
            .collect(),
        candidate_witnesses: candidates
            .iter()
            .filter_map(|candidate| candidate.content_witness.clone())
            .collect(),
        scope: observed.scope.clone(),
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
    eligible: &[&'a ObservedElementRecord],
    target: &[&'a ObservedElementRecord],
) -> Option<(V8Finding, V8Confidence, Vec<&'a ObservedElementRecord>)> {
    let transition = planned.transition.as_ref()?;
    let sources = std::iter::once(&transition.source)
        .chain(transition.additional_sources.iter())
        .collect::<Vec<_>>();
    let source_candidates = eligible
        .iter()
        .filter(|element| {
            sources
                .iter()
                .any(|source| exact_transition_match(element, source))
        })
        .copied()
        .collect::<Vec<_>>();
    let output_count = transition
        .expected_output_paths
        .iter()
        .filter(|path| {
            eligible.iter().any(|element| {
                observed_path(element) == Some(path.as_str())
                    && element.element_kind == planned.match_expectation.element_kind
                    && planned
                        .match_expectation
                        .language
                        .as_ref()
                        .is_none_or(|language| {
                            element
                                .semantic_locator
                                .as_ref()
                                .is_some_and(|locator| locator.language == language.as_str())
                        })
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
            WorkingIntentLifecycle::Proposed => IntentVersionStatus::ProposedUnpinned,
            WorkingIntentLifecycle::Accepted => IntentVersionStatus::AcceptedUnpinned,
            WorkingIntentLifecycle::Superseded | WorkingIntentLifecycle::Retired => {
                IntentVersionStatus::HistoricalUnpinned
            }
            WorkingIntentLifecycle::Unknown => IntentVersionStatus::Unknown,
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
            object_id,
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
                    let exact_object = object_id.as_ref().is_none_or(|object_id| {
                        view.sources.iter().any(|source| {
                            matches!(
                                &source.version,
                                Some(IntentVersionSelection::Pinned {
                                    revision_id: source_revision,
                                    witness: source_witness,
                                    object_id: Some(source_object),
                                }) if source_revision == revision_id
                                    && source_witness == witness
                                    && source_object == object_id
                            ) && source.elements.iter().any(|source_element| {
                                source_element.intent_element_id == element.intent_element_id
                                    && source_element.revision_id == element.revision_id
                                    && source_element.content_witness == element.content_witness
                            })
                        })
                    });
                    if element.content_witness.as_ref() == Some(witness) && exact_object {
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
    candidates_truncated: bool,
    exact_selection: bool,
) -> (V8Finding, V8Confidence) {
    if observed.coverage == ObservationCoverage::Conflicting {
        return (V8Finding::Conflicting, V8Confidence::Indeterminate);
    }
    match cardinality {
        V8Cardinality::Any => (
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
        V8Cardinality::OneOrMore if count > 0 => (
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
/// mismatched, or when the selected observed state is internally inconsistent.
#[allow(clippy::too_many_lines)]
pub fn resolve_v8_correspondence(
    view: &EffectiveIntentView,
    planned: &V8PlannedCorrespondence,
    observed: &V8ObservedState,
    options: &V8ResolutionOptions,
) -> Result<V8CorrespondenceResult, V8ResolutionError> {
    resolve_v8_correspondence_and_validate(view, planned, observed, options)
        .map(|(result, _)| result)
}

/// Resolves the first item in a batch and returns proof that the shared
/// observation passed validation. Selection is performed first to preserve
/// the standalone resolver's error precedence.
///
/// # Errors
/// Returns the same intent-selection or observed-state validation errors as
/// [`resolve_v8_correspondence`].
pub fn resolve_v8_correspondence_and_validate<'state>(
    view: &EffectiveIntentView,
    planned: &V8PlannedCorrespondence,
    observed: &'state V8ObservedState,
    options: &V8ResolutionOptions,
) -> Result<(V8CorrespondenceResult, ValidatedV8ObservedState<'state>), V8ResolutionError> {
    let (intent, pinned) = select_intent(view, planned)?;
    validate_observed_state(observed)?;
    let validated = ValidatedV8ObservedState { observed };
    let result = resolve_selected_intent(planned, &validated, options, intent, pinned)?;
    Ok((result, validated))
}

/// Resolves another item against an observation already validated for this
/// batch. The proof carries the exact borrowed observation to prevent reuse
/// with a different state.
///
/// # Errors
/// Returns an intent-selection error when the requested intent version is
/// unavailable or mismatched.
pub fn resolve_v8_correspondence_with_validated_state(
    view: &EffectiveIntentView,
    planned: &V8PlannedCorrespondence,
    validated: &ValidatedV8ObservedState<'_>,
    options: &V8ResolutionOptions,
) -> Result<V8CorrespondenceResult, V8ResolutionError> {
    let (intent, pinned) = select_intent(view, planned)?;
    resolve_selected_intent(planned, validated, options, intent, pinned)
}

#[allow(clippy::too_many_lines)]
fn resolve_selected_intent(
    planned: &V8PlannedCorrespondence,
    validated: &ValidatedV8ObservedState<'_>,
    options: &V8ResolutionOptions,
    intent: &V8IntentElement,
    pinned: bool,
) -> Result<V8CorrespondenceResult, V8ResolutionError> {
    let observed = validated.observed;
    if planned
        .match_expectation
        .selector
        .as_ref()
        .is_some_and(|selector| !selector.tags.is_empty())
    {
        return result(
            intent,
            pinned,
            V8Finding::Unsupported,
            V8Confidence::Indeterminate,
            observation_evidence(observed, &[]),
            Vec::new(),
            false,
            planned,
            options,
        );
    }
    let planned_scope = planned_scope(planned);
    if observed
        .scope
        .as_ref()
        .is_some_and(|observed_scope| !question_may_overlap_observed_scope(planned, observed_scope))
    {
        return result(
            intent,
            pinned,
            V8Finding::OutsideScope,
            V8Confidence::Indeterminate,
            observation_evidence(observed, &[]),
            Vec::new(),
            false,
            planned,
            options,
        );
    }
    let eligible = observed
        .elements
        .iter()
        .filter(|element| {
            element.applicability.project_id == planned.applicability.project_id
                && element_in_scope(element, Some(&planned_scope))
                && element_in_scope(element, observed.scope.as_ref())
        })
        .collect::<Vec<_>>();
    let mut matching = Vec::new();
    let mut all_ids = BTreeSet::new();
    for element in &eligible {
        if !all_ids.insert(element.id.clone()) {
            continue;
        }
        if matches_expectation(element, &planned.match_expectation) {
            matching.push(*element);
        }
    }
    matching.sort_by(|left, right| left.id.cmp(&right.id));
    let candidates_truncated = matching.len() > MAX_V8_CANDIDATES;
    let matching_count = matching.len();
    matching.truncate(MAX_V8_CANDIDATES);
    let (mut finding, mut confidence) = finding_for_cardinality(
        planned.match_expectation.cardinality,
        matching_count,
        observed,
        candidates_truncated,
        planned.match_expectation.repo_relative_path.is_some()
            && planned.match_expectation.selector.is_none()
            || planned
                .match_expectation
                .selector
                .as_ref()
                .is_some_and(|selector| selector.element_ids.len() == 1),
    );
    let mut all_candidates = matching.clone();
    if let Some((transition_finding, transition_confidence, transition_candidates)) =
        transition_finding(planned, observed, &eligible, &matching)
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
    let evidence = observation_evidence(observed, &candidates);
    let mut resolved = result(
        intent,
        pinned,
        finding,
        confidence,
        evidence,
        candidates,
        candidates_truncated,
        planned,
        options,
    )?;
    if matching_count == 0
        && matches!(
            finding,
            V8Finding::Unknown | V8Finding::Absent | V8Finding::NotYetRealized
        )
        && intent.observed_kind.is_none()
        && intent.kind.as_str().starts_with("semantic/")
        && planned.match_expectation.element_kind == intent.kind
        && !eligible
            .iter()
            .any(|element| element.element_kind == intent.kind)
    {
        resolved.diagnostics.push(V8CorrespondenceDiagnostic {
            code: "correspondence.unmapped_semantic_kind".into(),
            message: "No eligible observation has the requested semantic kind. No namespace aliases are inferred; set observed_kind only if the intended counterpart has a different kind.".into(),
            semantic_kind: Some(intent.kind.clone()),
            observed_kind: None,
        });
    }
    Ok(resolved)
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
) -> Result<V8CorrespondenceResult, V8ResolutionError> {
    let profile_id = options
        .guardrail_policy_profile
        .clone()
        .unwrap_or_else(default_v8_policy_profile);
    let profile = v8_guardrail_policy_profile(&profile_id).ok_or_else(|| {
        V8ResolutionError::InvalidInput(format!("unknown v8 guardrail policy profile {profile_id}"))
    })?;
    let policy = planned
        .guardrail_policy
        .unwrap_or(elements_schema::GuardrailPolicy::Informational);
    let candidate_ids = candidates
        .iter()
        .map(|candidate| candidate.element_id.clone())
        .collect::<Vec<_>>();
    let guardrail = evaluate_v8_guardrail(
        profile,
        policy,
        &options.guardrail_context,
        &candidate_ids,
        candidates_truncated,
    );
    Ok(V8CorrespondenceResult {
        schema_version: V8_CORRESPONDENCE_RESULT_SCHEMA_VERSION.into(),
        intent_element_id: intent.intent_element_id.clone(),
        intent_version_status: version_status(intent, pinned),
        intent_lifecycle: intent.lifecycle,
        intent_revision_id: intent.revision_id.clone(),
        intent_content_witness: intent.content_witness.clone(),
        finding,
        confidence,
        observation,
        candidates,
        diagnostics: Vec::new(),
        guardrail,
        candidates_truncated,
        legacy_projection: Some(legacy_projection(finding)),
    })
}

impl From<V8ResolutionError> for DomainError {
    fn from(error: V8ResolutionError) -> Self {
        let kind = match error {
            V8ResolutionError::IntentUnavailable { .. }
            | V8ResolutionError::PinnedVersionUnavailable { .. } => DomainErrorKind::NotFound,
            V8ResolutionError::PinnedVersionMismatch { .. } => DomainErrorKind::Conflict,
            V8ResolutionError::InvalidInput(_) => DomainErrorKind::InvalidInput,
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
            observed_kind: None,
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
            source_scope: elements_schema::ObservedSourceScope::default(),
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
    fn view_with_lifecycle(lifecycle: WorkingIntentLifecycle) -> EffectiveIntentView {
        let source_kind = if lifecycle == WorkingIntentLifecycle::Accepted {
            IntentViewSourceKind::Accepted
        } else {
            IntentViewSourceKind::Working
        };
        compose_intent_view(
            &[IntentViewSource {
                source_id: id("working"),
                kind: source_kind,
                precedence: 1,
                version: None,
                lifecycle: None,
                elements: vec![intent("src/service.rs", lifecycle)],
                scope: IntentScope::default(),
            }],
            &IntentViewRequest::default(),
        )
        .unwrap()
    }

    fn view() -> EffectiveIntentView {
        view_with_lifecycle(WorkingIntentLifecycle::Working)
    }

    fn selector_plan(cardinality: V8Cardinality) -> V8PlannedCorrespondence {
        let mut plan = planned(cardinality);
        plan.match_expectation.repo_relative_path = None;
        plan.match_expectation.selector = Some(elements_schema::V8Selector {
            element_ids: Vec::new(),
            element_kinds: vec![id("file")],
            path_patterns: vec![id("src/**")],
            languages: vec![id("rust")],
            tags: Vec::new(),
        });
        plan
    }

    fn move_plan() -> V8PlannedCorrespondence {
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
        plan
    }

    #[test]
    fn finding_matrix_is_lifecycle_neutral_for_working_and_accepted_content() {
        let cases = [
            V8Finding::Matched,
            V8Finding::Absent,
            V8Finding::NotYetRealized,
            V8Finding::Ambiguous,
            V8Finding::PartiallyRealized,
            V8Finding::Conflicting,
            V8Finding::OutsideScope,
            V8Finding::Unknown,
            V8Finding::Unsupported,
        ];
        for lifecycle in [
            WorkingIntentLifecycle::Working,
            WorkingIntentLifecycle::Accepted,
        ] {
            for expected in cases {
                let mut plan = if expected == V8Finding::PartiallyRealized {
                    move_plan()
                } else {
                    planned(V8Cardinality::One)
                };
                let mut observed = match expected {
                    V8Finding::Matched => V8ObservedState::complete(vec![observed_element(
                        "observed:service",
                        "src/service.rs",
                    )]),
                    V8Finding::Absent | V8Finding::NotYetRealized => {
                        V8ObservedState::complete(Vec::new())
                    }
                    V8Finding::Ambiguous => V8ObservedState::complete(vec![
                        observed_element("observed:one", "src/service.rs"),
                        observed_element("observed:two", "src/service.rs"),
                    ]),
                    V8Finding::PartiallyRealized => {
                        V8ObservedState::complete(vec![observed_element(
                            "observed:old",
                            "src/old.rs",
                        )])
                    }
                    V8Finding::Conflicting => V8ObservedState {
                        coverage: ObservationCoverage::Conflicting,
                        ..V8ObservedState::default()
                    },
                    V8Finding::OutsideScope => V8ObservedState {
                        coverage: ObservationCoverage::Complete,
                        scope: Some(IntentScope {
                            path_patterns: vec![id("other/**")],
                            ..IntentScope::default()
                        }),
                        ..V8ObservedState::default()
                    },
                    V8Finding::Unknown => V8ObservedState {
                        coverage: ObservationCoverage::Partial,
                        ..V8ObservedState::default()
                    },
                    V8Finding::Unsupported => {
                        plan.match_expectation.selector = Some(elements_schema::V8Selector {
                            element_ids: Vec::new(),
                            element_kinds: Vec::new(),
                            path_patterns: Vec::new(),
                            languages: Vec::new(),
                            tags: vec![id("tag:unsupported")],
                        });
                        V8ObservedState::complete(Vec::new())
                    }
                };
                observed.greenfield = expected == V8Finding::NotYetRealized;
                let result = resolve_v8_correspondence(
                    &view_with_lifecycle(lifecycle),
                    &plan,
                    &observed,
                    &V8ResolutionOptions::default(),
                )
                .unwrap();
                assert_eq!(result.finding, expected, "lifecycle={lifecycle:?}");
                assert_eq!(result.intent_lifecycle, lifecycle);
                assert_eq!(
                    result.intent_version_status,
                    if lifecycle == WorkingIntentLifecycle::Working {
                        IntentVersionStatus::WorkingUnpinned
                    } else {
                        IntentVersionStatus::AcceptedUnpinned
                    }
                );
                assert_eq!(result.intent_revision_id, id("revision:1"));
                assert_eq!(result.intent_content_witness, Some(witness('a')));
                assert_eq!(
                    result.guardrail.decision,
                    elements_schema::GuardrailDecision::Allow
                );
            }
        }
    }

    #[test]
    fn ambiguous_root_binding_does_not_weaken_independent_exact_correspondence() {
        let view = view();
        let structure = view.containment_structure(&[id("observed:root-a"), id("observed:root-b")]);
        assert_eq!(
            structure.root_binding,
            crate::intent_view::RootBindingConfidence::Ambiguous
        );

        let result = resolve_v8_correspondence(
            &view,
            &planned(V8Cardinality::One),
            &V8ObservedState::complete(vec![observed_element(
                "observed:service",
                "src/service.rs",
            )]),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert_eq!(result.confidence, V8Confidence::Exact);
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
    fn semantic_kind_diagnostic_distinguishes_missing_kind_from_other_constraints() {
        let mut view = view();
        view.elements[0].kind = id("semantic/package");
        let mut plan = planned(V8Cardinality::One);
        plan.match_expectation.element_kind = id("semantic/package");
        let mut candidate = observed_element("observed:package", "src/service.rs");
        candidate.element_kind = id("package");
        for (coverage, expected) in [
            (ObservationCoverage::Partial, V8Finding::Unknown),
            (ObservationCoverage::Complete, V8Finding::Absent),
        ] {
            let observations = V8ObservedState {
                elements: vec![candidate.clone()],
                coverage,
                ..V8ObservedState::default()
            };
            let result = resolve_v8_correspondence(
                &view,
                &plan,
                &observations,
                &V8ResolutionOptions::default(),
            )
            .unwrap();
            assert_eq!(result.finding, expected);
            assert_eq!(result.observation.coverage, coverage);
            assert_eq!(result.diagnostics.len(), 1);
            assert_eq!(
                result.diagnostics[0].code,
                "correspondence.unmapped_semantic_kind"
            );
        }

        candidate.element_kind = id("semantic/package");
        let observations = V8ObservedState::complete(vec![candidate]);
        let result =
            resolve_v8_correspondence(&view, &plan, &observations, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert!(result.diagnostics.is_empty());
        plan.match_expectation.repo_relative_path = Some(id("other/service.rs"));
        let result =
            resolve_v8_correspondence(&view, &plan, &observations, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(result.finding, V8Finding::Absent);
        assert!(
            result.diagnostics.is_empty(),
            "path mismatch must not be labeled an unmapped kind"
        );
    }

    #[test]
    fn go_package_path_is_repository_relative_when_locator_path_is_empty() {
        let mut plan = planned(V8Cardinality::One);
        plan.match_expectation.element_kind = id("package");
        plan.match_expectation.repo_relative_path = Some(id("internal/apply"));
        plan.match_expectation.language = Some(id("go"));
        let mut view = view();
        view.elements[0].kind = id("package");
        view.elements[0].repo_relative_path = Some(id("internal/apply"));
        view.elements[0].language = Some(id("go"));

        let mut observed = observed_element("observed:apply", "internal/apply/apply.go");
        observed.element_kind = id("package");
        observed.semantic_locator = Some(SemanticLocator {
            kind: "package".into(),
            language: "go".into(),
            package_path: "internal/apply".into(),
            repo_relative_path: String::new(),
            ..SemanticLocator::default()
        });
        observed.provenance.actor = id("elements.source-extractors");
        let mut state = V8ObservedState {
            coverage: ObservationCoverage::Partial,
            ..V8ObservedState::default()
        };
        state.elements.push(observed);

        let result =
            resolve_v8_correspondence(&view, &plan, &state, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert_eq!(
            result.candidates[0].repo_relative_path,
            Some(id("internal/apply"))
        );

        plan.match_expectation.repo_relative_path = None;
        plan.match_expectation.selector = Some(elements_schema::V8Selector {
            element_ids: Vec::new(),
            element_kinds: vec![id("package")],
            path_patterns: vec![id("internal/**")],
            languages: vec![id("go")],
            tags: Vec::new(),
        });
        plan.applicability.scope_path_patterns = vec![id("internal/**")];
        let result =
            resolve_v8_correspondence(&view, &plan, &state, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert_eq!(result.candidates[0].element_id, id("observed:apply"));
    }

    #[test]
    fn empty_locator_path_falls_back_to_nonempty_source_fragment() {
        let mut observed = observed_element("observed:service", "src/service.rs");
        observed
            .semantic_locator
            .as_mut()
            .expect("test locator")
            .repo_relative_path
            .clear();
        observed
            .source_fragments
            .push(elements_schema::ObservedSourceFragment {
                repo_relative_path: id("src/service.rs"),
                language: id("rust"),
                line_start: None,
                line_end: None,
                input_witness: witness('d'),
            });
        assert_eq!(observed_path(&observed), Some("src/service.rs"));
        assert_eq!(
            observed_paths(&observed).collect::<Vec<_>>(),
            vec!["src/service.rs"]
        );
    }

    #[test]
    fn go_package_fallback_does_not_emit_unnormalized_candidate_paths() {
        for path in [
            ".",
            "..",
            "../apply",
            "/internal/apply",
            "internal//apply",
            "internal\\apply",
        ] {
            let locator = SemanticLocator {
                kind: "package".into(),
                language: "go".into(),
                package_path: path.into(),
                ..SemanticLocator::default()
            };
            assert_eq!(locator_path(&locator, true), None, "{path}");
        }
    }

    #[test]
    fn root_go_package_can_match_without_an_invalid_dot_candidate_path() {
        let mut plan = planned(V8Cardinality::One);
        plan.match_expectation.element_kind = id("package");
        plan.match_expectation.repo_relative_path = None;
        plan.match_expectation.language = Some(id("go"));
        plan.match_expectation.selector = Some(
            serde_json::from_value(serde_json::json!({
                "element_ids": ["observed:root-package"]
            }))
            .unwrap(),
        );
        let mut observed = observed_element("observed:root-package", "");
        observed.element_kind = id("package");
        observed.provenance.actor = id("elements.source-extractors");
        observed.semantic_locator = Some(SemanticLocator {
            kind: "package".into(),
            language: "go".into(),
            package_path: ".".into(),
            ..SemanticLocator::default()
        });
        let state = V8ObservedState::complete(vec![observed]);
        let result =
            resolve_v8_correspondence(&view(), &plan, &state, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert_eq!(result.candidates[0].repo_relative_path, None);
        assert!(elements_schema::validate_v8_correspondence_result(&result).is_valid());
    }

    #[test]
    fn foreign_go_package_name_is_not_inferred_as_repository_path() {
        let mut observed = observed_element("observed:external", "");
        observed
            .semantic_locator
            .as_mut()
            .expect("test locator")
            .repo_relative_path
            .clear();
        let locator = observed.semantic_locator.as_mut().expect("test locator");
        locator.kind = "package".into();
        locator.language = "go".into();
        locator.package_path = "github.com/example/external".into();
        assert_eq!(observed_path(&observed), None);
    }

    #[test]
    fn scoped_selector_intersects_planned_and_observed_scope_per_candidate() {
        let mut plan = selector_plan(V8Cardinality::OneOrMore);
        plan.applicability.repository = Some(id("repository:one"));
        plan.applicability.scope_element_ids = vec![id("observed:inside")];
        plan.applicability.scope_path_patterns = vec![id("src/module/**")];
        let mut inside = observed_element("observed:inside", "src/module/service.rs");
        inside.applicability.repository = Some(id("repository:one"));
        let mut wrong_repository = observed_element("observed:wrong-repo", "src/module/other.rs");
        wrong_repository.applicability.repository = Some(id("repository:two"));
        let mut state = V8ObservedState::complete(vec![inside, wrong_repository]);
        state.scope = Some(IntentScope {
            element_ids: vec![id("observed:inside"), id("observed:wrong-repo")],
            path_patterns: vec![id("src/module/**")],
            repository: Some(id("repository:one")),
            project_id: Some(ProjectId::new("project:one").unwrap()),
        });
        let result =
            resolve_v8_correspondence(&view(), &plan, &state, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(result.finding, V8Finding::Matched);
        assert_eq!(result.candidates.len(), 1);
        assert_eq!(result.candidates[0].element_id, id("observed:inside"));
    }

    #[test]
    fn selected_snapshot_and_project_bound_all_candidate_and_transition_evidence() {
        let plan = move_plan();
        let mut foreign_source = observed_element("observed:foreign", "src/old.rs");
        foreign_source.applicability.project_id = ProjectId::new("project:two").unwrap();
        let result = resolve_v8_correspondence(
            &view(),
            &plan,
            &V8ObservedState::complete(vec![foreign_source]),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::Absent);
        assert!(result.candidates.is_empty());
        assert!(result.observation.candidate_ids.is_empty());

        let first = observed_element("observed:first", "src/service.rs");
        let mut second = observed_element("observed:second", "src/service.rs");
        second.snapshot.snapshot_id = id("snapshot:2");
        let mixed = V8ObservedState::complete(vec![first.clone(), second]);
        assert!(matches!(
            resolve_v8_correspondence(
                &view(),
                &planned(V8Cardinality::One),
                &mixed,
                &V8ResolutionOptions::default()
            ),
            Err(V8ResolutionError::InvalidInput(message))
                if message.contains("selected snapshot")
        ));

        let advertised = V8ObservedState {
            elements: vec![first],
            coverage: ObservationCoverage::Complete,
            snapshot: Some(SnapshotWitness {
                snapshot_id: id("snapshot:other"),
                content_witness: witness('d'),
                observed_at: id("2026-08-17T00:00:00Z"),
                provider_id: id("provider:test"),
                input_witnesses: Vec::new(),
            }),
            scope: None,
            greenfield: false,
        };
        assert!(matches!(
            resolve_v8_correspondence(
                &view(),
                &planned(V8Cardinality::One),
                &advertised,
                &V8ResolutionOptions::default()
            ),
            Err(V8ResolutionError::InvalidInput(_))
        ));
    }

    #[test]
    fn bounded_candidates_preserve_existential_and_proven_cardinality_findings() {
        let elements = (0..=MAX_V8_CANDIDATES)
            .map(|index| {
                observed_element(
                    &format!("observed:{index:03}"),
                    &format!("src/generated/{index:03}.rs"),
                )
            })
            .collect::<Vec<_>>();
        let state = V8ObservedState::complete(elements);
        let existential = resolve_v8_correspondence(
            &view(),
            &selector_plan(V8Cardinality::OneOrMore),
            &state,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(existential.finding, V8Finding::Matched);
        assert!(existential.candidates_truncated);
        assert_eq!(existential.candidates.len(), MAX_V8_CANDIDATES);

        let unique = resolve_v8_correspondence(
            &view(),
            &selector_plan(V8Cardinality::One),
            &state,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(unique.finding, V8Finding::Ambiguous);
        assert!(unique.candidates_truncated);
    }

    #[test]
    fn current_and_pinned_versions_report_exact_selected_content() {
        let mut accepted = view_with_lifecycle(WorkingIntentLifecycle::Accepted);
        accepted.sources[0].version = Some(IntentVersionSelection::Pinned {
            revision_id: id("revision:1"),
            witness: witness('a'),
            object_id: Some(id("object:service:1")),
        });
        let state =
            V8ObservedState::complete(vec![observed_element("observed:service", "src/service.rs")]);
        let current = resolve_v8_correspondence(
            &accepted,
            &planned(V8Cardinality::One),
            &state,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(
            current.intent_version_status,
            IntentVersionStatus::AcceptedUnpinned
        );

        let mut exact_pin = planned(V8Cardinality::One);
        exact_pin.intent_version = IntentVersionSelection::Pinned {
            revision_id: id("revision:1"),
            witness: witness('a'),
            object_id: Some(id("object:service:1")),
        };
        let pinned = resolve_v8_correspondence(
            &accepted,
            &exact_pin,
            &state,
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(
            pinned.intent_version_status,
            IntentVersionStatus::AcceptedPinned
        );

        let mut mismatched_witness = exact_pin.clone();
        mismatched_witness.intent_version = IntentVersionSelection::Pinned {
            revision_id: id("revision:1"),
            witness: witness('d'),
            object_id: Some(id("object:service:1")),
        };
        assert!(matches!(
            resolve_v8_correspondence(
                &accepted,
                &mismatched_witness,
                &state,
                &V8ResolutionOptions::default()
            ),
            Err(V8ResolutionError::PinnedVersionMismatch { .. })
        ));

        let mut mismatched_object = exact_pin;
        mismatched_object.intent_version = IntentVersionSelection::Pinned {
            revision_id: id("revision:1"),
            witness: witness('a'),
            object_id: Some(id("intent:other")),
        };
        assert!(matches!(
            resolve_v8_correspondence(
                &accepted,
                &mismatched_object,
                &state,
                &V8ResolutionOptions::default()
            ),
            Err(V8ResolutionError::PinnedVersionMismatch { .. })
        ));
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
    fn multiple_candidates_and_unsupported_selectors_are_findings() {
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
            element_ids: Vec::new(),
            element_kinds: Vec::new(),
            path_patterns: Vec::new(),
            languages: Vec::new(),
            tags: vec![id("tag:unsupported")],
        });
        assert_eq!(
            resolve_v8_correspondence(
                &view(),
                &selector_plan,
                &state,
                &V8ResolutionOptions::default()
            )
            .unwrap()
            .finding,
            V8Finding::Unsupported
        );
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
    fn v8_any_allows_zero_and_pins_are_exact() {
        let mut any = planned(V8Cardinality::Any);
        let observed = V8ObservedState::complete(Vec::new());
        assert_eq!(
            resolve_v8_correspondence(&view(), &any, &observed, &V8ResolutionOptions::default())
                .unwrap()
                .finding,
            V8Finding::Matched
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
        let plan = move_plan();
        let result = resolve_v8_correspondence(
            &view(),
            &plan,
            &V8ObservedState::complete(vec![observed_element("observed:old", "src/old.rs")]),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::PartiallyRealized);
    }

    #[test]
    fn split_and_merge_report_only_observed_structured_progress() {
        let mut split = planned(V8Cardinality::One);
        split.match_expectation.repo_relative_path = Some(id("src/output-a.rs"));
        split.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Split,
            group_id: id("transition:split"),
            source: PlannedSourceMatch {
                element_kind: id("file"),
                repo_relative_path: id("src/old.rs"),
                language: Some(id("rust")),
            },
            additional_sources: Vec::new(),
            expected_output_paths: vec![id("src/output-a.rs"), id("src/output-b.rs")],
            legacy_source_policy: None,
            identity_policy: None,
        });
        let split_result = resolve_v8_correspondence(
            &view(),
            &split,
            &V8ObservedState::complete(vec![observed_element(
                "observed:output-b",
                "src/output-b.rs",
            )]),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(split_result.finding, V8Finding::PartiallyRealized);

        let mut merge = planned(V8Cardinality::One);
        merge.match_expectation.repo_relative_path = Some(id("src/merged.rs"));
        merge.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Merge,
            group_id: id("transition:merge"),
            source: PlannedSourceMatch {
                element_kind: id("file"),
                repo_relative_path: id("src/source-a.rs"),
                language: Some(id("rust")),
            },
            additional_sources: vec![PlannedSourceMatch {
                element_kind: id("file"),
                repo_relative_path: id("src/source-b.rs"),
                language: Some(id("rust")),
            }],
            expected_output_paths: vec![id("src/merged.rs")],
            legacy_source_policy: None,
            identity_policy: None,
        });
        let merge_result = resolve_v8_correspondence(
            &view(),
            &merge,
            &V8ObservedState::complete(vec![observed_element(
                "observed:source-a",
                "src/source-a.rs",
            )]),
            &V8ResolutionOptions::default(),
        )
        .unwrap();
        assert_eq!(merge_result.finding, V8Finding::PartiallyRealized);
    }

    #[test]
    fn destructive_guardrails_use_resolved_candidate_identities_not_caller_counts() {
        let mut plan = planned(V8Cardinality::One);
        plan.guardrail_policy = Some(elements_schema::GuardrailPolicy::Informational);
        let actual = observed_element("observed:actual", "src/service.rs");
        let state = V8ObservedState::complete(vec![actual]);
        let baseline =
            resolve_v8_correspondence(&view(), &plan, &state, &V8ResolutionOptions::default())
                .unwrap();
        let spoofed = resolve_v8_correspondence(
            &view(),
            &plan,
            &state,
            &V8ResolutionOptions {
                guardrail_context: V8GuardrailContext {
                    operation: Some(crate::V8Operation::Delete),
                    target_identity: Some(id("observed:spoofed")),
                    ..V8GuardrailContext::default()
                },
                ..V8ResolutionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            spoofed.guardrail.decision,
            elements_schema::GuardrailDecision::Block
        );
        assert_eq!(spoofed.finding, baseline.finding);
        assert_eq!(spoofed.confidence, baseline.confidence);
        assert_eq!(spoofed.observation, baseline.observation);
        assert_eq!(spoofed.candidates, baseline.candidates);
        assert_eq!(spoofed.intent_lifecycle, baseline.intent_lifecycle);

        let exact = resolve_v8_correspondence(
            &view(),
            &plan,
            &state,
            &V8ResolutionOptions {
                guardrail_context: V8GuardrailContext {
                    operation: Some(crate::V8Operation::Delete),
                    target_identity: Some(id("observed:actual")),
                    ..V8GuardrailContext::default()
                },
                ..V8ResolutionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            exact.guardrail.decision,
            elements_schema::GuardrailDecision::Allow
        );

        let ambiguous = V8ObservedState::complete(vec![
            observed_element("observed:actual", "src/service.rs"),
            observed_element("observed:other", "src/service.rs"),
        ]);
        let result = resolve_v8_correspondence(
            &view(),
            &plan,
            &ambiguous,
            &V8ResolutionOptions {
                guardrail_context: V8GuardrailContext {
                    operation: Some(crate::V8Operation::Delete),
                    target_identity: Some(id("observed:actual")),
                    ..V8GuardrailContext::default()
                },
                ..V8ResolutionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(result.finding, V8Finding::Ambiguous);
        assert_eq!(
            result.guardrail.decision,
            elements_schema::GuardrailDecision::Block
        );
    }

    #[test]
    fn application_preserves_hard_safety_under_informational_policy() {
        let plan = planned(V8Cardinality::One);
        let state =
            V8ObservedState::complete(vec![observed_element("observed:service", "src/service.rs")]);
        let cases = [
            V8GuardrailContext {
                identity_collision: true,
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                protected_accepted_history: true,
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                required_boundary_violation: true,
                ..V8GuardrailContext::default()
            },
            V8GuardrailContext {
                structurally_impossible: true,
                ..V8GuardrailContext::default()
            },
        ];
        for guardrail_context in cases {
            let result = resolve_v8_correspondence(
                &view(),
                &plan,
                &state,
                &V8ResolutionOptions {
                    guardrail_context,
                    ..V8ResolutionOptions::default()
                },
            )
            .unwrap();
            assert_eq!(
                result.guardrail.decision,
                elements_schema::GuardrailDecision::Block
            );
        }

        let counterexample =
            resolve_v8_correspondence(&view(), &plan, &state, &V8ResolutionOptions::default())
                .unwrap();
        assert_eq!(
            counterexample.guardrail.decision,
            elements_schema::GuardrailDecision::Allow
        );
    }

    #[test]
    fn application_selects_only_advertised_policy_profiles() {
        let mut plan = planned(V8Cardinality::One);
        plan.guardrail_policy = Some(elements_schema::GuardrailPolicy::Advisory);
        let state =
            V8ObservedState::complete(vec![observed_element("observed:service", "src/service.rs")]);
        let context = V8GuardrailContext {
            review_required: true,
            ..V8GuardrailContext::default()
        };
        let default = resolve_v8_correspondence(
            &view(),
            &plan,
            &state,
            &V8ResolutionOptions {
                guardrail_context: context.clone(),
                ..V8ResolutionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            default.guardrail.decision,
            elements_schema::GuardrailDecision::Advise
        );
        assert_eq!(
            default.guardrail.policy_profile,
            crate::default_v8_policy_profile()
        );

        let protected_profile = id(crate::guardrails_v8::V8_PROTECTED_REVIEW_POLICY_PROFILE);
        let protected = resolve_v8_correspondence(
            &view(),
            &plan,
            &state,
            &V8ResolutionOptions {
                guardrail_context: context.clone(),
                guardrail_policy_profile: Some(protected_profile.clone()),
            },
        )
        .unwrap();
        assert_eq!(
            protected.guardrail.decision,
            elements_schema::GuardrailDecision::Block
        );
        assert_eq!(protected.guardrail.policy_profile, protected_profile);

        assert!(matches!(
            resolve_v8_correspondence(
                &view(),
                &plan,
                &state,
                &V8ResolutionOptions {
                    guardrail_context: context,
                    guardrail_policy_profile: Some(id("elements.policy.unknown/1.0")),
                },
            ),
            Err(V8ResolutionError::InvalidInput(message))
                if message.contains("unknown v8 guardrail policy profile")
        ));
    }
}
