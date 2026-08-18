//! Read-only resolution of Specification 7 planned correspondence.

use std::collections::BTreeSet;

use elements_schema::{
    AssertionLifecycle, CoverageState, MAX_PLANNED_CORRESPONDENCE_CANDIDATES, MappingCardinality,
    ObservedElementRecord, PlannedCorrespondence, PlannedCorrespondenceIdentityPolicy,
    PlannedCorrespondenceLegacySourcePolicy, PlannedCorrespondenceTransitionKind,
    PlannedSourceMatch, ProjectId, RESOLVED_CORRESPONDENCE_SCHEMA_VERSION, ResolvedCorrespondence,
    ResolvedCorrespondenceCandidate, ResolvedCorrespondenceState, SnapshotWitness, V6Identity,
    V6Record, compute_planned_correspondence_witness,
};

const SOURCE_SEMANTIC_PLANE: &str = "elements.plane/source";
const SOURCE_CONTAINS_RELATIONSHIP: &str = "elements.core/source_contains";
const SOURCE_RELATIONSHIP_FAMILY: &str = "elements.family/source";

fn matches_path(
    observed: &ObservedElementRecord,
    expectation: &PlannedSourceMatch,
    path: &str,
) -> bool {
    observed.element_kind == expectation.element_kind
        && observed.semantic_locator.as_ref().is_some_and(|locator| {
            locator.repo_relative_path == path
                && expectation
                    .language
                    .as_ref()
                    .is_none_or(|language| locator.language == language.as_str())
        })
}

fn candidates_for_path(
    observed: &[&ObservedElementRecord],
    expectation: &PlannedSourceMatch,
    path: &str,
) -> (Vec<ResolvedCorrespondenceCandidate>, bool) {
    let mut candidates = observed
        .iter()
        .filter(|value| matches_path(value, expectation, path))
        .take(MAX_PLANNED_CORRESPONDENCE_CANDIDATES + 1)
        .map(|value| ResolvedCorrespondenceCandidate {
            observed_element_id: value.id.clone(),
            observed_revision_id: value.revision_id.clone(),
            observed_state_witness: value.content_witness.clone(),
            observed_repo_relative_path: value
                .semantic_locator
                .as_ref()
                .and_then(|locator| V6Identity::new(locator.repo_relative_path.clone()).ok()),
        })
        .collect::<Vec<_>>();
    let truncated = candidates.len() > MAX_PLANNED_CORRESPONDENCE_CANDIDATES;
    candidates.truncate(MAX_PLANNED_CORRESPONDENCE_CANDIDATES);
    (candidates, truncated)
}

fn selector_path_matches(pattern: &str, path: &str) -> bool {
    let (pattern, path) = (pattern.as_bytes(), path.as_bytes());
    let (mut pattern_index, mut path_index, mut star, mut checkpoint) = (0, 0, None, 0);
    while path_index < path.len() {
        if pattern_index < pattern.len()
            && (pattern[pattern_index] == b'?' || pattern[pattern_index] == path[path_index])
        {
            pattern_index += 1;
            path_index += 1;
        } else if pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
            while pattern_index < pattern.len() && pattern[pattern_index] == b'*' {
                pattern_index += 1;
            }
            star = Some(pattern_index);
            checkpoint = path_index;
        } else if let Some(after_star) = star {
            checkpoint += 1;
            path_index = checkpoint;
            pattern_index = after_star;
        } else {
            return false;
        }
    }
    pattern[pattern_index..].iter().all(|byte| *byte == b'*')
}

fn coverage_pattern_covers_selector(scope_pattern: &str, selector_pattern: &str) -> bool {
    if scope_pattern == "**" || scope_pattern == selector_pattern {
        return true;
    }
    if let Some(prefix) = scope_pattern.strip_suffix("/**") {
        return selector_pattern
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/'));
    }
    if let Some(prefix) = scope_pattern.strip_suffix("/*") {
        return selector_pattern
            .strip_prefix(prefix)
            .is_some_and(|suffix| suffix.starts_with('/') && !suffix[1..].contains('/'));
    }
    false
}

fn matches_selector(
    observed: &ObservedElementRecord,
    selection: &elements_schema::PlannedCorrespondenceSelection,
    expected_language: Option<&V6Identity>,
) -> bool {
    let selector = &selection.selector;
    if !selector.element_kinds.is_empty()
        && !selector
            .element_kinds
            .iter()
            .any(|kind| kind == &observed.element_kind)
    {
        return false;
    }
    let Some(locator) = &observed.semantic_locator else {
        return false;
    };
    if expected_language.is_some_and(|language| locator.language != language.as_str()) {
        return false;
    }
    if !selector.semantic_locators.is_empty() {
        let values = [
            locator.kind.as_str(),
            locator.language.as_str(),
            locator.package_path.as_str(),
            locator.qualified_name.as_str(),
            locator.receiver_type.as_str(),
            locator.repo_relative_path.as_str(),
            locator.target_kind.as_str(),
            locator.target_name.as_str(),
            locator.module_path.as_str(),
            locator.fingerprint.as_str(),
        ];
        if !selector
            .semantic_locators
            .iter()
            .all(|expected| values.contains(&expected.as_str()))
        {
            return false;
        }
    }
    if !selector.path_patterns.is_empty() {
        let mut paths = vec![locator.repo_relative_path.as_str()];
        paths.extend(
            observed
                .source_fragments
                .iter()
                .map(|fragment| fragment.repo_relative_path.as_str()),
        );
        if !selector.path_patterns.iter().all(|pattern| {
            paths
                .iter()
                .any(|path| selector_path_matches(pattern.as_str(), path))
        }) {
            return false;
        }
    }
    selector.tags.is_empty()
}

fn candidates_for_selection(
    observed: &[&ObservedElementRecord],
    selection: &elements_schema::PlannedCorrespondenceSelection,
    expected_language: Option<&V6Identity>,
) -> (Vec<ResolvedCorrespondenceCandidate>, bool) {
    let mut candidates = observed
        .iter()
        .filter(|value| matches_selector(value, selection, expected_language))
        .take(MAX_PLANNED_CORRESPONDENCE_CANDIDATES + 1)
        .map(|value| ResolvedCorrespondenceCandidate {
            observed_element_id: value.id.clone(),
            observed_revision_id: value.revision_id.clone(),
            observed_state_witness: value.content_witness.clone(),
            observed_repo_relative_path: value
                .semantic_locator
                .as_ref()
                .and_then(|locator| V6Identity::new(locator.repo_relative_path.clone()).ok()),
        })
        .collect::<Vec<_>>();
    let truncated = candidates.len() > MAX_PLANNED_CORRESPONDENCE_CANDIDATES;
    candidates.truncate(MAX_PLANNED_CORRESPONDENCE_CANDIDATES);
    (candidates, truncated)
}

fn transition_evidence(
    observed: &[&ObservedElementRecord],
    planned: &PlannedCorrespondence,
) -> (Vec<ResolvedCorrespondenceCandidate>, bool, bool, bool, bool) {
    let Some(transition) = &planned.transition else {
        return (Vec::new(), false, false, false, false);
    };
    let sources = std::iter::once(&transition.source).chain(&transition.additional_sources);
    let source_matches = sources.collect::<Vec<_>>();
    let mut related_candidates = Vec::new();
    let mut truncated = false;
    for source in &source_matches {
        let (candidates, source_truncated) =
            candidates_for_path(observed, source, source.repo_relative_path.as_str());
        related_candidates.extend(candidates);
        truncated |= source_truncated;
    }
    if !matches!(transition.kind, PlannedCorrespondenceTransitionKind::Merge) {
        for path in &transition.expected_output_paths {
            if path != &planned.match_expectation.repo_relative_path {
                let (candidates, path_truncated) =
                    candidates_for_path(observed, &planned.match_expectation, path.as_str());
                related_candidates.extend(candidates);
                truncated |= path_truncated;
            }
        }
    }
    related_candidates.sort_by(|left, right| {
        left.observed_element_id
            .cmp(&right.observed_element_id)
            .then(left.observed_revision_id.cmp(&right.observed_revision_id))
    });
    related_candidates.dedup_by(|left, right| {
        left.observed_element_id == right.observed_element_id
            && left.observed_revision_id == right.observed_revision_id
    });
    if related_candidates.len() > MAX_PLANNED_CORRESPONDENCE_CANDIDATES {
        related_candidates.truncate(MAX_PLANNED_CORRESPONDENCE_CANDIDATES);
        truncated = true;
    }
    let observed_source_count = source_matches
        .iter()
        .filter(|source| {
            related_candidates.iter().any(|candidate| {
                candidate.observed_repo_relative_path.as_ref() == Some(&source.repo_relative_path)
            })
        })
        .count();
    let source_present = observed_source_count > 0;
    let partially_realized_merge =
        matches!(transition.kind, PlannedCorrespondenceTransitionKind::Merge)
            && observed_source_count > 0
            && observed_source_count < source_matches.len();
    let realized_split_output =
        matches!(transition.kind, PlannedCorrespondenceTransitionKind::Split)
            && related_candidates.iter().any(|candidate| {
                transition
                    .expected_output_paths
                    .iter()
                    .any(|path| Some(path) == candidate.observed_repo_relative_path.as_ref())
            });
    (
        related_candidates,
        source_present,
        realized_split_output,
        partially_realized_merge,
        truncated,
    )
}

fn legacy_source_policy(
    planned: &PlannedCorrespondence,
) -> Option<PlannedCorrespondenceLegacySourcePolicy> {
    planned.transition.as_ref().map(|transition| {
        transition
            .legacy_source_policy
            .unwrap_or(match transition.kind {
                PlannedCorrespondenceTransitionKind::Split => {
                    PlannedCorrespondenceLegacySourcePolicy::MayCoexist
                }
                PlannedCorrespondenceTransitionKind::Move
                | PlannedCorrespondenceTransitionKind::Merge => {
                    PlannedCorrespondenceLegacySourcePolicy::MustDisappear
                }
            })
    })
}

fn identity_continuity_is_witnessed(
    planned: &PlannedCorrespondence,
    target_candidates: &[ResolvedCorrespondenceCandidate],
    records: &[V6Record],
    snapshot: &SnapshotWitness,
) -> bool {
    let Some(transition) = &planned.transition else {
        return false;
    };
    if planned.planned_assertion_revision_id.is_none()
        || planned.planned_assertion_witness.is_none()
    {
        return false;
    }
    let source_observations = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value)
                if value.applicability.project_id == planned.applicability.project_id
                    && matches_path(
                        value,
                        &transition.source,
                        transition.source.repo_relative_path.as_str(),
                    ) =>
            {
                Some((value.id.as_str(), &value.content_witness))
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let target_ids = target_candidates
        .iter()
        .map(|candidate| candidate.observed_element_id.as_str())
        .collect::<BTreeSet<_>>();
    records.iter().any(|record| match record {
        V6Record::Correspondence(value)
            if value.planned_assertion_id == planned.planned_assertion_id
                && value.snapshot == *snapshot
                && value.applicability.project_id == planned.applicability.project_id
                && planned
                    .planned_assertion_revision_id
                    .as_ref()
                    .is_none_or(|revision_id| {
                        value.planned_assertion_revision_id == *revision_id
                            && planned.planned_assertion_witness.as_ref()
                                == Some(&value.planned_assertion_witness)
                    }) =>
        {
            let Some(selected) = &value.selected_primary_element_id else {
                return false;
            };
            let Some(anchor) = &value.supersedes else {
                return false;
            };
            target_ids.contains(selected.as_str())
                && source_observations.iter().any(|(id, witness)| {
                    *id == anchor.predecessor_selected_primary_element_id.as_str()
                        && *witness == &anchor.predecessor_observed_state_witness
                })
        }
        _ => false,
    })
}

fn resolve_inactive_planned_correspondence(
    planned: &PlannedCorrespondence,
    snapshot: Option<&SnapshotWitness>,
    lifecycle: elements_schema::PlannedCorrespondenceLifecycle,
) -> Result<ResolvedCorrespondence, String> {
    let (state, reason) = match lifecycle {
        elements_schema::PlannedCorrespondenceLifecycle::Deferred => (
            ResolvedCorrespondenceState::Deferred,
            "correspondence_deferred",
        ),
        elements_schema::PlannedCorrespondenceLifecycle::Withdrawn => (
            ResolvedCorrespondenceState::Withdrawn,
            "correspondence_withdrawn",
        ),
        elements_schema::PlannedCorrespondenceLifecycle::Superseded => (
            ResolvedCorrespondenceState::Superseded,
            "correspondence_superseded",
        ),
        elements_schema::PlannedCorrespondenceLifecycle::Active => {
            return Err("active planned correspondence cannot use inactive resolver".into());
        }
    };
    Ok(ResolvedCorrespondence {
        schema_version: RESOLVED_CORRESPONDENCE_SCHEMA_VERSION.into(),
        record_type: "resolved_correspondence".into(),
        planned_correspondence_id: planned.planned_correspondence_id.clone(),
        planned_assertion_id: planned.planned_assertion_id.clone(),
        planned_assertion_revision_id: planned.planned_assertion_revision_id.clone(),
        planned_assertion_witness: planned.planned_assertion_witness.clone(),
        planned_correspondence_witness: compute_planned_correspondence_witness(planned)?,
        candidates_truncated: false,
        selection: planned.selection.clone(),
        state,
        reason: V6Identity::new(reason).map_err(|error| error.to_string())?,
        candidates: Vec::new(),
        related_candidates: Vec::new(),
        transition: planned.transition.clone(),
        snapshot: snapshot.cloned(),
        advisory: planned.advisory.clone(),
    })
}

fn has_complete_source_coverage(
    records: &[V6Record],
    current: &SnapshotWitness,
    project_id: &ProjectId,
    planned: &PlannedCorrespondence,
) -> bool {
    records.iter().any(|record| match record {
        V6Record::ObservationCoverage(coverage) => {
            let coverage_scope_is_bounded = !coverage.applicability.scope_element_ids.is_empty()
                || !coverage.applicability.scope_path_patterns.is_empty();
            let element_scope_matches = if coverage.applicability.scope_element_ids.is_empty() {
                true
            } else {
                !planned.applicability.scope_element_ids.is_empty()
                    && planned
                        .applicability
                        .scope_element_ids
                        .iter()
                        .all(|scope| coverage.applicability.scope_element_ids.contains(scope))
            };
            let path_scope_matches = if coverage.applicability.scope_path_patterns.is_empty() {
                element_scope_matches
            } else if let Some(selection) = &planned.selection {
                if selection.selector.path_patterns.is_empty() {
                    coverage
                        .applicability
                        .scope_path_patterns
                        .iter()
                        .any(|scope| scope.as_str() == "**")
                } else {
                    selection.selector.path_patterns.iter().all(|selector| {
                        coverage
                            .applicability
                            .scope_path_patterns
                            .iter()
                            .any(|scope| {
                                coverage_pattern_covers_selector(scope.as_str(), selector.as_str())
                            })
                    })
                }
            } else {
                let mut paths = vec![planned.match_expectation.repo_relative_path.as_str()];
                if let Some(transition) = &planned.transition {
                    paths.push(transition.source.repo_relative_path.as_str());
                    paths.extend(
                        transition
                            .additional_sources
                            .iter()
                            .map(|source| source.repo_relative_path.as_str()),
                    );
                    paths.extend(
                        transition
                            .expected_output_paths
                            .iter()
                            .map(V6Identity::as_str),
                    );
                }
                paths.iter().all(|path| {
                    coverage
                        .applicability
                        .scope_path_patterns
                        .iter()
                        .any(|pattern| selector_path_matches(pattern.as_str(), path))
                })
            };
            coverage.state == CoverageState::Complete
                && coverage.snapshot == *current
                && coverage.applicability.project_id == *project_id
                && coverage
                    .applicability
                    .semantic_plane
                    .as_ref()
                    .is_some_and(|plane| plane.as_str() == SOURCE_SEMANTIC_PLANE)
                && (coverage
                    .relationship_type_id
                    .as_ref()
                    .is_some_and(|relationship| {
                        relationship.as_str() == SOURCE_CONTAINS_RELATIONSHIP
                    })
                    || coverage
                        .relationship_family_id
                        .as_ref()
                        .is_some_and(|family| family.as_str() == SOURCE_RELATIONSHIP_FAMILY))
                && coverage
                    .limitations
                    .as_deref()
                    .is_none_or(|limitations| limitations.trim().is_empty())
                && coverage_scope_is_bounded
                && path_scope_matches
                && element_scope_matches
        }
        _ => false,
    })
}

fn has_applicable_planned_assertion_anchor(
    planned: &PlannedCorrespondence,
    records: &[V6Record],
) -> bool {
    match (
        &planned.planned_assertion_revision_id,
        &planned.planned_assertion_witness,
    ) {
        (Some(revision_id), Some(witness)) => records.iter().any(|record| {
            matches!(
                record,
                V6Record::PlannedAssertion(assertion)
                    if assertion.id == *revision_id
                        && assertion.assertion_id == planned.planned_assertion_id
                        && assertion.content_witness == *witness
                        && assertion.project_id == planned.applicability.project_id
                        && assertion.lifecycle == AssertionLifecycle::Accepted
            )
        }),
        (None, None) => true,
        _ => false,
    }
}

/// Resolves one exact planned source correspondence against current v6 observations.
///
/// # Errors
///
/// Returns a stable validation or serialization error when the planned input
/// cannot be evaluated.
pub fn resolve_planned_correspondence(
    planned: &PlannedCorrespondence,
    records: &[V6Record],
) -> Result<ResolvedCorrespondence, String> {
    let snapshot = records.iter().find_map(|record| match record {
        V6Record::ObservedElement(value)
            if value.applicability.project_id == planned.applicability.project_id =>
        {
            Some(value.snapshot.clone())
        }
        _ => None,
    });
    resolve_planned_correspondence_with_snapshot(planned, records, snapshot.as_ref())
}

/// Resolves one planned correspondence against the caller's exact ordinary
/// reconciliation snapshot. The operation remains read-only and does not
/// persist the derived result.
///
/// # Errors
///
/// Returns a stable validation or serialization error when the planned input
/// or derived resolution cannot be represented.
pub fn resolve_planned_correspondence_at(
    planned: &PlannedCorrespondence,
    records: &[V6Record],
    snapshot: &SnapshotWitness,
) -> Result<ResolvedCorrespondence, String> {
    resolve_planned_correspondence_with_snapshot(planned, records, Some(snapshot))
}

#[allow(clippy::too_many_lines)]
fn resolve_planned_correspondence_with_snapshot(
    planned: &PlannedCorrespondence,
    records: &[V6Record],
    snapshot: Option<&SnapshotWitness>,
) -> Result<ResolvedCorrespondence, String> {
    planned.validate()?;
    if let Some(lifecycle) = planned.lifecycle
        && lifecycle != elements_schema::PlannedCorrespondenceLifecycle::Active
    {
        return resolve_inactive_planned_correspondence(planned, snapshot, lifecycle);
    }
    let assertion_anchor_available = has_applicable_planned_assertion_anchor(planned, records);
    let mut observed = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedElement(value)
                if value.applicability.project_id == planned.applicability.project_id
                    && snapshot.is_none_or(|current| value.snapshot == *current) =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    observed.sort_by(|left, right| {
        left.id
            .cmp(&right.id)
            .then(left.revision_id.cmp(&right.revision_id))
    });
    let (candidates, candidates_truncated) = if assertion_anchor_available {
        if let Some(selection) = &planned.selection {
            candidates_for_selection(
                &observed,
                selection,
                planned.match_expectation.language.as_ref(),
            )
        } else {
            {
                let (candidates, truncated) = candidates_for_path(
                    &observed,
                    &planned.match_expectation,
                    planned.match_expectation.repo_relative_path.as_str(),
                );
                (candidates, truncated)
            }
        }
    } else {
        (Vec::new(), false)
    };
    let (
        related_candidates,
        source_present,
        realized_split_output,
        partially_realized_merge,
        related_candidates_truncated,
    ) = if assertion_anchor_available {
        transition_evidence(&observed, planned)
    } else {
        (Vec::new(), false, false, false, false)
    };
    let candidates_truncated = candidates_truncated || related_candidates_truncated;
    let complete = snapshot.is_some_and(|current| {
        has_complete_source_coverage(records, current, &planned.applicability.project_id, planned)
    });
    let identity_continuity_witnessed = match (
        planned
            .transition
            .as_ref()
            .and_then(|transition| transition.identity_policy),
        snapshot,
        candidates.len(),
    ) {
        (Some(PlannedCorrespondenceIdentityPolicy::Preserve), Some(current), 1) => {
            identity_continuity_is_witnessed(planned, &candidates, records, current)
        }
        _ => true,
    };
    let (state, reason) = if assertion_anchor_available {
        if related_candidates_truncated {
            (
                ResolvedCorrespondenceState::Indeterminate,
                "transition_candidate_limit_exceeded",
            )
        } else if let Some(selection) = &planned.selection {
            if candidates_truncated
                && matches!(
                    selection.cardinality,
                    MappingCardinality::One | MappingCardinality::ZeroOrOne
                )
            {
                (
                    ResolvedCorrespondenceState::Indeterminate,
                    "selector_candidate_limit_exceeded",
                )
            } else {
                match selection.cardinality {
                    MappingCardinality::One => match candidates.len() {
                        1 => (
                            ResolvedCorrespondenceState::Satisfied,
                            "selector_exact_match",
                        ),
                        count if count > 1 => (
                            ResolvedCorrespondenceState::Ambiguous,
                            "selector_cardinality_exceeded",
                        ),
                        _ if complete => (
                            ResolvedCorrespondenceState::Missing,
                            "complete_coverage_no_selector_match",
                        ),
                        _ => (
                            ResolvedCorrespondenceState::Indeterminate,
                            "insufficient_current_coverage",
                        ),
                    },
                    MappingCardinality::OneOrMore | MappingCardinality::Any => {
                        if !candidates.is_empty() {
                            (
                                ResolvedCorrespondenceState::Satisfied,
                                if candidates_truncated {
                                    "selector_cardinality_satisfied_candidates_truncated"
                                } else {
                                    "selector_cardinality_satisfied"
                                },
                            )
                        } else if complete {
                            (
                                ResolvedCorrespondenceState::Missing,
                                "complete_coverage_no_selector_match",
                            )
                        } else {
                            (
                                ResolvedCorrespondenceState::Indeterminate,
                                "insufficient_current_coverage",
                            )
                        }
                    }
                    MappingCardinality::ZeroOrOne => match candidates.len() {
                        count if count > 1 => (
                            ResolvedCorrespondenceState::Ambiguous,
                            "selector_cardinality_exceeded",
                        ),
                        1 => (
                            ResolvedCorrespondenceState::Satisfied,
                            "selector_exact_match",
                        ),
                        _ if complete => (
                            ResolvedCorrespondenceState::Satisfied,
                            "selector_zero_or_one_absent",
                        ),
                        _ => (
                            ResolvedCorrespondenceState::Indeterminate,
                            "insufficient_current_coverage",
                        ),
                    },
                }
            }
        } else if candidates_truncated {
            (
                ResolvedCorrespondenceState::Indeterminate,
                "exact_candidate_limit_exceeded",
            )
        } else {
            match candidates.len() {
                1 if source_present
                    && legacy_source_policy(planned)
                        == Some(PlannedCorrespondenceLegacySourcePolicy::MustDisappear) =>
                {
                    (
                        ResolvedCorrespondenceState::Misplaced,
                        "source_still_present",
                    )
                }
                1 if source_present
                    && legacy_source_policy(planned)
                        == Some(PlannedCorrespondenceLegacySourcePolicy::MayCoexist)
                    && planned.transition.as_ref().is_none_or(|transition| {
                        transition.identity_policy
                            != Some(PlannedCorrespondenceIdentityPolicy::Preserve)
                    }) =>
                {
                    (
                        ResolvedCorrespondenceState::Satisfied,
                        "exact_match_legacy_source_allowed",
                    )
                }
                1 if !identity_continuity_witnessed => (
                    ResolvedCorrespondenceState::Indeterminate,
                    "identity_continuity_unproven",
                ),
                1 if source_present
                    && legacy_source_policy(planned)
                        == Some(PlannedCorrespondenceLegacySourcePolicy::MayCoexist) =>
                {
                    (
                        ResolvedCorrespondenceState::Satisfied,
                        "exact_match_legacy_source_allowed",
                    )
                }
                1 if planned.transition.as_ref().is_some_and(|transition| {
                    transition.identity_policy
                        == Some(PlannedCorrespondenceIdentityPolicy::Recreate)
                }) =>
                {
                    (
                        ResolvedCorrespondenceState::Satisfied,
                        "exact_match_identity_recreated",
                    )
                }
                1 => (ResolvedCorrespondenceState::Satisfied, "exact_match"),
                count if count > 1 => (
                    ResolvedCorrespondenceState::Ambiguous,
                    "multiple_exact_matches",
                ),
                _ if complete && partially_realized_merge => (
                    ResolvedCorrespondenceState::PartiallyRealized,
                    "partially_realized_merge",
                ),
                _ if complete && realized_split_output => (
                    ResolvedCorrespondenceState::PartiallyRealized,
                    "partially_realized_split",
                ),
                _ if complete && source_present => (
                    ResolvedCorrespondenceState::Misplaced,
                    if planned.transition.as_ref().is_some_and(|transition| {
                        transition.kind == PlannedCorrespondenceTransitionKind::Merge
                    }) {
                        "merge_sources_still_present"
                    } else {
                        "source_still_present"
                    },
                ),
                _ if complete => (
                    ResolvedCorrespondenceState::Missing,
                    "complete_coverage_no_match",
                ),
                _ => (
                    ResolvedCorrespondenceState::Indeterminate,
                    "insufficient_current_coverage",
                ),
            }
        }
    } else {
        (
            ResolvedCorrespondenceState::Indeterminate,
            "planned_assertion_revision_unavailable",
        )
    };
    let planned_correspondence_witness = compute_planned_correspondence_witness(planned)?;
    Ok(ResolvedCorrespondence {
        schema_version: RESOLVED_CORRESPONDENCE_SCHEMA_VERSION.into(),
        record_type: "resolved_correspondence".into(),
        planned_correspondence_id: planned.planned_correspondence_id.clone(),
        planned_assertion_id: planned.planned_assertion_id.clone(),
        planned_assertion_revision_id: planned.planned_assertion_revision_id.clone(),
        planned_assertion_witness: planned.planned_assertion_witness.clone(),
        planned_correspondence_witness,
        candidates_truncated,
        selection: planned.selection.clone(),
        state,
        reason: elements_schema::V6Identity::new(reason).map_err(|error| error.to_string())?,
        candidates,
        related_candidates,
        transition: planned.transition.clone(),
        snapshot: snapshot.cloned(),
        advisory: planned.advisory.clone(),
    })
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        MappingCardinality, PlannedCorrespondenceLegacySourcePolicy,
        PlannedCorrespondenceSelection, PlannedCorrespondenceTransition, PlannedSourceMatch,
        V6ElementSelector, V6Identity, compute_v6_content_witness,
    };

    const DIGEST_A: &str =
        "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
    const DIGEST_B: &str =
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb";

    fn planned(advisory: &str) -> PlannedCorrespondence {
        PlannedCorrespondence {
            schema_version: "elements.planned-correspondence/1.0".into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:service").unwrap(),
            planned_assertion_id: V6Identity::new("plan:service").unwrap(),
            lifecycle: None,
            planned_assertion_revision_id: None,
            planned_assertion_witness: None,
            applicability: serde_json::from_value(serde_json::json!({"project_id":"project:test"}))
                .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("src/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            selection: None,
            transition: None,
            advisory: Some(advisory.into()),
        }
    }

    fn observation_at(id: &str, path: &str, witness: &str) -> V6Record {
        serde_json::from_value(serde_json::json!({
            "schema_version":"elements.graph/2.0", "record_type":"observed_element",
            "id":id, "revision_id":format!("observed:{id}:1"), "element_kind":"file", "name":"service.py",
            "semantic_locator":{"kind":"file","language":"python","repo_relative_path":path},
            "source_fragments":[], "content_witness":witness,
            "snapshot":{"snapshot_id":"snapshot:test","content_witness":DIGEST_A,"observed_at":"content-addressed","provider_id":"elements.test","input_witnesses":[DIGEST_A]},
            "applicability":{"project_id":"project:test","semantic_plane":"elements.plane/source"},
            "provenance":{"kind":"observed","actor":"elements.test"}, "recorded_at":"content-addressed"
        })).unwrap()
    }

    fn observation(id: &str, witness: &str) -> V6Record {
        observation_at(id, "src/service.py", witness)
    }

    fn continuity_correspondence(planned_witness: &elements_schema::ContentWitness) -> V6Record {
        serde_json::from_value(serde_json::json!({
            "schema_version": "elements.correspondence/2.0",
            "record_type": "correspondence_revision",
            "correspondence_id": "correspondence:service",
            "revision_id": "correspondence-revision:service:2",
            "revision": 2,
            "content_witness": DIGEST_B,
            "planned_assertion_id": "plan:service",
            "planned_assertion_revision_id": "assertion-revision:service:1",
            "planned_assertion_witness": planned_witness,
            "semantic_plane": "elements.plane/source",
            "mechanism": "element_id",
            "mechanism_evidence": "evidence:rename",
            "candidates": [{
                "observed_element_id": "el:new",
                "observed_state_witness": DIGEST_A,
                "disposition": "compatible",
                "confidence": 1.0,
                "rationale": "rationale:continuity"
            }],
            "selected_primary_element_id": "el:new",
            "ambiguous": false,
            "confidence": 1.0,
            "analyzer_versions": ["elements.test:1"],
            "input_witnesses": [DIGEST_A],
            "snapshot": {"snapshot_id":"snapshot:test","content_witness":DIGEST_A,"observed_at":"content-addressed","provider_id":"elements.test","input_witnesses":[DIGEST_A]},
            "applicability": {"project_id":"project:test","semantic_plane":"elements.plane/source"},
            "supersedes": {
                "predecessor_correspondence_id": "correspondence:service",
                "predecessor_revision_id": "correspondence-revision:service:1",
                "predecessor_content_witness": DIGEST_A,
                "predecessor_selected_primary_element_id": "el:old",
                "predecessor_observed_state_witness": DIGEST_A,
                "predecessor_snapshot": {"snapshot_id":"snapshot:old","content_witness":DIGEST_A,"observed_at":"content-addressed","provider_id":"elements.test","input_witnesses":[DIGEST_A]}
            },
            "provenance": {"kind":"observed","actor":"elements.test"},
            "recorded_at": "content-addressed"
        }))
        .unwrap()
    }

    fn complete_coverage() -> V6Record {
        serde_json::from_value(serde_json::json!({
            "schema_version":"elements.observation_coverage/1.0", "record_type":"observation_coverage",
            "coverage_id":"coverage:source:test", "revision_id":"coverage:source:test:1", "revision":1,
            "content_witness":DIGEST_B, "state":"complete",
            "relationship_type_id":"elements.core/source_contains",
            "applicability":{"project_id":"project:test","semantic_plane":"elements.plane/source","scope_path_patterns":["**"]},
            "snapshot":{"snapshot_id":"snapshot:test","content_witness":DIGEST_A,"observed_at":"content-addressed","provider_id":"elements.test","input_witnesses":[DIGEST_A]},
            "provider_id":"elements.test", "analyzer_id":"elements.test", "analyzer_version":"1",
            "relationship_definition_revision_ids":[], "input_witnesses":[DIGEST_A],
            "provenance":{"kind":"observed","actor":"elements.test"}, "recorded_at":"content-addressed"
        })).unwrap()
    }

    fn accepted_assertion() -> V6Record {
        let mut assertion: elements_schema::PlannedArchitectureAssertion =
            serde_json::from_value(serde_json::json!({
                "schema_version":"elements.intent/4.0",
                "record_type":"planned_architecture_assertion",
                "id":"assertion-revision:service:1",
                "assertion_id":"plan:service",
                "revision":1,
                "content_witness":DIGEST_B,
                "recorded_at":"content-addressed",
                "project_id":"project:test",
                "lifecycle":"accepted",
                "applicability":{"project_id":"project:test","semantic_plane":"semantic"},
                "provenance":{"kind":"declared","actor":"user:test"},
                "rationale":"planned service",
                "target":{"kind":"node","name":"service","element_kind":"file","direct_realization":"required"},
                "realization_work_refs":[]
            }))
            .unwrap();
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
        V6Record::PlannedAssertion(assertion)
    }

    #[test]
    fn resolution_is_cardinality_and_coverage_aware() {
        let one = vec![observation("el:file-one", DIGEST_A)];
        assert_eq!(
            resolve_planned_correspondence(&planned("one"), &one)
                .unwrap()
                .state,
            ResolvedCorrespondenceState::Satisfied
        );
        let two = vec![
            observation("el:file-one", DIGEST_A),
            observation("el:file-two", DIGEST_B),
        ];
        assert_eq!(
            resolve_planned_correspondence(&planned("two"), &two)
                .unwrap()
                .state,
            ResolvedCorrespondenceState::Ambiguous
        );
        let mut no_match = vec![observation("el:file-one", DIGEST_A), complete_coverage()];
        if let V6Record::ObservedElement(value) = &mut no_match[0] {
            value.semantic_locator.as_mut().unwrap().repo_relative_path = "src/other.py".into();
        }
        assert_eq!(
            resolve_planned_correspondence(&planned("missing"), &no_match)
                .unwrap()
                .state,
            ResolvedCorrespondenceState::Missing
        );
    }

    #[test]
    fn exact_and_transition_candidates_are_bounded() {
        let mut exact_records = Vec::new();
        for index in 0..=MAX_PLANNED_CORRESPONDENCE_CANDIDATES {
            exact_records.push(observation_at(
                &format!("el:duplicate-{index}"),
                "src/service.py",
                DIGEST_A,
            ));
        }
        let exact =
            resolve_planned_correspondence(&planned("duplicate exact"), &exact_records).unwrap();
        assert_eq!(exact.state, ResolvedCorrespondenceState::Indeterminate);
        assert_eq!(exact.reason.as_str(), "exact_candidate_limit_exceeded");
        assert!(exact.candidates_truncated);
        assert_eq!(
            exact.candidates.len(),
            MAX_PLANNED_CORRESPONDENCE_CANDIDATES
        );

        let mut moved = planned("bounded transition");
        moved.match_expectation.repo_relative_path = V6Identity::new("new/service.py").unwrap();
        moved.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Move,
            group_id: V6Identity::new("transition:bounded").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            additional_sources: Vec::new(),
            expected_output_paths: vec![V6Identity::new("new/service.py").unwrap()],
            legacy_source_policy: None,
            identity_policy: None,
        });
        let mut transition_records = Vec::new();
        for index in 0..=MAX_PLANNED_CORRESPONDENCE_CANDIDATES {
            transition_records.push(observation_at(
                &format!("el:source-{index}"),
                "legacy/service.py",
                DIGEST_A,
            ));
        }
        let transition = resolve_planned_correspondence(&moved, &transition_records).unwrap();
        assert_eq!(transition.state, ResolvedCorrespondenceState::Indeterminate);
        assert_eq!(
            transition.reason.as_str(),
            "transition_candidate_limit_exceeded"
        );
        assert!(transition.candidates_truncated);
        assert_eq!(
            transition.related_candidates.len(),
            MAX_PLANNED_CORRESPONDENCE_CANDIDATES
        );
    }

    #[test]
    fn bounded_coverage_scope_controls_absence_claims() {
        let cases = [
            (vec!["**"], None, ResolvedCorrespondenceState::Missing),
            (
                vec!["tests/**"],
                None,
                ResolvedCorrespondenceState::Indeterminate,
            ),
            (
                vec!["**"],
                Some("generated files excluded"),
                ResolvedCorrespondenceState::Indeterminate,
            ),
        ];
        for (scope_path_patterns, limitations, expected_state) in cases {
            let mut coverage = complete_coverage();
            if let V6Record::ObservationCoverage(value) = &mut coverage {
                value.applicability.scope_path_patterns = scope_path_patterns
                    .into_iter()
                    .map(V6Identity::new)
                    .collect::<Result<_, _>>()
                    .unwrap();
                value.limitations = limitations.map(str::to_owned);
            }
            let resolved = resolve_planned_correspondence(
                &planned("bounded coverage"),
                &[
                    observation_at("el:other", "src/other.py", DIGEST_A),
                    coverage,
                ],
            )
            .unwrap();
            assert_eq!(resolved.state, expected_state);
        }

        let mut observed = observation_at("el:other", "src/other.py", DIGEST_A);
        if let V6Record::ObservedElement(value) = &mut observed {
            value.applicability.scope_element_ids = vec![V6Identity::new("el:root").unwrap()];
        }
        let mut scoped = complete_coverage();
        if let V6Record::ObservationCoverage(value) = &mut scoped {
            value.applicability.scope_path_patterns.clear();
            value.applicability.scope_element_ids = vec![V6Identity::new("el:other").unwrap()];
        }
        let unrelated = resolve_planned_correspondence(
            &planned("unrelated root"),
            &[observed.clone(), scoped.clone()],
        )
        .unwrap();
        assert_eq!(unrelated.state, ResolvedCorrespondenceState::Indeterminate);

        if let V6Record::ObservationCoverage(value) = &mut scoped {
            value.applicability.scope_element_ids = vec![V6Identity::new("el:root").unwrap()];
        }
        let matching =
            resolve_planned_correspondence(&planned("matching root"), &[observed, scoped.clone()])
                .unwrap();
        assert_eq!(matching.state, ResolvedCorrespondenceState::Indeterminate);

        let mut explicitly_scoped = planned("explicit root");
        explicitly_scoped.applicability.scope_element_ids =
            vec![V6Identity::new("el:root").unwrap()];
        let explicitly_proven = resolve_planned_correspondence(
            &explicitly_scoped,
            &[
                observation_at("el:other", "src/other.py", DIGEST_A),
                scoped.clone(),
            ],
        )
        .unwrap();
        assert_eq!(
            explicitly_proven.state,
            ResolvedCorrespondenceState::Missing
        );

        let mut package_observed =
            observation_at("el:package-a-file", "package-a/existing.py", DIGEST_A);
        if let V6Record::ObservedElement(value) = &mut package_observed {
            value.applicability.scope_element_ids = vec![V6Identity::new("el:package-a").unwrap()];
        }
        let mut package_coverage = complete_coverage();
        if let V6Record::ObservationCoverage(value) = &mut package_coverage {
            value.applicability.scope_path_patterns.clear();
            value.applicability.scope_element_ids = vec![V6Identity::new("el:package-a").unwrap()];
        }
        let mut package_b_target = planned("package b missing");
        package_b_target.match_expectation.repo_relative_path =
            V6Identity::new("package-b/missing.py").unwrap();
        let package_b_is_not_covered = resolve_planned_correspondence(
            &package_b_target,
            &[package_observed, package_coverage],
        )
        .unwrap();
        assert_eq!(
            package_b_is_not_covered.state,
            ResolvedCorrespondenceState::Indeterminate
        );
    }

    #[test]
    fn selector_cardinality_is_bounded_and_coverage_honest() {
        let mut selected = planned("all Python files under src");
        selected.selection = Some(PlannedCorrespondenceSelection {
            selector: V6ElementSelector {
                element_kinds: vec![V6Identity::new("file").unwrap()],
                semantic_locators: Vec::new(),
                path_patterns: vec![V6Identity::new("src/*.py").unwrap()],
                tags: Vec::new(),
            },
            cardinality: MappingCardinality::OneOrMore,
        });
        let resolved = resolve_planned_correspondence(
            &selected,
            &[
                observation_at("el:one", "src/one.py", DIGEST_A),
                observation_at("el:two", "src/two.py", DIGEST_B),
                complete_coverage(),
            ],
        )
        .unwrap();
        assert_eq!(resolved.state, ResolvedCorrespondenceState::Satisfied);
        assert_eq!(resolved.reason.as_str(), "selector_cardinality_satisfied");
        assert_eq!(resolved.candidates.len(), 2);
        assert_eq!(resolved.selection, selected.selection);

        selected.selection.as_mut().unwrap().cardinality = MappingCardinality::ZeroOrOne;
        let ambiguous = resolve_planned_correspondence(
            &selected,
            &[
                observation_at("el:one", "src/one.py", DIGEST_A),
                observation_at("el:two", "src/two.py", DIGEST_B),
            ],
        )
        .unwrap();
        assert_eq!(ambiguous.state, ResolvedCorrespondenceState::Ambiguous);
        assert_eq!(ambiguous.reason.as_str(), "selector_cardinality_exceeded");

        selected.selection.as_mut().unwrap().cardinality = MappingCardinality::OneOrMore;
        let absent = resolve_planned_correspondence(
            &selected,
            &[
                observation_at("el:other", "docs/readme.md", DIGEST_A),
                complete_coverage(),
            ],
        )
        .unwrap();
        assert_eq!(absent.state, ResolvedCorrespondenceState::Missing);
        assert_eq!(
            absent.reason.as_str(),
            "complete_coverage_no_selector_match"
        );

        selected.selection.as_mut().unwrap().cardinality = MappingCardinality::Any;
        let legacy_any_absent = resolve_planned_correspondence(
            &selected,
            &[
                observation_at("el:other", "docs/readme.md", DIGEST_A),
                complete_coverage(),
            ],
        )
        .unwrap();
        assert_eq!(
            legacy_any_absent.state,
            ResolvedCorrespondenceState::Missing
        );
        assert_eq!(
            legacy_any_absent.reason.as_str(),
            "complete_coverage_no_selector_match"
        );

        selected.selection.as_mut().unwrap().cardinality = MappingCardinality::ZeroOrOne;
        let optional_absent = resolve_planned_correspondence(
            &selected,
            &[
                observation_at("el:other", "docs/readme.md", DIGEST_A),
                complete_coverage(),
            ],
        )
        .unwrap();
        assert_eq!(
            optional_absent.state,
            ResolvedCorrespondenceState::Satisfied
        );
        assert_eq!(
            optional_absent.reason.as_str(),
            "selector_zero_or_one_absent"
        );
        let optional_unknown = resolve_planned_correspondence(
            &selected,
            &[observation_at("el:other", "docs/readme.md", DIGEST_A)],
        )
        .unwrap();
        assert_eq!(
            optional_unknown.state,
            ResolvedCorrespondenceState::Indeterminate
        );

        selected.selection.as_mut().unwrap().cardinality = MappingCardinality::OneOrMore;
        let mut many = Vec::new();
        for index in 0..=MAX_PLANNED_CORRESPONDENCE_CANDIDATES {
            many.push(observation_at(
                &format!("el:{index}"),
                &format!("src/{index}.py"),
                if index % 2 == 0 { DIGEST_A } else { DIGEST_B },
            ));
        }
        let bounded = resolve_planned_correspondence(&selected, &many).unwrap();
        assert_eq!(bounded.state, ResolvedCorrespondenceState::Satisfied);
        assert_eq!(
            bounded.reason.as_str(),
            "selector_cardinality_satisfied_candidates_truncated"
        );
        assert!(bounded.candidates_truncated);
        assert_eq!(
            bounded.candidates.len(),
            MAX_PLANNED_CORRESPONDENCE_CANDIDATES
        );

        selected.selection.as_mut().unwrap().cardinality = MappingCardinality::One;
        let exact_bounded = resolve_planned_correspondence(&selected, &many).unwrap();
        assert_eq!(
            exact_bounded.state,
            ResolvedCorrespondenceState::Indeterminate
        );
        assert_eq!(
            exact_bounded.reason.as_str(),
            "selector_candidate_limit_exceeded"
        );
    }

    #[test]
    fn advisory_changes_no_normative_resolution_fields() {
        let records = vec![observation("el:file-one", DIGEST_A)];
        let left = resolve_planned_correspondence(&planned("Move src/old.py."), &records).unwrap();
        let right =
            resolve_planned_correspondence(&planned("Inspect history first."), &records).unwrap();
        assert_eq!(left.state, right.state);
        assert_eq!(left.reason, right.reason);
        assert_eq!(left.candidates, right.candidates);
        assert_ne!(
            left.planned_correspondence_witness,
            right.planned_correspondence_witness
        );
        assert_ne!(left.advisory, right.advisory);
    }

    #[test]
    fn exact_assertion_anchor_is_required_when_declared() {
        let assertion = accepted_assertion();
        let (revision_id, witness) = match &assertion {
            V6Record::PlannedAssertion(value) => (value.id.clone(), value.content_witness.clone()),
            _ => unreachable!(),
        };
        let mut anchored = planned("anchored");
        anchored.planned_assertion_revision_id = Some(revision_id);
        anchored.planned_assertion_witness = Some(witness);
        let records = vec![assertion.clone(), observation("el:file-one", DIGEST_A)];
        let resolved = resolve_planned_correspondence(&anchored, &records).unwrap();
        assert_eq!(resolved.state, ResolvedCorrespondenceState::Satisfied);
        assert_eq!(resolved.candidates.len(), 1);

        let mut stale = anchored;
        stale.planned_assertion_witness = Some(
            elements_schema::ContentWitness::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
        );
        let stale = resolve_planned_correspondence(&stale, &records).unwrap();
        assert_eq!(stale.state, ResolvedCorrespondenceState::Indeterminate);
        assert_eq!(
            stale.reason.as_str(),
            "planned_assertion_revision_unavailable"
        );
        assert!(stale.candidates.is_empty());
    }

    #[test]
    fn merge_and_legacy_source_policy_are_typed() {
        let mut merge = planned("merge");
        merge.match_expectation.repo_relative_path = V6Identity::new("new/service.py").unwrap();
        merge.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Merge,
            group_id: V6Identity::new("transition:merge").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/api.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            additional_sources: vec![PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/db.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            }],
            expected_output_paths: vec![V6Identity::new("new/service.py").unwrap()],
            legacy_source_policy: None,
            identity_policy: None,
        });
        let coverage = complete_coverage();
        let partial = resolve_planned_correspondence(
            &merge,
            &[
                observation_at("el:api", "legacy/api.py", DIGEST_A),
                coverage.clone(),
            ],
        )
        .unwrap();
        assert_eq!(
            partial.state,
            ResolvedCorrespondenceState::PartiallyRealized
        );
        assert_eq!(partial.reason.as_str(), "partially_realized_merge");

        let all_sources = resolve_planned_correspondence(
            &merge,
            &[
                observation_at("el:api", "legacy/api.py", DIGEST_A),
                observation_at("el:db", "legacy/db.py", DIGEST_B),
                coverage.clone(),
            ],
        )
        .unwrap();
        assert_eq!(all_sources.state, ResolvedCorrespondenceState::Misplaced);
        assert_eq!(all_sources.reason.as_str(), "merge_sources_still_present");

        let target = observation_at("el:service", "new/service.py", DIGEST_A);
        let mut coexist = merge.clone();
        coexist.transition.as_mut().unwrap().legacy_source_policy =
            Some(PlannedCorrespondenceLegacySourcePolicy::MayCoexist);
        let allowed = resolve_planned_correspondence(
            &coexist,
            &[
                target,
                observation_at("el:api", "legacy/api.py", DIGEST_A),
                coverage,
            ],
        )
        .unwrap();
        assert_eq!(allowed.state, ResolvedCorrespondenceState::Satisfied);
        assert_eq!(allowed.reason.as_str(), "exact_match_legacy_source_allowed");
    }

    #[test]
    fn identity_preservation_requires_witnessed_correspondence_supersession() {
        let mut moved = planned("identity");
        moved.match_expectation.repo_relative_path = V6Identity::new("new/service.py").unwrap();
        moved.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Move,
            group_id: V6Identity::new("transition:identity").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            additional_sources: Vec::new(),
            expected_output_paths: vec![V6Identity::new("new/service.py").unwrap()],
            legacy_source_policy: Some(PlannedCorrespondenceLegacySourcePolicy::MayCoexist),
            identity_policy: Some(PlannedCorrespondenceIdentityPolicy::Preserve),
        });
        let assertion = accepted_assertion();
        let (assertion_revision_id, assertion_witness) = match &assertion {
            V6Record::PlannedAssertion(value) => (value.id.clone(), value.content_witness.clone()),
            _ => unreachable!(),
        };
        moved.planned_assertion_revision_id = Some(assertion_revision_id);
        moved.planned_assertion_witness = Some(assertion_witness);
        let planned_witness = moved.planned_assertion_witness.clone().unwrap();
        let target = observation_at("el:new", "new/service.py", DIGEST_A);
        let old = observation_at("el:old", "legacy/service.py", DIGEST_A);
        let unproven =
            resolve_planned_correspondence(&moved, &[assertion.clone(), target.clone()]).unwrap();
        assert_eq!(unproven.state, ResolvedCorrespondenceState::Indeterminate);
        assert_eq!(unproven.reason.as_str(), "identity_continuity_unproven");

        let proven = resolve_planned_correspondence(
            &moved,
            &[
                assertion,
                target,
                old,
                continuity_correspondence(&planned_witness),
            ],
        )
        .unwrap();
        assert_eq!(proven.state, ResolvedCorrespondenceState::Satisfied);
        assert_eq!(proven.reason.as_str(), "exact_match_legacy_source_allowed");
    }

    #[test]
    fn inactive_lifecycle_is_explicit_and_skips_observation_evaluation() {
        let mut deferred = planned("deferred");
        deferred.lifecycle = Some(elements_schema::PlannedCorrespondenceLifecycle::Deferred);
        let resolved = resolve_planned_correspondence(&deferred, &[]).unwrap();
        assert_eq!(resolved.state, ResolvedCorrespondenceState::Deferred);
        assert_eq!(resolved.reason.as_str(), "correspondence_deferred");
        assert!(resolved.candidates.is_empty());

        deferred.lifecycle = Some(elements_schema::PlannedCorrespondenceLifecycle::Withdrawn);
        let resolved = resolve_planned_correspondence(&deferred, &[]).unwrap();
        assert_eq!(resolved.state, ResolvedCorrespondenceState::Withdrawn);
        assert_eq!(resolved.reason.as_str(), "correspondence_withdrawn");
    }
}
