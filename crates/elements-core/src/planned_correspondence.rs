//! Read-only resolution of Specification 7 planned correspondence.

use elements_schema::{
    AssertionLifecycle, CoverageState, ObservedElementRecord, PlannedCorrespondence,
    PlannedCorrespondenceTransitionKind, PlannedSourceMatch, ProjectId,
    RESOLVED_CORRESPONDENCE_SCHEMA_VERSION, ResolvedCorrespondence,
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
) -> Vec<ResolvedCorrespondenceCandidate> {
    observed
        .iter()
        .filter(|value| matches_path(value, expectation, path))
        .map(|value| ResolvedCorrespondenceCandidate {
            observed_element_id: value.id.clone(),
            observed_revision_id: value.revision_id.clone(),
            observed_state_witness: value.content_witness.clone(),
            observed_repo_relative_path: value
                .semantic_locator
                .as_ref()
                .and_then(|locator| V6Identity::new(locator.repo_relative_path.clone()).ok()),
        })
        .collect()
}

fn transition_evidence(
    observed: &[&ObservedElementRecord],
    planned: &PlannedCorrespondence,
) -> (Vec<ResolvedCorrespondenceCandidate>, bool, bool) {
    let Some(transition) = &planned.transition else {
        return (Vec::new(), false, false);
    };
    let mut related_candidates = candidates_for_path(
        observed,
        &transition.source,
        transition.source.repo_relative_path.as_str(),
    );
    for path in &transition.expected_output_paths {
        if path != &planned.match_expectation.repo_relative_path {
            related_candidates.extend(candidates_for_path(
                observed,
                &planned.match_expectation,
                path.as_str(),
            ));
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
    let source_present = related_candidates.iter().any(|candidate| {
        candidate.observed_repo_relative_path.as_ref()
            == Some(&transition.source.repo_relative_path)
    });
    let realized_split_output =
        matches!(transition.kind, PlannedCorrespondenceTransitionKind::Split)
            && related_candidates.iter().any(|candidate| {
                transition
                    .expected_output_paths
                    .iter()
                    .any(|path| Some(path) == candidate.observed_repo_relative_path.as_ref())
            });
    (related_candidates, source_present, realized_split_output)
}

fn has_complete_source_coverage(
    records: &[V6Record],
    current: &SnapshotWitness,
    project_id: &ProjectId,
) -> bool {
    records.iter().any(|record| match record {
        V6Record::ObservationCoverage(coverage) => {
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

fn resolve_planned_correspondence_with_snapshot(
    planned: &PlannedCorrespondence,
    records: &[V6Record],
    snapshot: Option<&SnapshotWitness>,
) -> Result<ResolvedCorrespondence, String> {
    planned.validate()?;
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
    let candidates = if assertion_anchor_available {
        candidates_for_path(
            &observed,
            &planned.match_expectation,
            planned.match_expectation.repo_relative_path.as_str(),
        )
    } else {
        Vec::new()
    };
    let (related_candidates, source_present, realized_split_output) = if assertion_anchor_available
    {
        transition_evidence(&observed, planned)
    } else {
        (Vec::new(), false, false)
    };
    let complete = snapshot.is_some_and(|current| {
        has_complete_source_coverage(records, current, &planned.applicability.project_id)
    });
    let (state, reason) = if assertion_anchor_available {
        match candidates.len() {
            1 => (ResolvedCorrespondenceState::Satisfied, "exact_match"),
            count if count > 1 => (
                ResolvedCorrespondenceState::Ambiguous,
                "multiple_exact_matches",
            ),
            _ if complete && realized_split_output => (
                ResolvedCorrespondenceState::PartiallyRealized,
                "partially_realized_split",
            ),
            _ if complete && source_present => (
                ResolvedCorrespondenceState::Misplaced,
                "source_still_present",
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
    use elements_schema::{PlannedSourceMatch, V6Identity, compute_v6_content_witness};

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
            planned_assertion_revision_id: None,
            planned_assertion_witness: None,
            applicability: serde_json::from_value(serde_json::json!({"project_id":"project:test"}))
                .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("src/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            transition: None,
            advisory: Some(advisory.into()),
        }
    }

    fn observation(id: &str, witness: &str) -> V6Record {
        serde_json::from_value(serde_json::json!({
            "schema_version":"elements.graph/2.0", "record_type":"observed_element",
            "id":id, "revision_id":format!("observed:{id}:1"), "element_kind":"file", "name":"service.py",
            "semantic_locator":{"kind":"file","language":"python","repo_relative_path":"src/service.py"},
            "source_fragments":[], "content_witness":witness,
            "snapshot":{"snapshot_id":"snapshot:test","content_witness":DIGEST_A,"observed_at":"content-addressed","provider_id":"elements.test","input_witnesses":[DIGEST_A]},
            "applicability":{"project_id":"project:test","semantic_plane":"elements.plane/source"},
            "provenance":{"kind":"observed","actor":"elements.test"}, "recorded_at":"content-addressed"
        })).unwrap()
    }

    fn complete_coverage() -> V6Record {
        serde_json::from_value(serde_json::json!({
            "schema_version":"elements.observation_coverage/1.0", "record_type":"observation_coverage",
            "coverage_id":"coverage:source:test", "revision_id":"coverage:source:test:1", "revision":1,
            "content_witness":DIGEST_B, "state":"complete",
            "relationship_type_id":"elements.core/source_contains",
            "applicability":{"project_id":"project:test","semantic_plane":"elements.plane/source"},
            "snapshot":{"snapshot_id":"snapshot:test","content_witness":DIGEST_A,"observed_at":"content-addressed","provider_id":"elements.test","input_witnesses":[DIGEST_A]},
            "provider_id":"elements.test", "analyzer_id":"elements.test", "analyzer_version":"1",
            "relationship_definition_revision_ids":[], "input_witnesses":[DIGEST_A],
            "provenance":{"kind":"observed","actor":"elements.test"}, "recorded_at":"content-addressed"
        })).unwrap()
    }

    fn accepted_assertion() -> V6Record {
        let mut assertion: elements_schema::PlannedArchitectureAssertion =
            serde_json::from_value(serde_json::json!({
                "schema_version":"elements.architecture/1.0",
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
}
