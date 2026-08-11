//! Pure deterministic evaluation of accepted intent against broad scaffold
//! coverage evidence.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    AcceptedIntentCoverage, INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS,
    INTENT_SCAFFOLD_COVERAGE_SCHEMA_VERSION, IntentScaffoldApplicability,
    IntentScaffoldCorrespondenceEvidence, IntentScaffoldCoverageFinding,
    IntentScaffoldCoverageInput, IntentScaffoldCoverageReason, IntentScaffoldCoverageReport,
    IntentScaffoldCoverageStatus, IntentScaffoldEvidenceConfidence, IntentScaffoldEvidenceState,
    IntentScaffoldExpectation, IntentScaffoldNextAction, IntentScaffoldObservationState,
    ScaffoldCoverageUnit, V6Identity,
};

#[derive(Clone, Debug)]
struct FindingDraft {
    finding: IntentScaffoldCoverageFinding,
}

/// Evaluate one already-selected set of accepted intent and scaffold evidence.
///
/// This function is intentionally policy-free.  In particular, it does not
/// assign a hard gate, exit status, or reconciliation state.  Inputs are
/// copied into a canonical bounded report, and all output ordering is
/// independent of provider iteration order.
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn evaluate_intent_scaffold_coverage(
    input: &IntentScaffoldCoverageInput,
) -> IntentScaffoldCoverageReport {
    let exclusions = input
        .exclusions
        .iter()
        .map(|exclusion| exclusion.unit_id.as_str())
        .collect::<BTreeSet<_>>();
    let units = input
        .scaffold_units
        .iter()
        .filter(|unit| !exclusions.contains(unit.unit_id.as_str()))
        .map(|unit| (unit.unit_id.as_str(), unit))
        .collect::<BTreeMap<_, _>>();
    let accepted_by_revision = input
        .accepted_intents
        .iter()
        .map(|intent| (intent.intent_revision_id.as_str(), intent))
        .collect::<BTreeMap<_, _>>();
    let applicable_realizable = input
        .accepted_intents
        .iter()
        .filter(|intent| {
            intent.applicability == IntentScaffoldApplicability::Applicable
                && is_realizable(intent.expectation)
        })
        .collect::<Vec<_>>();

    let correspondence_index = index_correspondences(&input.correspondences);
    let observation_complete =
        input.observation_coverage.state == IntentScaffoldObservationState::Complete;
    let mut drafts = Vec::new();
    let mut covered_intents = BTreeSet::new();
    let mut covered_units = BTreeSet::new();
    let mut intent_gap_count = 0_u32;
    let mut scaffold_gap_count = 0_u32;
    let mut indeterminate_count = 0_u32;

    for intent in &applicable_realizable {
        let evidence = correspondence_index.get(intent.intent_revision_id.as_str());
        let current_units = current_unit_ids(evidence, &units);
        let uncertain = evidence_uncertainty(evidence);
        if !current_units.is_empty() {
            covered_intents.insert(intent.intent_revision_id.as_str().to_owned());
            covered_units.extend(current_units.iter().cloned());
        } else if let Some(reason) = uncertain {
            indeterminate_count += 1;
            drafts.push(FindingDraft {
                finding: finding_for_intent(reason, intent, evidence, &input.observation_coverage),
            });
        } else if observation_complete {
            intent_gap_count += 1;
            drafts.push(FindingDraft {
                finding: finding_for_intent(
                    IntentScaffoldCoverageReason::IntentLacksScaffoldCorrespondence,
                    intent,
                    evidence,
                    &input.observation_coverage,
                ),
            });
        } else {
            indeterminate_count += 1;
            drafts.push(FindingDraft {
                finding: finding_for_intent(
                    IntentScaffoldCoverageReason::ScaffoldObservationIncomplete,
                    intent,
                    evidence,
                    &input.observation_coverage,
                ),
            });
        }
    }

    // A current mapping can only cover a selected accepted intent.  This
    // prevents stale, abstract, or orphaned correspondence from making a
    // scaffold unit appear intentionally covered.
    covered_units.retain(|unit_id| {
        input.correspondences.iter().any(|evidence| {
            evidence.state == IntentScaffoldEvidenceState::Current
                && evidence
                    .scaffold_unit_ids
                    .iter()
                    .any(|id| id.as_str() == unit_id)
                && accepted_by_revision
                    .get(evidence.intent_revision_id.as_str())
                    .is_some_and(|intent| {
                        intent.applicability == IntentScaffoldApplicability::Applicable
                            && is_realizable(intent.expectation)
                    })
        })
    });

    if observation_complete {
        for unit in units.values() {
            if !covered_units.contains(unit.unit_id.as_str()) {
                scaffold_gap_count += 1;
                drafts.push(FindingDraft {
                    finding: finding_for_unit(
                        IntentScaffoldCoverageReason::ScaffoldUnitLacksIntentCoverage,
                        unit,
                        &input.observation_coverage,
                    ),
                });
            }
        }
    } else {
        indeterminate_count += 1;
        drafts.push(FindingDraft {
            finding: finding_for_observation(&input.observation_coverage),
        });
    }

    drafts.sort_by(|left, right| finding_key(&left.finding).cmp(&finding_key(&right.finding)));
    let requested_limit = input
        .max_findings
        .min(INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS);
    let limit = usize::try_from(requested_limit).unwrap_or(usize::MAX);
    let omitted_finding_count = bounded_count(drafts.len().saturating_sub(limit));
    let findings = drafts
        .into_iter()
        .take(limit)
        .map(|draft| draft.finding)
        .collect::<Vec<_>>();

    let status = if indeterminate_count > 0 {
        IntentScaffoldCoverageStatus::Indeterminate
    } else {
        match (intent_gap_count > 0, scaffold_gap_count > 0) {
            (false, false) => IntentScaffoldCoverageStatus::Covered,
            (true, false) => IntentScaffoldCoverageStatus::IntentNeedsAttention,
            (false, true) => IntentScaffoldCoverageStatus::ScaffoldNeedsAttention,
            (true, true) => IntentScaffoldCoverageStatus::BothNeedAttention,
        }
    };

    let evidence_confidence = match input.observation_coverage.state {
        IntentScaffoldObservationState::Complete => IntentScaffoldEvidenceConfidence::High,
        IntentScaffoldObservationState::Partial | IntentScaffoldObservationState::Stale => {
            IntentScaffoldEvidenceConfidence::Low
        }
        IntentScaffoldObservationState::Indeterminate
        | IntentScaffoldObservationState::Conflicting
        | IntentScaffoldObservationState::NotObserved => IntentScaffoldEvidenceConfidence::Unknown,
    };

    IntentScaffoldCoverageReport {
        schema_version: INTENT_SCAFFOLD_COVERAGE_SCHEMA_VERSION.into(),
        record_type: "intent_scaffold_coverage".into(),
        status,
        evidence_confidence,
        next_action: next_action(status),
        accepted_intent_count: bounded_count(input.accepted_intents.len()),
        realizable_intent_count: bounded_count(applicable_realizable.len()),
        covered_intent_count: bounded_count(covered_intents.len()),
        scaffold_unit_count: bounded_count(units.len()),
        covered_scaffold_unit_count: bounded_count(covered_units.len()),
        intent_gap_count,
        scaffold_gap_count,
        indeterminate_count,
        findings,
        omitted_finding_count,
        observation_state: input.observation_coverage.state,
        coverage_revision_ids: sorted_identities(&input.observation_coverage.coverage_revision_ids),
        snapshot: input.observation_coverage.snapshot.clone(),
        containment_shape: None,
    }
}

fn is_realizable(expectation: IntentScaffoldExpectation) -> bool {
    matches!(
        expectation,
        IntentScaffoldExpectation::Direct | IntentScaffoldExpectation::Aggregate
    )
}

fn index_correspondences(
    correspondences: &[IntentScaffoldCorrespondenceEvidence],
) -> BTreeMap<&str, Vec<&IntentScaffoldCorrespondenceEvidence>> {
    let mut index = BTreeMap::new();
    for correspondence in correspondences {
        index
            .entry(correspondence.intent_revision_id.as_str())
            .or_insert_with(Vec::new)
            .push(correspondence);
    }
    for values in index.values_mut() {
        values.sort_by_key(|value| value.correspondence_revision_id.as_str());
    }
    index
}

fn current_unit_ids(
    evidence: Option<&Vec<&IntentScaffoldCorrespondenceEvidence>>,
    units: &BTreeMap<&str, &ScaffoldCoverageUnit>,
) -> BTreeSet<String> {
    evidence
        .into_iter()
        .flatten()
        .filter(|value| value.state == IntentScaffoldEvidenceState::Current)
        .flat_map(|value| value.scaffold_unit_ids.iter())
        .filter(|unit_id| units.contains_key(unit_id.as_str()))
        .map(|unit_id| unit_id.as_str().to_owned())
        .collect()
}

fn evidence_uncertainty(
    evidence: Option<&Vec<&IntentScaffoldCorrespondenceEvidence>>,
) -> Option<IntentScaffoldCoverageReason> {
    let values = evidence.into_iter().flatten().collect::<Vec<_>>();
    if values
        .iter()
        .any(|value| value.state == IntentScaffoldEvidenceState::Stale)
    {
        Some(IntentScaffoldCoverageReason::IntentCorrespondenceStale)
    } else if values.iter().any(|value| {
        matches!(
            value.state,
            IntentScaffoldEvidenceState::Partial
                | IntentScaffoldEvidenceState::Indeterminate
                | IntentScaffoldEvidenceState::Conflicting
        )
    }) {
        Some(IntentScaffoldCoverageReason::IntentCorrespondenceIndeterminate)
    } else {
        None
    }
}

fn finding_for_intent(
    reason: IntentScaffoldCoverageReason,
    intent: &AcceptedIntentCoverage,
    evidence: Option<&Vec<&IntentScaffoldCorrespondenceEvidence>>,
    observation: &elements_schema::IntentScaffoldObservationCoverage,
) -> IntentScaffoldCoverageFinding {
    let values = evidence.into_iter().flatten().collect::<Vec<_>>();
    IntentScaffoldCoverageFinding {
        reason,
        intent_id: Some(intent.intent_id.clone()),
        intent_revision_id: Some(intent.intent_revision_id.clone()),
        scaffold_unit_id: None,
        correspondence_revision_ids: values
            .iter()
            .map(|value| value.correspondence_revision_id.clone())
            .collect(),
        observed_revision_ids: values
            .iter()
            .flat_map(|value| value.observed_revision_ids.iter().cloned())
            .chain(observation.coverage_revision_ids.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        evidence_witnesses: values
            .iter()
            .flat_map(|value| value.evidence_witnesses.iter().cloned())
            .chain(observation.evidence_witnesses.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

fn finding_for_unit(
    reason: IntentScaffoldCoverageReason,
    unit: &ScaffoldCoverageUnit,
    observation: &elements_schema::IntentScaffoldObservationCoverage,
) -> IntentScaffoldCoverageFinding {
    IntentScaffoldCoverageFinding {
        reason,
        intent_id: None,
        intent_revision_id: None,
        scaffold_unit_id: Some(unit.unit_id.clone()),
        correspondence_revision_ids: Vec::new(),
        observed_revision_ids: unit
            .observed_revision_ids
            .iter()
            .cloned()
            .chain(observation.coverage_revision_ids.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
        evidence_witnesses: unit
            .observed_content_witnesses
            .iter()
            .cloned()
            .chain(observation.evidence_witnesses.iter().cloned())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect(),
    }
}

fn finding_for_observation(
    observation: &elements_schema::IntentScaffoldObservationCoverage,
) -> IntentScaffoldCoverageFinding {
    IntentScaffoldCoverageFinding {
        reason: IntentScaffoldCoverageReason::ScaffoldObservationIncomplete,
        intent_id: None,
        intent_revision_id: None,
        scaffold_unit_id: None,
        correspondence_revision_ids: Vec::new(),
        observed_revision_ids: observation.coverage_revision_ids.clone(),
        evidence_witnesses: observation.evidence_witnesses.clone(),
    }
}

fn finding_key(
    finding: &IntentScaffoldCoverageFinding,
) -> (IntentScaffoldCoverageReason, &str, &str) {
    (
        finding.reason,
        finding
            .intent_revision_id
            .as_ref()
            .map_or("", V6Identity::as_str),
        finding
            .scaffold_unit_id
            .as_ref()
            .map_or("", V6Identity::as_str),
    )
}

fn sorted_identities(values: &[V6Identity]) -> Vec<V6Identity> {
    values
        .iter()
        .cloned()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn bounded_count(value: usize) -> u32 {
    u32::try_from(value).unwrap_or(u32::MAX)
}

const fn next_action(status: IntentScaffoldCoverageStatus) -> IntentScaffoldNextAction {
    match status {
        IntentScaffoldCoverageStatus::Covered => IntentScaffoldNextAction::None,
        IntentScaffoldCoverageStatus::IntentNeedsAttention => {
            IntentScaffoldNextAction::InspectIntent
        }
        IntentScaffoldCoverageStatus::ScaffoldNeedsAttention => {
            IntentScaffoldNextAction::InspectScaffold
        }
        IntentScaffoldCoverageStatus::BothNeedAttention => IntentScaffoldNextAction::InspectBoth,
        IntentScaffoldCoverageStatus::Indeterminate => IntentScaffoldNextAction::RefreshEvidence,
    }
}

#[cfg(test)]
mod tests {
    use elements_schema::{
        ContentWitness, IntentScaffoldObservationCoverage, IntentScaffoldObservationState,
        ProjectId,
    };

    use super::*;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(byte: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", byte.to_string().repeat(64))).unwrap()
    }

    fn input(
        intents: Vec<AcceptedIntentCoverage>,
        correspondences: Vec<IntentScaffoldCorrespondenceEvidence>,
        units: Vec<ScaffoldCoverageUnit>,
        state: IntentScaffoldObservationState,
    ) -> IntentScaffoldCoverageInput {
        IntentScaffoldCoverageInput {
            accepted_intents: intents,
            correspondences,
            scaffold_units: units,
            exclusions: Vec::new(),
            observation_coverage: IntentScaffoldObservationCoverage {
                state,
                coverage_revision_ids: vec![id("coverage:1")],
                snapshot: None,
                evidence_witnesses: vec![witness('a')],
                limitations: None,
            },
            max_findings: 128,
        }
    }

    fn intent(name: &str, expectation: IntentScaffoldExpectation) -> AcceptedIntentCoverage {
        AcceptedIntentCoverage {
            intent_id: id(format!("intent:{name}").as_str()),
            intent_revision_id: id(format!("intent-revision:{name}").as_str()),
            intent_content_witness: witness('b'),
            expectation,
            applicability: IntentScaffoldApplicability::Applicable,
            rationale: id("rationale:reviewed"),
        }
    }

    fn unit(name: &str) -> ScaffoldCoverageUnit {
        ScaffoldCoverageUnit {
            unit_id: id(format!("unit:{name}").as_str()),
            kind: id("package"),
            path: id(format!("crates/{name}").as_str()),
            observed_revision_ids: vec![id(format!("observed:{name}").as_str())],
            observed_content_witnesses: vec![witness('c')],
        }
    }

    fn correspondence(intent: &str, units: &[&str]) -> IntentScaffoldCorrespondenceEvidence {
        IntentScaffoldCorrespondenceEvidence {
            correspondence_revision_id: id(format!("correspondence:{intent}").as_str()),
            intent_revision_id: id(format!("intent-revision:{intent}").as_str()),
            state: IntentScaffoldEvidenceState::Current,
            scaffold_unit_ids: units
                .iter()
                .map(|name| id(format!("unit:{name}").as_str()))
                .collect(),
            observed_revision_ids: vec![id(format!("observed:{intent}").as_str())],
            evidence_witnesses: vec![witness('d')],
        }
    }

    #[test]
    fn all_attention_statuses_are_distinct_and_deterministic() {
        let covered = evaluate_intent_scaffold_coverage(&input(
            vec![intent("one", IntentScaffoldExpectation::Direct)],
            vec![correspondence("one", &["one"])],
            vec![unit("one")],
            IntentScaffoldObservationState::Complete,
        ));
        assert_eq!(covered.status, IntentScaffoldCoverageStatus::Covered);

        let intent_gap = evaluate_intent_scaffold_coverage(&input(
            vec![intent("one", IntentScaffoldExpectation::Direct)],
            Vec::new(),
            Vec::new(),
            IntentScaffoldObservationState::Complete,
        ));
        assert_eq!(
            intent_gap.status,
            IntentScaffoldCoverageStatus::IntentNeedsAttention
        );

        let scaffold_gap = evaluate_intent_scaffold_coverage(&input(
            Vec::new(),
            Vec::new(),
            vec![unit("one")],
            IntentScaffoldObservationState::Complete,
        ));
        assert_eq!(
            scaffold_gap.status,
            IntentScaffoldCoverageStatus::ScaffoldNeedsAttention
        );

        let both = evaluate_intent_scaffold_coverage(&input(
            vec![intent("one", IntentScaffoldExpectation::Direct)],
            Vec::new(),
            vec![unit("one")],
            IntentScaffoldObservationState::Complete,
        ));
        assert_eq!(both.status, IntentScaffoldCoverageStatus::BothNeedAttention);
        assert_eq!(both.next_action, IntentScaffoldNextAction::InspectBoth);
    }

    #[test]
    fn abstract_and_excluded_expectations_do_not_create_false_gaps() {
        let mut values = input(
            vec![
                intent("abstract", IntentScaffoldExpectation::Abstract),
                intent("excluded", IntentScaffoldExpectation::Excluded),
            ],
            Vec::new(),
            vec![unit("unrelated")],
            IntentScaffoldObservationState::Complete,
        );
        values
            .exclusions
            .push(elements_schema::ScaffoldCoverageExclusion {
                unit_id: id("unit:unrelated"),
                rationale: id("rationale:vendor"),
            });
        let report = evaluate_intent_scaffold_coverage(&values);
        assert_eq!(report.status, IntentScaffoldCoverageStatus::Covered);
        assert_eq!(report.realizable_intent_count, 0);
    }

    #[test]
    fn stale_partial_and_many_to_many_inputs_remain_evidence_distinct() {
        let mut partial = input(
            vec![intent("one", IntentScaffoldExpectation::Aggregate)],
            vec![correspondence("one", &["one", "two"])],
            vec![unit("one"), unit("two")],
            IntentScaffoldObservationState::Partial,
        );
        partial.correspondences[0].state = IntentScaffoldEvidenceState::Stale;
        let report = evaluate_intent_scaffold_coverage(&partial);
        assert_eq!(report.status, IntentScaffoldCoverageStatus::Indeterminate);
        assert_eq!(
            report.findings[0].reason,
            IntentScaffoldCoverageReason::IntentCorrespondenceStale
        );
        assert_eq!(report.covered_intent_count, 0);
        assert_eq!(report.covered_scaffold_unit_count, 0);
        assert!(report.indeterminate_count > 0);
    }

    #[test]
    fn finding_limit_is_bounded_and_order_is_input_independent() {
        let mut first = input(
            (0..4)
                .map(|index| intent(&index.to_string(), IntentScaffoldExpectation::Direct))
                .collect(),
            Vec::new(),
            Vec::new(),
            IntentScaffoldObservationState::Complete,
        );
        first.max_findings = 2;
        let mut second = first.clone();
        second.accepted_intents.reverse();
        let left = evaluate_intent_scaffold_coverage(&first);
        let right = evaluate_intent_scaffold_coverage(&second);
        assert_eq!(left, right);
        assert_eq!(left.findings.len(), 2);
        assert_eq!(left.omitted_finding_count, 2);
    }

    #[test]
    fn imported_project_type_remains_constructible() {
        let _ = ProjectId::new("project:test").unwrap();
    }
}
