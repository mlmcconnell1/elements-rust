//! Coverage-aware Specification 6 architecture reconciliation.
//!
//! Reconciliation is deliberately a projection over immutable v6 inputs.  It
//! neither invents planned nodes for skipped levels nor turns absence into a
//! finding unless a compatible coverage record says that absence is observable.

use std::collections::{BTreeMap, BTreeSet, VecDeque};

use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, AssertionLifecycle, AssertionLifecycleDecisionKind,
    AssertionStrength, ContentWitness, CorrespondenceCandidateDisposition, CorrespondenceRevision,
    CoverageState, DirectRealization, ObservedElementRecord, ObservedRelationshipRecord,
    PlacementMatch, PlannedArchitectureAssertion, PlannedAssertionTarget, ReconciliationAspect,
    ReconciliationRecord, ReconciliationState, RelationshipMatch, RelationshipTypeDefinition,
    RelationshipTypeId, SnapshotWitness, V6_RECONCILIATION_SCHEMA_VERSION, V6Identity,
    V6ProvenanceKind, V6Record, V6ValidationCode, compute_v6_content_witness,
    current_correspondence_revision_ids, validate_v6_records,
};

use crate::{DomainError, DomainErrorKind};

/// Exact context and observation snapshot for one deterministic evaluation.
#[derive(Clone, Debug)]
pub struct ReconciliationRun {
    pub applicability: ApplicabilityContext,
    pub snapshot: SnapshotWitness,
    pub producer_version: V6Identity,
    pub evaluated_at: V6Identity,
}

/// A wire record plus explicit gate and evidence classifications.
///
/// The sidecars are redundant with `record.input_witnesses` on purpose: callers
/// can prove why a result was considered fresh and analyzer-backed without
/// inferring those classes from an identifier or message.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReconciliationOutcome {
    pub record: ReconciliationRecord,
    pub hard_gate: bool,
    pub freshness_witnesses: Vec<ContentWitness>,
    pub analyzer_witnesses: Vec<ContentWitness>,
}

/// Stable machine-readable subcodes. Consumers never need to parse `message`.
pub mod subcode {
    pub const NODE_ONE_CURRENT: &str = "node.one_current_counterpart";
    pub const NODE_ZERO_COMPLETE: &str = "node.zero_counterparts_complete_coverage";
    pub const NODE_ZERO_INCOMPLETE: &str = "node.zero_counterparts_incomplete_coverage";
    pub const NODE_MULTIPLE: &str = "node.multiple_counterparts";
    pub const NODE_STALE: &str = "node.stale_correspondence";
    pub const NODE_OPTIONAL_ABSENT: &str = "node.optional_counterpart_absent";
    pub const AGGREGATE_LOCAL_CONFORMS: &str = "aggregate.local_conforms";
    pub const AGGREGATE_LOCAL_INDETERMINATE: &str = "aggregate.local_indeterminate";
    pub const ASSERTION_PROPOSED: &str = "assertion.proposed_not_normative";
    pub const ASSERTION_DEFERRED: &str = "assertion.deferred_not_normative";
    pub const ASSERTION_UNATTRIBUTED: &str = "assertion.acceptance_not_attributable";
    pub const ASSERTION_NON_AUTHORITATIVE: &str = "assertion.non_authoritative_provenance";
    pub const ASSERTION_NOT_APPLICABLE: &str = "assertion.not_applicable";
    pub const ASSERTION_SUPERSEDED: &str = "assertion.superseded";
    pub const ASSERTION_WITHDRAWN: &str = "assertion.withdrawn";
    pub const APPLICABILITY_INDETERMINATE: &str = "applicability.indeterminate";
    pub const PLACEMENT_DIRECT_FOUND: &str = "placement.direct_child_found";
    pub const PLACEMENT_DESCENDANT_FOUND: &str = "placement.descendant_path_found";
    pub const PLACEMENT_PROHIBITED_INTERMEDIATE: &str = "placement.prohibited_intermediate_kind";
    pub const PLACEMENT_NO_PATH_COMPLETE: &str = "placement.no_path_complete_coverage";
    pub const PLACEMENT_NO_PATH_INCOMPLETE: &str = "placement.no_path_incomplete_coverage";
    pub const RELATIONSHIP_REQUIRED_FOUND: &str = "relationship.required_found";
    pub const RELATIONSHIP_REQUIRED_MISSING: &str = "relationship.required_missing";
    pub const RELATIONSHIP_REQUIRED_INDETERMINATE: &str =
        "relationship.required_incomplete_coverage";
    pub const RELATIONSHIP_PROHIBITED_FOUND: &str = "relationship.prohibited_found";
    pub const RELATIONSHIP_PROHIBITED_ABSENT: &str = "relationship.prohibited_absent";
    pub const RELATIONSHIP_PROHIBITED_INDETERMINATE: &str =
        "relationship.prohibited_incomplete_coverage";
    pub const ENDPOINT_MISSING: &str = "endpoint.no_current_counterpart";
    pub const ENDPOINT_AMBIGUOUS: &str = "endpoint.ambiguous_counterpart";
    pub const ENDPOINT_STALE: &str = "endpoint.stale_counterpart";
    pub const DEFINITION_UNKNOWN: &str = "relationship.unknown_type_definition";
    pub const PROVIDER_CONFLICT: &str = "evidence.provider_conflict";
    pub const SNAPSHOT_INCOMPATIBLE: &str = "evidence.incompatible_snapshot";
}

/// Stateless deterministic v6 reconciler.
#[derive(Clone, Copy, Debug, Default)]
pub struct ReconciliationService;

#[derive(Clone, Debug)]
struct Finding {
    aspect: ReconciliationAspect,
    state: ReconciliationState,
    subcode: &'static str,
    message: String,
    correspondences: BTreeSet<String>,
    observed: BTreeSet<String>,
    definitions: BTreeSet<String>,
    coverage: BTreeSet<String>,
    witnesses: BTreeSet<ContentWitness>,
    freshness_witnesses: BTreeSet<ContentWitness>,
    analyzer_witnesses: BTreeSet<ContentWitness>,
}

impl Finding {
    fn new(
        aspect: ReconciliationAspect,
        state: ReconciliationState,
        subcode: &'static str,
        message: impl Into<String>,
    ) -> Self {
        Self {
            aspect,
            state,
            subcode,
            message: message.into(),
            correspondences: BTreeSet::new(),
            observed: BTreeSet::new(),
            definitions: BTreeSet::new(),
            coverage: BTreeSet::new(),
            witnesses: BTreeSet::new(),
            freshness_witnesses: BTreeSet::new(),
            analyzer_witnesses: BTreeSet::new(),
        }
    }
}

#[derive(Clone, Debug, Default)]
#[allow(clippy::struct_excessive_bools)]
struct EndpointResolution {
    element_ids: BTreeSet<String>,
    correspondences: BTreeSet<String>,
    observed_revisions: BTreeSet<String>,
    witnesses: BTreeSet<ContentWitness>,
    freshness_witnesses: BTreeSet<ContentWitness>,
    stale: bool,
    ambiguous: bool,
    incompatible_snapshot: bool,
    provider_conflict: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum CoverageConclusion {
    Complete,
    Incomplete,
    Conflict,
}

#[derive(Clone, Debug, Default)]
struct CoverageEvidence {
    conclusion: Option<CoverageConclusion>,
    revision_ids: BTreeSet<String>,
    definition_ids: BTreeSet<String>,
    witnesses: BTreeSet<ContentWitness>,
    analyzer_witnesses: BTreeSet<ContentWitness>,
}

#[derive(Clone, Debug, Default)]
struct PathEvidence {
    found: bool,
    prohibited_intermediate: bool,
    observed_revisions: BTreeSet<String>,
    definition_ids: BTreeSet<String>,
    witnesses: BTreeSet<ContentWitness>,
}

impl ReconciliationService {
    /// Evaluates current assertion revisions in stable living-identity order.
    ///
    /// # Errors
    /// Rejects invalid v6 inputs. Results are canonicalized and content-witnessed.
    pub fn evaluate(
        records: &[V6Record],
        run: &ReconciliationRun,
    ) -> Result<Vec<ReconciliationOutcome>, DomainError> {
        let validation = validate_v6_records(records);
        if let Some(issue) = validation.issues.iter().find(|issue| {
            !matches!(
                issue.code,
                V6ValidationCode::UnknownCoreRelationshipType
                    | V6ValidationCode::UnresolvedRelationshipType
            )
        }) {
            return Err(invalid(format!(
                "{} {}: {}",
                issue.record_id, issue.field, issue.message
            )));
        }
        let current = current_assertions(records);
        let mut output = Vec::new();
        for assertion in current.values() {
            let mut findings = lifecycle_findings(assertion, run);
            if findings.is_empty() {
                findings = match &assertion.target {
                    PlannedAssertionTarget::Node {
                        direct_realization, ..
                    } => evaluate_node(records, assertion, *direct_realization, run),
                    PlannedAssertionTarget::Relationship {
                        source,
                        target,
                        relationship_type_id,
                        relationship_family_id,
                        strength,
                        match_semantics,
                    } => vec![evaluate_relationship(
                        records,
                        assertion,
                        source,
                        target,
                        relationship_type_id.as_ref(),
                        relationship_family_id.as_ref(),
                        *strength,
                        match_semantics,
                        run,
                    )],
                    PlannedAssertionTarget::Placement {
                        ancestor,
                        descendant,
                        match_semantics,
                        composition_type_ids,
                        composition_family_id,
                        allowed_intermediate_kinds,
                        prohibited_intermediate_kinds,
                    } => vec![evaluate_placement(
                        records,
                        assertion,
                        ancestor,
                        descendant,
                        *match_semantics,
                        composition_type_ids,
                        composition_family_id.as_ref(),
                        allowed_intermediate_kinds,
                        prohibited_intermediate_kinds,
                        run,
                    )],
                    PlannedAssertionTarget::Cardinality { .. } => vec![Finding::new(
                        ReconciliationAspect::Aggregate,
                        ReconciliationState::Indeterminate,
                        subcode::RELATIONSHIP_REQUIRED_INDETERMINATE,
                        "cardinality reconciliation requires a bounded lens",
                    )],
                };
            }
            for (ordinal, finding) in findings.into_iter().enumerate() {
                output.push(finalize(assertion, run, finding, ordinal + 1)?);
            }
        }
        output.sort_by(|left, right| {
            left.record
                .planned_assertion_revision_id
                .cmp(&right.record.planned_assertion_revision_id)
                .then_with(|| aspect_key(left.record.aspect).cmp(aspect_key(right.record.aspect)))
                .then_with(|| left.record.subcode.cmp(&right.record.subcode))
        });
        Ok(output)
    }
}

fn current_assertions(records: &[V6Record]) -> BTreeMap<String, &PlannedArchitectureAssertion> {
    let mut current = BTreeMap::new();
    for assertion in records.iter().filter_map(|record| match record {
        V6Record::PlannedAssertion(value) => Some(value),
        _ => None,
    }) {
        current
            .entry(assertion.assertion_id.to_string())
            .and_modify(|retained: &mut &PlannedArchitectureAssertion| {
                if assertion.revision > retained.revision {
                    *retained = assertion;
                }
            })
            .or_insert(assertion);
    }
    current
}

fn lifecycle_findings(
    assertion: &PlannedArchitectureAssertion,
    run: &ReconciliationRun,
) -> Vec<Finding> {
    let one = |state, code, message| {
        vec![Finding::new(
            ReconciliationAspect::Aggregate,
            state,
            code,
            message,
        )]
    };
    match assertion.lifecycle {
        AssertionLifecycle::Superseded => one(
            ReconciliationState::Superseded,
            subcode::ASSERTION_SUPERSEDED,
            "the current assertion revision is superseded",
        ),
        AssertionLifecycle::NotApplicable => one(
            ReconciliationState::NotApplicable,
            subcode::ASSERTION_NOT_APPLICABLE,
            "the current assertion revision is explicitly not applicable",
        ),
        AssertionLifecycle::Withdrawn => one(
            ReconciliationState::NotApplicable,
            subcode::ASSERTION_WITHDRAWN,
            "the current assertion revision is withdrawn",
        ),
        AssertionLifecycle::Proposed => one(
            ReconciliationState::Indeterminate,
            subcode::ASSERTION_PROPOSED,
            "a proposed assertion cannot hard-gate conformance",
        ),
        AssertionLifecycle::Deferred => one(
            ReconciliationState::Indeterminate,
            subcode::ASSERTION_DEFERRED,
            "a deferred assertion cannot hard-gate conformance",
        ),
        AssertionLifecycle::Accepted => {
            if !matches!(
                assertion.provenance.kind,
                V6ProvenanceKind::Declared | V6ProvenanceKind::Imported
            ) {
                return one(
                    ReconciliationState::Indeterminate,
                    subcode::ASSERTION_NON_AUTHORITATIVE,
                    "derived or observed assertions cannot hard-gate conformance",
                );
            }
            if !assertion
                .lifecycle_decision
                .as_ref()
                .is_some_and(|decision| decision.kind == AssertionLifecycleDecisionKind::Acceptance)
            {
                return one(
                    ReconciliationState::Indeterminate,
                    subcode::ASSERTION_UNATTRIBUTED,
                    "accepted assertion lacks an attributable acceptance decision",
                );
            }
            match applicability_match(&assertion.applicability, &run.applicability) {
                ApplicabilityMatch::Compatible => Vec::new(),
                ApplicabilityMatch::Incompatible => one(
                    ReconciliationState::NotApplicable,
                    subcode::ASSERTION_NOT_APPLICABLE,
                    "assertion applicability is incompatible with this run",
                ),
                ApplicabilityMatch::Indeterminate => one(
                    ReconciliationState::Indeterminate,
                    subcode::APPLICABILITY_INDETERMINATE,
                    "run context cannot establish assertion applicability",
                ),
            }
        }
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
enum ApplicabilityMatch {
    Compatible,
    Incompatible,
    Indeterminate,
}

fn applicability_match(
    expected: &ApplicabilityContext,
    actual: &ApplicabilityContext,
) -> ApplicabilityMatch {
    if expected.project_id != actual.project_id {
        return ApplicabilityMatch::Incompatible;
    }
    let mut unknown = false;
    macro_rules! compare {
        ($field:ident) => {
            if let Some(expected_value) = &expected.$field {
                match &actual.$field {
                    Some(actual_value) if actual_value == expected_value => {}
                    Some(_) => return ApplicabilityMatch::Incompatible,
                    None => unknown = true,
                }
            }
        };
    }
    compare!(semantic_plane);
    compare!(repository);
    compare!(revision);
    compare!(branch);
    compare!(language);
    compare!(analyzer_id);
    compare!(analyzer_version);
    compare!(build_profile);
    compare!(build_target);
    compare!(dependency_resolution_witness);
    compare!(environment);
    compare!(configuration_witness);
    compare!(deployment_target);
    if !expected
        .build_features
        .iter()
        .all(|feature| actual.build_features.contains(feature))
        || !expected
            .scope_element_ids
            .iter()
            .all(|element| actual.scope_element_ids.contains(element))
        || !expected
            .scope_path_patterns
            .iter()
            .all(|path| actual.scope_path_patterns.contains(path))
    {
        unknown = true;
    }
    if expected.extensions != actual.extensions && !expected.extensions.is_empty() {
        unknown = true;
    }
    if unknown {
        ApplicabilityMatch::Indeterminate
    } else {
        ApplicabilityMatch::Compatible
    }
}

fn evaluate_node(
    records: &[V6Record],
    assertion: &PlannedArchitectureAssertion,
    realization: DirectRealization,
    run: &ReconciliationRun,
) -> Vec<Finding> {
    let endpoint = resolve_planned(records, assertion.assertion_id.as_str(), run);
    let mut local = if endpoint.provider_conflict {
        Finding::new(
            ReconciliationAspect::Local,
            ReconciliationState::Ambiguous,
            subcode::PROVIDER_CONFLICT,
            "providers disagree on the direct counterpart",
        )
    } else if endpoint.incompatible_snapshot {
        Finding::new(
            ReconciliationAspect::Local,
            ReconciliationState::Indeterminate,
            subcode::SNAPSHOT_INCOMPATIBLE,
            "counterpart evidence belongs to an incompatible snapshot",
        )
    } else if endpoint.stale {
        Finding::new(
            ReconciliationAspect::Local,
            ReconciliationState::Stale,
            subcode::NODE_STALE,
            "correspondence does not describe the current assertion and snapshot",
        )
    } else if endpoint.ambiguous || endpoint.element_ids.len() > 1 {
        Finding::new(
            ReconciliationAspect::Local,
            ReconciliationState::Ambiguous,
            subcode::NODE_MULTIPLE,
            "more than one compatible direct counterpart remains",
        )
    } else if endpoint.element_ids.len() == 1 {
        Finding::new(
            ReconciliationAspect::Local,
            ReconciliationState::Satisfied,
            subcode::NODE_ONE_CURRENT,
            "one current compatible direct counterpart exists",
        )
    } else if realization == DirectRealization::Required {
        let coverage = coverage_for(records, None, None, run);
        match coverage.conclusion {
            Some(CoverageConclusion::Complete) => {
                let mut finding = Finding::new(
                    ReconciliationAspect::Local,
                    ReconciliationState::Missing,
                    subcode::NODE_ZERO_COMPLETE,
                    "complete compatible observation found no direct counterpart",
                );
                merge_coverage(&mut finding, coverage);
                finding
            }
            Some(CoverageConclusion::Conflict) => Finding::new(
                ReconciliationAspect::Local,
                ReconciliationState::Indeterminate,
                subcode::PROVIDER_CONFLICT,
                "coverage providers disagree",
            ),
            _ => Finding::new(
                ReconciliationAspect::Local,
                ReconciliationState::Indeterminate,
                subcode::NODE_ZERO_INCOMPLETE,
                "absence is not established by complete compatible coverage",
            ),
        }
    } else {
        Finding::new(
            ReconciliationAspect::Local,
            ReconciliationState::Satisfied,
            subcode::NODE_OPTIONAL_ABSENT,
            "no direct counterpart is required",
        )
    };
    merge_endpoint(&mut local, endpoint);
    let mut aggregate = Finding::new(
        ReconciliationAspect::Aggregate,
        if local.state == ReconciliationState::Satisfied {
            ReconciliationState::Satisfied
        } else {
            ReconciliationState::Indeterminate
        },
        if local.state == ReconciliationState::Satisfied {
            subcode::AGGREGATE_LOCAL_CONFORMS
        } else {
            subcode::AGGREGATE_LOCAL_INDETERMINATE
        },
        if local.state == ReconciliationState::Satisfied {
            "local direct realization does not prevent aggregate conformance"
        } else {
            "aggregate conformance remains independent and unresolved"
        },
    );
    aggregate.correspondences.clone_from(&local.correspondences);
    aggregate.observed.clone_from(&local.observed);
    aggregate.witnesses.clone_from(&local.witnesses);
    aggregate
        .freshness_witnesses
        .clone_from(&local.freshness_witnesses);
    vec![local, aggregate]
}

#[allow(clippy::too_many_arguments)]
fn evaluate_relationship(
    records: &[V6Record],
    _assertion: &PlannedArchitectureAssertion,
    source: &AssertionEndpoint,
    target: &AssertionEndpoint,
    relationship_type_id: Option<&RelationshipTypeId>,
    relationship_family_id: Option<&RelationshipTypeId>,
    strength: AssertionStrength,
    match_semantics: &RelationshipMatch,
    run: &ReconciliationRun,
) -> Finding {
    let source = resolve_endpoint(records, source, run);
    let target = resolve_endpoint(records, target, run);
    if let Some(finding) = endpoint_failure(&source, &target) {
        return finding;
    }
    if !definition_is_known(records, relationship_type_id, relationship_family_id) {
        let mut finding = Finding::new(
            ReconciliationAspect::Aggregate,
            ReconciliationState::Indeterminate,
            subcode::DEFINITION_UNKNOWN,
            "the required relationship definition is absent or conflicting",
        );
        merge_endpoint(&mut finding, source);
        merge_endpoint(&mut finding, target);
        return finding;
    }

    let paths = find_paths(
        records,
        &source.element_ids,
        &target.element_ids,
        relationship_type_id,
        relationship_family_id,
        match_semantics,
        run,
    );
    let coverage = coverage_for(records, relationship_type_id, relationship_family_id, run);
    if !paths.found
        && has_incompatible_edge_evidence(
            records,
            &source.element_ids,
            &target.element_ids,
            relationship_type_id,
            relationship_family_id,
            match_semantics,
            run,
        )
    {
        let mut finding = Finding::new(
            ReconciliationAspect::Aggregate,
            ReconciliationState::Indeterminate,
            subcode::SNAPSHOT_INCOMPATIBLE,
            "potential relationship evidence belongs to an incompatible snapshot",
        );
        merge_endpoint(&mut finding, source);
        merge_endpoint(&mut finding, target);
        merge_coverage(&mut finding, coverage);
        return finding;
    }
    let (state, code, message) = match (strength, paths.found, coverage.conclusion) {
        (AssertionStrength::Required, true, _) => (
            ReconciliationState::Satisfied,
            subcode::RELATIONSHIP_REQUIRED_FOUND,
            "a compatible required relationship or path exists",
        ),
        (AssertionStrength::Required, false, Some(CoverageConclusion::Complete)) => (
            ReconciliationState::Missing,
            subcode::RELATIONSHIP_REQUIRED_MISSING,
            "complete compatible coverage establishes the required relationship is absent",
        ),
        (
            AssertionStrength::Required | AssertionStrength::Prohibited,
            false,
            Some(CoverageConclusion::Conflict),
        ) => (
            ReconciliationState::Indeterminate,
            subcode::PROVIDER_CONFLICT,
            "coverage providers disagree",
        ),
        (AssertionStrength::Required, false, _) => (
            ReconciliationState::Indeterminate,
            subcode::RELATIONSHIP_REQUIRED_INDETERMINATE,
            "incomplete coverage cannot establish required-relationship absence",
        ),
        (AssertionStrength::Prohibited, true, _) => (
            ReconciliationState::Violated,
            subcode::RELATIONSHIP_PROHIBITED_FOUND,
            "a prohibited relationship or path is observed",
        ),
        (AssertionStrength::Prohibited, false, Some(CoverageConclusion::Complete)) => (
            ReconciliationState::Satisfied,
            subcode::RELATIONSHIP_PROHIBITED_ABSENT,
            "complete compatible coverage establishes prohibited-relationship absence",
        ),
        (AssertionStrength::Prohibited, false, _) => (
            ReconciliationState::Indeterminate,
            subcode::RELATIONSHIP_PROHIBITED_INDETERMINATE,
            "incomplete coverage cannot establish prohibited-relationship absence",
        ),
    };
    let mut finding = Finding::new(ReconciliationAspect::Aggregate, state, code, message);
    merge_endpoint(&mut finding, source);
    merge_endpoint(&mut finding, target);
    merge_path(&mut finding, paths);
    merge_coverage(&mut finding, coverage);
    finding
}

#[allow(clippy::too_many_arguments)]
#[allow(clippy::too_many_lines)]
fn evaluate_placement(
    records: &[V6Record],
    _assertion: &PlannedArchitectureAssertion,
    ancestor: &AssertionEndpoint,
    descendant: &AssertionEndpoint,
    placement: PlacementMatch,
    type_ids: &[RelationshipTypeId],
    family_id: Option<&RelationshipTypeId>,
    allowed_intermediate_kinds: &[V6Identity],
    prohibited_intermediate_kinds: &[V6Identity],
    run: &ReconciliationRun,
) -> Finding {
    let ancestor = resolve_endpoint(records, ancestor, run);
    let descendant = resolve_endpoint(records, descendant, run);
    if let Some(finding) = endpoint_failure(&ancestor, &descendant) {
        return finding;
    }
    let relationship_match = match placement {
        PlacementMatch::Direct => RelationshipMatch::Direct,
        PlacementMatch::DescendantPath => RelationshipMatch::Path {
            minimum_hops: 1,
            maximum_hops: None,
            relationship_type_ids: type_ids.to_vec(),
            allowed_intermediate_kinds: allowed_intermediate_kinds.to_vec(),
            prohibited_intermediate_kinds: prohibited_intermediate_kinds.to_vec(),
        },
    };
    let exact_type = (type_ids.len() == 1).then(|| &type_ids[0]);
    if exact_type.is_some_and(|id| !definition_is_known(records, Some(id), None))
        || (exact_type.is_none()
            && family_id.is_some()
            && !definition_is_known(records, None, family_id))
    {
        let mut finding = Finding::new(
            ReconciliationAspect::Aggregate,
            ReconciliationState::Indeterminate,
            subcode::DEFINITION_UNKNOWN,
            "composition relationship definition is absent or conflicting",
        );
        merge_endpoint(&mut finding, ancestor);
        merge_endpoint(&mut finding, descendant);
        return finding;
    }
    let path = find_paths(
        records,
        &ancestor.element_ids,
        &descendant.element_ids,
        exact_type,
        family_id,
        &relationship_match,
        run,
    );
    let coverage = coverage_for(records, exact_type, family_id, run);
    if !path.found
        && has_incompatible_edge_evidence(
            records,
            &ancestor.element_ids,
            &descendant.element_ids,
            exact_type,
            family_id,
            &relationship_match,
            run,
        )
    {
        let mut finding = Finding::new(
            ReconciliationAspect::Aggregate,
            ReconciliationState::Indeterminate,
            subcode::SNAPSHOT_INCOMPATIBLE,
            "potential placement evidence belongs to an incompatible snapshot",
        );
        merge_endpoint(&mut finding, ancestor);
        merge_endpoint(&mut finding, descendant);
        merge_coverage(&mut finding, coverage);
        return finding;
    }
    let (state, code, message) = if path.prohibited_intermediate {
        (
            ReconciliationState::Violated,
            subcode::PLACEMENT_PROHIBITED_INTERMEDIATE,
            "a matching path crosses a prohibited intermediate kind",
        )
    } else if path.found {
        (
            ReconciliationState::Satisfied,
            if placement == PlacementMatch::Direct {
                subcode::PLACEMENT_DIRECT_FOUND
            } else {
                subcode::PLACEMENT_DESCENDANT_FOUND
            },
            "a compatible placement path exists",
        )
    } else if coverage.conclusion == Some(CoverageConclusion::Complete) {
        (
            ReconciliationState::Missing,
            subcode::PLACEMENT_NO_PATH_COMPLETE,
            "complete compatible coverage establishes no placement path",
        )
    } else if coverage.conclusion == Some(CoverageConclusion::Conflict) {
        (
            ReconciliationState::Indeterminate,
            subcode::PROVIDER_CONFLICT,
            "coverage providers disagree",
        )
    } else {
        (
            ReconciliationState::Indeterminate,
            subcode::PLACEMENT_NO_PATH_INCOMPLETE,
            "incomplete coverage cannot establish placement absence",
        )
    };
    let mut finding = Finding::new(ReconciliationAspect::Aggregate, state, code, message);
    merge_endpoint(&mut finding, ancestor);
    merge_endpoint(&mut finding, descendant);
    merge_path(&mut finding, path);
    merge_coverage(&mut finding, coverage);
    finding
}

fn resolve_endpoint(
    records: &[V6Record],
    endpoint: &AssertionEndpoint,
    run: &ReconciliationRun,
) -> EndpointResolution {
    match endpoint {
        AssertionEndpoint::PlannedElement(value) => {
            resolve_planned(records, value.planned_element_id.as_str(), run)
        }
        AssertionEndpoint::Selector(value) => {
            let mut result = EndpointResolution::default();
            for observed in current_observed_elements(records) {
                if observed.snapshot != run.snapshot
                    || applicability_match(&observed.applicability, &run.applicability)
                        != ApplicabilityMatch::Compatible
                    || !selector_matches(&value.selector, observed)
                {
                    continue;
                }
                result.element_ids.insert(observed.id.to_string());
                result
                    .observed_revisions
                    .insert(observed.revision_id.to_string());
                result.witnesses.insert(observed.content_witness.clone());
                result
                    .freshness_witnesses
                    .insert(observed.snapshot.content_witness.clone());
            }
            result.ambiguous = result.element_ids.len() > 1;
            result
        }
    }
}

fn resolve_planned(
    records: &[V6Record],
    planned_assertion_id: &str,
    run: &ReconciliationRun,
) -> EndpointResolution {
    let mut result = EndpointResolution::default();
    let current_assertion = current_assertions(records)
        .get(planned_assertion_id)
        .copied();
    let current_correspondences = current_correspondences(records);
    let matching = current_correspondences
        .values()
        .filter(|record| record.planned_assertion_id.as_str() == planned_assertion_id)
        .collect::<Vec<_>>();
    for correspondence in matching {
        result
            .correspondences
            .insert(correspondence.revision_id.to_string());
        result
            .witnesses
            .insert(correspondence.content_witness.clone());
        result
            .freshness_witnesses
            .insert(correspondence.snapshot.content_witness.clone());
        if correspondence.snapshot != run.snapshot {
            result.incompatible_snapshot = true;
            continue;
        }
        if applicability_match(&correspondence.applicability, &run.applicability)
            != ApplicabilityMatch::Compatible
        {
            result.stale = true;
            continue;
        }
        if current_assertion.is_none_or(|assertion| {
            assertion.id != correspondence.planned_assertion_revision_id
                || assertion.content_witness != correspondence.planned_assertion_witness
        }) {
            result.stale = true;
            continue;
        }
        if correspondence.ambiguous {
            result.ambiguous = true;
        }
        for candidate in &correspondence.candidates {
            match candidate.disposition {
                CorrespondenceCandidateDisposition::Stale => result.stale = true,
                CorrespondenceCandidateDisposition::Conflicting => result.provider_conflict = true,
                CorrespondenceCandidateDisposition::Incompatible => {}
                CorrespondenceCandidateDisposition::Compatible => {
                    let exact = current_observed_elements(records)
                        .into_iter()
                        .find(|observed| {
                            observed.id == candidate.observed_element_id
                                && observed.content_witness == candidate.observed_state_witness
                                && observed.snapshot == run.snapshot
                                && applicability_match(&observed.applicability, &run.applicability)
                                    == ApplicabilityMatch::Compatible
                        });
                    if let Some(observed) = exact {
                        result.element_ids.insert(observed.id.to_string());
                        result
                            .observed_revisions
                            .insert(observed.revision_id.to_string());
                        result.witnesses.insert(observed.content_witness.clone());
                        result
                            .freshness_witnesses
                            .insert(observed.snapshot.content_witness.clone());
                    } else {
                        result.stale = true;
                    }
                }
            }
        }
    }
    let mut claimed = BTreeMap::<String, usize>::new();
    for correspondence in current_correspondences.values().filter(|candidate| {
        candidate.snapshot == run.snapshot
            && applicability_match(&candidate.applicability, &run.applicability)
                == ApplicabilityMatch::Compatible
    }) {
        if let Some(primary) = &correspondence.selected_primary_element_id {
            *claimed.entry(primary.to_string()).or_default() += 1;
        }
    }
    if result
        .element_ids
        .iter()
        .any(|element| claimed.get(element).copied().unwrap_or_default() > 1)
    {
        result.provider_conflict = true;
    }
    result.ambiguous |= result.element_ids.len() > 1;
    result
}

fn current_correspondences(records: &[V6Record]) -> BTreeMap<String, &CorrespondenceRevision> {
    let current_revision_ids = current_correspondence_revision_ids(records);
    let mut current = BTreeMap::new();
    for correspondence in records.iter().filter_map(|record| match record {
        V6Record::Correspondence(value)
            if current_revision_ids.contains(value.revision_id.as_str()) =>
        {
            Some(value)
        }
        _ => None,
    }) {
        current
            .entry(correspondence.correspondence_id.to_string())
            .and_modify(|retained: &mut &CorrespondenceRevision| {
                if correspondence.revision > retained.revision {
                    *retained = correspondence;
                }
            })
            .or_insert(correspondence);
    }
    current
}

fn current_observed_elements(records: &[V6Record]) -> Vec<&ObservedElementRecord> {
    let mut current = BTreeMap::<String, &ObservedElementRecord>::new();
    for observed in records.iter().filter_map(|record| match record {
        V6Record::ObservedElement(value) => Some(value),
        _ => None,
    }) {
        current
            .entry(observed.id.to_string())
            .and_modify(|retained| {
                if observed.recorded_at > retained.recorded_at {
                    *retained = observed;
                }
            })
            .or_insert(observed);
    }
    current.into_values().collect()
}

fn selector_matches(
    selector: &elements_schema::V6ElementSelector,
    observed: &ObservedElementRecord,
) -> bool {
    if !selector.element_kinds.is_empty()
        && !selector
            .element_kinds
            .iter()
            .any(|kind| kind == &observed.element_kind)
    {
        return false;
    }
    if !selector.semantic_locators.is_empty() {
        let Some(locator) = &observed.semantic_locator else {
            return false;
        };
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
    if !selector.path_patterns.is_empty()
        && !selector.path_patterns.iter().all(|pattern| {
            observed.source_fragments.iter().any(|fragment| {
                path_pattern_matches(pattern.as_str(), fragment.repo_relative_path.as_str())
            })
        })
    {
        return false;
    }
    // v6 observations do not have a generic tag field. A non-empty tag
    // selector therefore degrades safely instead of being guessed from names.
    selector.tags.is_empty()
}

fn path_pattern_matches(pattern: &str, path: &str) -> bool {
    match (pattern.strip_prefix('*'), pattern.strip_suffix('*')) {
        (Some(inner), _) if inner.ends_with('*') => path.contains(inner.trim_end_matches('*')),
        (Some(suffix), _) => path.ends_with(suffix),
        (_, Some(prefix)) => path.starts_with(prefix),
        _ => pattern == path,
    }
}

fn endpoint_failure(source: &EndpointResolution, target: &EndpointResolution) -> Option<Finding> {
    let combined = [source, target];
    let (state, code, message) = if combined.iter().any(|value| value.provider_conflict) {
        (
            ReconciliationState::Ambiguous,
            subcode::PROVIDER_CONFLICT,
            "endpoint providers conflict",
        )
    } else if combined.iter().any(|value| value.incompatible_snapshot) {
        (
            ReconciliationState::Indeterminate,
            subcode::SNAPSHOT_INCOMPATIBLE,
            "endpoint evidence belongs to an incompatible snapshot",
        )
    } else if combined.iter().any(|value| value.stale) {
        (
            ReconciliationState::Stale,
            subcode::ENDPOINT_STALE,
            "endpoint correspondence is stale",
        )
    } else if combined
        .iter()
        .any(|value| value.ambiguous || value.element_ids.len() > 1)
    {
        (
            ReconciliationState::Ambiguous,
            subcode::ENDPOINT_AMBIGUOUS,
            "an endpoint has multiple compatible counterparts",
        )
    } else if combined.iter().any(|value| value.element_ids.is_empty()) {
        (
            ReconciliationState::Indeterminate,
            subcode::ENDPOINT_MISSING,
            "an endpoint has no current compatible counterpart",
        )
    } else {
        return None;
    };
    let mut finding = Finding::new(ReconciliationAspect::Aggregate, state, code, message);
    merge_endpoint(&mut finding, source.clone());
    merge_endpoint(&mut finding, target.clone());
    Some(finding)
}

fn definition_is_known(
    records: &[V6Record],
    type_id: Option<&RelationshipTypeId>,
    family_id: Option<&RelationshipTypeId>,
) -> bool {
    let definitions = records
        .iter()
        .filter_map(|record| match record {
            V6Record::RelationshipType(value) => Some(value),
            _ => None,
        })
        .filter(|definition| {
            type_id.is_some_and(|id| id == &definition.relationship_type_id)
                || family_id.is_some_and(|id| id == &definition.family_id)
        })
        .collect::<Vec<_>>();
    if definitions.is_empty() {
        return false;
    }
    let mut by_type = BTreeMap::<String, Vec<&RelationshipTypeDefinition>>::new();
    for definition in definitions {
        by_type
            .entry(definition.relationship_type_id.to_string())
            .or_default()
            .push(definition);
    }
    by_type.values().all(|values| {
        let latest = values.iter().map(|value| value.revision).max().unwrap_or(0);
        values
            .iter()
            .filter(|value| value.revision == latest)
            .map(|value| value.content_witness.as_str())
            .collect::<BTreeSet<_>>()
            .len()
            == 1
    })
}

fn relationship_matches(
    records: &[V6Record],
    relationship: &ObservedRelationshipRecord,
    type_id: Option<&RelationshipTypeId>,
    family_id: Option<&RelationshipTypeId>,
    path_type_ids: &[RelationshipTypeId],
) -> bool {
    if !path_type_ids.is_empty() {
        return path_type_ids
            .iter()
            .any(|id| id == &relationship.relationship_type_id);
    }
    if type_id.is_some_and(|id| id == &relationship.relationship_type_id) {
        return true;
    }
    family_id.is_some_and(|family| {
        records.iter().any(|record| match record {
            V6Record::RelationshipType(definition) => {
                definition.relationship_type_id == relationship.relationship_type_id
                    && &definition.family_id == family
            }
            _ => false,
        })
    })
}

fn has_incompatible_edge_evidence(
    records: &[V6Record],
    sources: &BTreeSet<String>,
    targets: &BTreeSet<String>,
    type_id: Option<&RelationshipTypeId>,
    family_id: Option<&RelationshipTypeId>,
    match_semantics: &RelationshipMatch,
    run: &ReconciliationRun,
) -> bool {
    let path_type_ids = match match_semantics {
        RelationshipMatch::Direct => &[][..],
        RelationshipMatch::Path {
            relationship_type_ids,
            ..
        } => relationship_type_ids.as_slice(),
    };
    records.iter().any(|record| match record {
        V6Record::ObservedRelationship(value) => {
            value.snapshot != run.snapshot
                && relationship_matches(records, value, type_id, family_id, path_type_ids)
                && (sources.contains(value.source_element_id.as_str())
                    || targets.contains(value.target_element_id.as_str()))
        }
        _ => false,
    })
}

#[allow(clippy::too_many_arguments)]
fn find_paths(
    records: &[V6Record],
    sources: &BTreeSet<String>,
    targets: &BTreeSet<String>,
    type_id: Option<&RelationshipTypeId>,
    family_id: Option<&RelationshipTypeId>,
    match_semantics: &RelationshipMatch,
    run: &ReconciliationRun,
) -> PathEvidence {
    let (minimum_hops, maximum_hops, path_type_ids, allowed, prohibited) = match match_semantics {
        RelationshipMatch::Direct => (1, Some(1), &[][..], &[][..], &[][..]),
        RelationshipMatch::Path {
            minimum_hops,
            maximum_hops,
            relationship_type_ids,
            allowed_intermediate_kinds,
            prohibited_intermediate_kinds,
        } => (
            *minimum_hops as usize,
            maximum_hops.map(|value| value as usize),
            relationship_type_ids.as_slice(),
            allowed_intermediate_kinds.as_slice(),
            prohibited_intermediate_kinds.as_slice(),
        ),
    };
    let bounded_max = maximum_hops.unwrap_or_else(|| {
        records
            .iter()
            .filter(|record| matches!(record, V6Record::ObservedElement(_)))
            .count()
            .max(1)
    });
    let relationships = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservedRelationship(value)
                if value.snapshot == run.snapshot
                    && applicability_match(&value.applicability, &run.applicability)
                        == ApplicabilityMatch::Compatible
                    && relationship_matches(records, value, type_id, family_id, path_type_ids) =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let elements = current_observed_elements(records)
        .into_iter()
        .filter(|element| {
            element.snapshot == run.snapshot
                && applicability_match(&element.applicability, &run.applicability)
                    == ApplicabilityMatch::Compatible
        })
        .map(|element| (element.id.to_string(), element))
        .collect::<BTreeMap<_, _>>();

    let mut evidence = PathEvidence::default();
    let mut queue = VecDeque::<(String, Vec<String>, Vec<usize>)>::new();
    for source in sources {
        queue.push_back((source.clone(), vec![source.clone()], Vec::new()));
    }
    while let Some((node, nodes, edges)) = queue.pop_front() {
        if edges.len() >= bounded_max {
            continue;
        }
        for (edge_index, relationship) in relationships.iter().enumerate() {
            if relationship.source_element_id.as_str() != node
                || nodes.contains(&relationship.target_element_id.to_string())
            {
                continue;
            }
            let next = relationship.target_element_id.to_string();
            let mut next_nodes = nodes.clone();
            next_nodes.push(next.clone());
            let mut next_edges = edges.clone();
            next_edges.push(edge_index);
            let hops = next_edges.len();
            if targets.contains(&next) && hops >= minimum_hops {
                let intermediates = &next_nodes[1..next_nodes.len() - 1];
                let has_prohibited = intermediates.iter().any(|id| {
                    elements.get(id).is_some_and(|element| {
                        prohibited.iter().any(|kind| kind == &element.element_kind)
                    })
                });
                let all_allowed = allowed.is_empty()
                    || intermediates.iter().all(|id| {
                        elements.get(id).is_some_and(|element| {
                            allowed.iter().any(|kind| kind == &element.element_kind)
                        })
                    });
                if has_prohibited {
                    evidence.prohibited_intermediate = true;
                    retain_path_evidence(records, &relationships, &next_edges, &mut evidence);
                } else if all_allowed {
                    evidence.found = true;
                    retain_path_evidence(records, &relationships, &next_edges, &mut evidence);
                }
            }
            queue.push_back((next, next_nodes, next_edges));
        }
    }
    evidence
}

fn retain_path_evidence(
    records: &[V6Record],
    relationships: &[&ObservedRelationshipRecord],
    edges: &[usize],
    evidence: &mut PathEvidence,
) {
    for edge_index in edges {
        let relationship = relationships[*edge_index];
        evidence
            .observed_revisions
            .insert(relationship.revision_id.to_string());
        evidence
            .witnesses
            .insert(relationship.content_witness.clone());
        evidence
            .witnesses
            .insert(relationship.snapshot.content_witness.clone());
        if let Some(revision_id) = &relationship.relationship_definition_revision_id {
            evidence.definition_ids.insert(revision_id.to_string());
        } else if let Some(definition) =
            unique_latest_definition(records, &relationship.relationship_type_id)
        {
            evidence.definition_ids.insert(definition.id.to_string());
            evidence
                .witnesses
                .insert(definition.content_witness.clone());
        }
    }
}

fn unique_latest_definition<'a>(
    records: &'a [V6Record],
    type_id: &RelationshipTypeId,
) -> Option<&'a RelationshipTypeDefinition> {
    let values = records
        .iter()
        .filter_map(|record| match record {
            V6Record::RelationshipType(value) if &value.relationship_type_id == type_id => {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let latest = values.iter().map(|value| value.revision).max()?;
    let candidates = values
        .into_iter()
        .filter(|value| value.revision == latest)
        .collect::<Vec<_>>();
    (candidates
        .iter()
        .map(|value| value.content_witness.as_str())
        .collect::<BTreeSet<_>>()
        .len()
        == 1)
        .then(|| candidates[0])
}

fn coverage_for(
    records: &[V6Record],
    type_id: Option<&RelationshipTypeId>,
    family_id: Option<&RelationshipTypeId>,
    run: &ReconciliationRun,
) -> CoverageEvidence {
    let matching = records
        .iter()
        .filter_map(|record| match record {
            V6Record::ObservationCoverage(value)
                if value.snapshot == run.snapshot
                    && applicability_match(&value.applicability, &run.applicability)
                        == ApplicabilityMatch::Compatible
                    && (type_id.is_none() && family_id.is_none()
                        || type_id
                            .is_some_and(|id| value.relationship_type_id.as_ref() == Some(id))
                        || family_id.is_some_and(|id| {
                            value.relationship_family_id.as_ref() == Some(id)
                        })) =>
            {
                Some(value)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    if matching.is_empty() {
        return CoverageEvidence {
            conclusion: Some(CoverageConclusion::Incomplete),
            ..CoverageEvidence::default()
        };
    }
    let first_state = matching[0].state;
    let conflicting_states = matching.iter().any(|record| record.state != first_state);
    let conclusion = if conflicting_states {
        CoverageConclusion::Conflict
    } else if first_state == CoverageState::Complete {
        CoverageConclusion::Complete
    } else {
        CoverageConclusion::Incomplete
    };
    let mut evidence = CoverageEvidence {
        conclusion: Some(conclusion),
        ..CoverageEvidence::default()
    };
    for coverage in matching {
        evidence
            .revision_ids
            .insert(coverage.revision_id.to_string());
        evidence.definition_ids.extend(
            coverage
                .relationship_definition_revision_ids
                .iter()
                .map(ToString::to_string),
        );
        evidence.witnesses.insert(coverage.content_witness.clone());
        evidence
            .witnesses
            .insert(coverage.snapshot.content_witness.clone());
        evidence
            .analyzer_witnesses
            .extend(coverage.input_witnesses.iter().cloned());
        evidence
            .analyzer_witnesses
            .insert(coverage.content_witness.clone());
    }
    evidence
}

fn merge_endpoint(finding: &mut Finding, endpoint: EndpointResolution) {
    finding.correspondences.extend(endpoint.correspondences);
    finding.observed.extend(endpoint.observed_revisions);
    finding.witnesses.extend(endpoint.witnesses);
    finding
        .freshness_witnesses
        .extend(endpoint.freshness_witnesses);
}

fn merge_path(finding: &mut Finding, path: PathEvidence) {
    finding.observed.extend(path.observed_revisions);
    finding.definitions.extend(path.definition_ids);
    finding.witnesses.extend(path.witnesses.iter().cloned());
    finding.freshness_witnesses.extend(path.witnesses);
}

fn merge_coverage(finding: &mut Finding, coverage: CoverageEvidence) {
    finding.coverage.extend(coverage.revision_ids);
    finding.definitions.extend(coverage.definition_ids);
    finding.witnesses.extend(coverage.witnesses);
    finding
        .analyzer_witnesses
        .extend(coverage.analyzer_witnesses);
}

fn finalize(
    assertion: &PlannedArchitectureAssertion,
    run: &ReconciliationRun,
    mut finding: Finding,
    ordinal: usize,
) -> Result<ReconciliationOutcome, DomainError> {
    finding.witnesses.insert(assertion.content_witness.clone());
    finding
        .witnesses
        .insert(run.snapshot.content_witness.clone());
    finding
        .freshness_witnesses
        .insert(run.snapshot.content_witness.clone());
    finding
        .analyzer_witnesses
        .extend(run.snapshot.input_witnesses.iter().cloned());
    finding
        .witnesses
        .extend(finding.freshness_witnesses.iter().cloned());
    finding
        .witnesses
        .extend(finding.analyzer_witnesses.iter().cloned());
    let aspect = aspect_key(finding.aspect);
    let logical_id = format!(
        "reconciliation:{}:{aspect}:{}",
        assertion.assertion_id.as_str(),
        finding.subcode
    );
    let revision_id = format!(
        "reconciliation-revision:{}:{aspect}:{ordinal}",
        assertion.id.as_str()
    );
    let mut record = ReconciliationRecord {
        schema_version: V6_RECONCILIATION_SCHEMA_VERSION.into(),
        record_type: "reconciliation".into(),
        reconciliation_id: identity(logical_id)?,
        revision_id: identity(revision_id)?,
        revision: 1,
        content_witness: zero_witness(),
        planned_assertion_revision_id: assertion.id.clone(),
        aspect: finding.aspect,
        state: finding.state,
        subcode: identity(finding.subcode)?,
        endpoint_correspondence_revision_ids: identities(finding.correspondences)?,
        observed_record_revision_ids: identities(finding.observed)?,
        relationship_definition_revision_ids: identities(finding.definitions)?,
        coverage_revision_ids: identities(finding.coverage)?,
        input_witnesses: finding.witnesses.into_iter().collect(),
        snapshot: run.snapshot.clone(),
        applicability: run.applicability.clone(),
        producer_version: run.producer_version.clone(),
        evaluated_at: run.evaluated_at.clone(),
        message: finding.message,
    };
    record.content_witness = compute_v6_content_witness(&V6Record::Reconciliation(record.clone()))
        .map_err(|error| {
            DomainError::new(
                DomainErrorKind::Internal,
                format!("compute reconciliation content witness: {error}"),
                true,
            )
        })?;
    let validation = V6Record::Reconciliation(record.clone()).validate();
    if let Some(issue) = validation.issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    let hard_gate = matches!(
        record.state,
        ReconciliationState::Satisfied
            | ReconciliationState::Missing
            | ReconciliationState::Violated
            | ReconciliationState::Ambiguous
    );
    Ok(ReconciliationOutcome {
        record,
        hard_gate,
        freshness_witnesses: finding.freshness_witnesses.into_iter().collect(),
        analyzer_witnesses: finding.analyzer_witnesses.into_iter().collect(),
    })
}

fn identities(values: BTreeSet<String>) -> Result<Vec<V6Identity>, DomainError> {
    values
        .into_iter()
        .map(identity)
        .collect::<Result<Vec<_>, _>>()
}

fn identity(value: impl Into<String>) -> Result<V6Identity, DomainError> {
    V6Identity::new(value).map_err(|error| invalid(error.to_string()))
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("fixed zero SHA-256 witness is valid")
}

const fn aspect_key(aspect: ReconciliationAspect) -> &'static str {
    match aspect {
        ReconciliationAspect::Local => "local",
        ReconciliationAspect::Aggregate => "aggregate",
    }
}

fn invalid(message: impl Into<String>) -> DomainError {
    DomainError::new(DomainErrorKind::InvalidInput, message, false)
}

#[cfg(test)]
mod tests {
    #![allow(
        clippy::items_after_statements,
        clippy::struct_excessive_bools,
        clippy::too_many_lines
    )]

    use elements_schema::{
        CorrespondenceCandidate, CorrespondenceMechanism, ObservationCoverageRecord,
        ObservedRelationshipRecord, ProjectId, RelationshipCardinalitySemantics,
        RelationshipDirection, RelationshipSemantics, V6_CORRESPONDENCE_SCHEMA_VERSION,
        V6_OBSERVATION_COVERAGE_SCHEMA_VERSION, V6_PLANNED_ASSERTION_SCHEMA_VERSION,
        V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION, V6_SEMANTIC_GRAPH_SCHEMA_VERSION, V6Provenance,
    };

    use super::*;

    const GOLDEN: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn golden_records() -> Vec<V6Record> {
        GOLDEN
            .lines()
            .take(9)
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(character: char) -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", character.to_string().repeat(64))).unwrap()
    }

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": "semantic",
            "scope_element_ids": ["el:api"]
        }))
        .unwrap()
    }

    fn snapshot() -> SnapshotWitness {
        SnapshotWitness {
            snapshot_id: id("snapshot:test"),
            content_witness: witness('1'),
            observed_at: id("2026-07-27T12:05:00Z"),
            provider_id: id("elements"),
            input_witnesses: vec![witness('2')],
        }
    }

    fn run() -> ReconciliationRun {
        ReconciliationRun {
            applicability: context(),
            snapshot: snapshot(),
            producer_version: id("elements.reconciliation/2.0"),
            evaluated_at: id("2026-07-28T00:00:00Z"),
        }
    }

    fn finalize_assertion(mut assertion: PlannedArchitectureAssertion) -> V6Record {
        assertion.content_witness = zero_witness();
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
        V6Record::PlannedAssertion(assertion)
    }

    fn accepted_assertion(
        stable: &str,
        revision: &str,
        target: PlannedAssertionTarget,
    ) -> V6Record {
        finalize_assertion(PlannedArchitectureAssertion {
            schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
            record_type: "planned_architecture_assertion".into(),
            id: id(revision),
            assertion_id: id(stable),
            revision: 1,
            content_witness: zero_witness(),
            recorded_at: id("2026-07-28T00:00:00Z"),
            project_id: ProjectId::new("project:test").unwrap(),
            lifecycle: AssertionLifecycle::Accepted,
            applicability: context(),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: id("user:architect"),
                authority_witness: Some(witness('9')),
            },
            rationale: "conformance test".into(),
            target,
            realization_work_refs: Vec::new(),
            lifecycle_decision: Some(
                serde_json::from_value(serde_json::json!({
                    "kind": "acceptance",
                    "actor": "user:architect",
                    "authority_witness": witness('9'),
                    "decided_at": "2026-07-28T00:00:00Z",
                    "rationale": "accepted"
                }))
                .unwrap(),
            ),
        })
    }

    fn observed(element_id: &str, kind: &str) -> V6Record {
        let mut record = ObservedElementRecord {
            schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_element".into(),
            id: id(element_id),
            revision_id: id(&format!("observed:{element_id}:1")),
            element_kind: id(kind),
            name: Some(element_id.into()),
            semantic_locator: None,
            source_fragments: Vec::new(),
            source_scope: elements_schema::ObservedSourceScope::default(),
            content_witness: zero_witness(),
            snapshot: snapshot(),
            applicability: context(),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Observed,
                actor: id("analyzer:test"),
                authority_witness: Some(witness('8')),
            },
            recorded_at: id("2026-07-28T00:01:00Z"),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(record.clone())).unwrap();
        V6Record::ObservedElement(record)
    }

    fn definition(type_id: &str, family_id: &str) -> V6Record {
        let mut record = RelationshipTypeDefinition {
            schema_version: V6_RELATIONSHIP_REGISTRY_SCHEMA_VERSION.into(),
            record_type: "relationship_type_definition".into(),
            id: id(&format!("definition:{type_id}:1")),
            relationship_type_id: RelationshipTypeId::new(type_id).unwrap(),
            revision: 1,
            content_witness: zero_witness(),
            family_id: RelationshipTypeId::new(family_id).unwrap(),
            default_lens: id("semantic"),
            valid_source_kinds: vec![id("semantic/source"), id("semantic/intermediate")],
            valid_target_kinds: vec![id("semantic/intermediate"), id("semantic/target")],
            direction: RelationshipDirection::Directed,
            inverse_relationship_type_id: None,
            semantics: RelationshipSemantics::PathCapable,
            cardinality_semantics: RelationshipCardinalitySemantics::None,
            applicability_rules: vec![id("same_project")],
            observation_authorities: vec![
                serde_json::from_value(serde_json::json!({
                    "provider_id": "elements",
                    "analyzer_class": "static_analysis",
                    "provenance": "observed"
                }))
                .unwrap(),
            ],
            provenance_requirements: vec![id("snapshot")],
            compatibility_version: id("1.0"),
            provider_id: id("elements"),
            recorded_at: id("2026-07-28T00:01:00Z"),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::RelationshipType(record.clone())).unwrap();
        V6Record::RelationshipType(record)
    }

    fn relationship(
        relationship_id: &str,
        source: &str,
        target: &str,
        definition: &RelationshipTypeDefinition,
    ) -> V6Record {
        let mut record = ObservedRelationshipRecord {
            schema_version: V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_relationship".into(),
            id: id(relationship_id),
            revision_id: id(&format!("observed:{relationship_id}:1")),
            source_element_id: id(source),
            target_element_id: id(target),
            relationship_type_id: definition.relationship_type_id.clone(),
            relationship_definition_revision_id: Some(definition.id.clone()),
            relationship_definition_witness: Some(definition.content_witness.clone()),
            content_witness: zero_witness(),
            snapshot: snapshot(),
            applicability: context(),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Observed,
                actor: id("analyzer:test"),
                authority_witness: Some(witness('8')),
            },
            recorded_at: id("2026-07-28T00:02:00Z"),
            extensions: BTreeMap::new(),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::ObservedRelationship(record.clone())).unwrap();
        V6Record::ObservedRelationship(record)
    }

    fn coverage(
        stable: &str,
        state: CoverageState,
        definition: Option<&RelationshipTypeDefinition>,
    ) -> V6Record {
        let mut record = ObservationCoverageRecord {
            schema_version: V6_OBSERVATION_COVERAGE_SCHEMA_VERSION.into(),
            record_type: "observation_coverage".into(),
            coverage_id: id(stable),
            revision_id: id(&format!("{stable}:revision:1")),
            revision: 1,
            content_witness: zero_witness(),
            relationship_type_id: definition.map(|value| value.relationship_type_id.clone()),
            relationship_family_id: None,
            state,
            applicability: context(),
            snapshot: snapshot(),
            provider_id: id("elements"),
            analyzer_id: id("analyzer:test"),
            analyzer_version: id("1.0"),
            relationship_definition_revision_ids: definition
                .map(|value| vec![value.id.clone()])
                .unwrap_or_default(),
            input_witnesses: vec![witness('2')],
            limitations: (state != CoverageState::Complete).then(|| "partial scan".into()),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Observed,
                actor: id("analyzer:test"),
                authority_witness: Some(witness('8')),
            },
            recorded_at: id("2026-07-28T00:02:00Z"),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::ObservationCoverage(record.clone())).unwrap();
        V6Record::ObservationCoverage(record)
    }

    fn selector_endpoint(kind: &str) -> AssertionEndpoint {
        serde_json::from_value(serde_json::json!({
            "selector": {"element_kinds": [kind]}
        }))
        .unwrap()
    }

    fn as_definition(record: &V6Record) -> &RelationshipTypeDefinition {
        let V6Record::RelationshipType(value) = record else {
            panic!("definition")
        };
        value
    }

    fn as_observed(record: &V6Record) -> &ObservedElementRecord {
        let V6Record::ObservedElement(value) = record else {
            panic!("observed element")
        };
        value
    }

    fn as_assertion(record: &V6Record) -> &PlannedArchitectureAssertion {
        let V6Record::PlannedAssertion(value) = record else {
            panic!("assertion")
        };
        value
    }

    fn correspondence(
        stable: &str,
        planned: &PlannedArchitectureAssertion,
        candidates: &[(&ObservedElementRecord, CorrespondenceCandidateDisposition)],
        ambiguous: bool,
    ) -> V6Record {
        let compatible = candidates
            .iter()
            .filter(|(_, disposition)| {
                *disposition == CorrespondenceCandidateDisposition::Compatible
            })
            .count();
        let selected = (compatible == 1 && !ambiguous)
            .then(|| {
                candidates
                    .iter()
                    .find(|(_, disposition)| {
                        *disposition == CorrespondenceCandidateDisposition::Compatible
                    })
                    .map(|(observed, _)| observed.id.clone())
            })
            .flatten();
        let mut record = CorrespondenceRevision {
            schema_version: V6_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "correspondence_revision".into(),
            correspondence_id: id(stable),
            revision_id: id(&format!("{stable}:revision:1")),
            revision: 1,
            content_witness: zero_witness(),
            planned_assertion_id: planned.assertion_id.clone(),
            planned_assertion_revision_id: planned.id.clone(),
            planned_assertion_witness: planned.content_witness.clone(),
            semantic_plane: id("semantic"),
            mechanism: CorrespondenceMechanism::Declared,
            mechanism_evidence: id("review:test"),
            candidates: candidates
                .iter()
                .map(|(observed, disposition)| CorrespondenceCandidate {
                    observed_element_id: observed.id.clone(),
                    observed_state_witness: observed.content_witness.clone(),
                    disposition: *disposition,
                    confidence: 1.0,
                    rationale: id("reviewed"),
                })
                .collect(),
            supporting_evidence: Vec::new(),
            selected_primary_element_id: selected,
            ambiguous,
            confidence: (compatible == 1 && !ambiguous).then_some(1.0),
            analyzer_versions: vec![id("analyzer:test/1.0")],
            relationship_definition_revision_ids: Vec::new(),
            relationship_definition_witnesses: Vec::new(),
            input_witnesses: vec![planned.content_witness.clone(), witness('2')],
            snapshot: snapshot(),
            applicability: context(),
            supersedes: None,
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: id("user:architect"),
                authority_witness: Some(witness('9')),
            },
            recorded_at: id("2026-07-28T00:03:00Z"),
        };
        record.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(record.clone())).unwrap();
        V6Record::Correspondence(record)
    }

    fn node_target(realization: DirectRealization) -> PlannedAssertionTarget {
        PlannedAssertionTarget::Node {
            name: id("API"),
            description: None,
            element_kind: id("semantic/package"),
            direct_realization: realization,
        }
    }

    fn relationship_target(strength: AssertionStrength, type_id: &str) -> PlannedAssertionTarget {
        PlannedAssertionTarget::Relationship {
            source: selector_endpoint("semantic/source"),
            target: selector_endpoint("semantic/target"),
            relationship_type_id: Some(RelationshipTypeId::new(type_id).unwrap()),
            relationship_family_id: None,
            strength,
            match_semantics: RelationshipMatch::Direct,
        }
    }

    fn placement_target(
        placement: PlacementMatch,
        type_id: &str,
        allowed: &[&str],
        prohibited: &[&str],
    ) -> PlannedAssertionTarget {
        PlannedAssertionTarget::Placement {
            ancestor: selector_endpoint("semantic/source"),
            descendant: selector_endpoint("semantic/target"),
            match_semantics: placement,
            composition_type_ids: vec![RelationshipTypeId::new(type_id).unwrap()],
            composition_family_id: None,
            allowed_intermediate_kinds: allowed.iter().map(|value| id(value)).collect(),
            prohibited_intermediate_kinds: prohibited.iter().map(|value| id(value)).collect(),
        }
    }

    fn outcome<'a>(
        output: &'a [ReconciliationOutcome],
        assertion_revision: &str,
        aspect: ReconciliationAspect,
    ) -> &'a ReconciliationOutcome {
        output
            .iter()
            .find(|value| {
                value.record.planned_assertion_revision_id.as_str() == assertion_revision
                    && value.record.aspect == aspect
            })
            .unwrap()
    }

    #[test]
    fn golden_inputs_produce_separate_local_and_aggregate_node_results() {
        let output = ReconciliationService::evaluate(&golden_records(), &run()).unwrap();
        let system = output
            .iter()
            .filter(|value| {
                value.record.planned_assertion_revision_id.as_str() == "assertion-revision:system:1"
            })
            .collect::<Vec<_>>();
        assert_eq!(system.len(), 2);
        assert!(system.iter().any(|value| {
            value.record.aspect == ReconciliationAspect::Local
                && value.record.state == ReconciliationState::Satisfied
                && value.record.subcode.as_str() == subcode::NODE_ONE_CURRENT
        }));
        assert!(system.iter().all(|value| value.hard_gate));
    }

    #[test]
    fn node_zero_one_multiple_stale_and_coverage_matrix_is_stable() {
        struct Case {
            name: &'static str,
            records: Vec<V6Record>,
            state: ReconciliationState,
            code: &'static str,
            hard_gate: bool,
        }
        let make = |name: &str| {
            accepted_assertion(
                &format!("plan:{name}"),
                &format!("assertion:{name}:1"),
                node_target(DirectRealization::Required),
            )
        };

        let one_plan = make("one");
        let one_observed = observed("el:one", "semantic/package");
        let one_records = vec![
            one_plan.clone(),
            one_observed.clone(),
            correspondence(
                "correspondence:one",
                as_assertion(&one_plan),
                &[(
                    match &one_observed {
                        V6Record::ObservedElement(value) => value,
                        _ => unreachable!(),
                    },
                    CorrespondenceCandidateDisposition::Compatible,
                )],
                false,
            ),
        ];

        let multiple_plan = make("multiple");
        let multiple_a = observed("el:multiple:a", "semantic/package");
        let multiple_b = observed("el:multiple:b", "semantic/package");
        let multiple_records = vec![
            multiple_plan.clone(),
            multiple_a.clone(),
            multiple_b.clone(),
            correspondence(
                "correspondence:multiple",
                as_assertion(&multiple_plan),
                &[
                    (
                        as_observed(&multiple_a),
                        CorrespondenceCandidateDisposition::Compatible,
                    ),
                    (
                        as_observed(&multiple_b),
                        CorrespondenceCandidateDisposition::Compatible,
                    ),
                ],
                true,
            ),
        ];

        let stale_plan = make("stale");
        let stale_observed = observed("el:stale", "semantic/package");
        let stale_records = vec![
            stale_plan.clone(),
            stale_observed.clone(),
            correspondence(
                "correspondence:stale",
                as_assertion(&stale_plan),
                &[(
                    as_observed(&stale_observed),
                    CorrespondenceCandidateDisposition::Stale,
                )],
                false,
            ),
        ];

        let complete_plan = make("zero-complete");
        let complete_definition =
            definition("elements.core/depends_on", "elements.family/dependency");
        let complete_records = vec![
            complete_plan,
            complete_definition.clone(),
            coverage(
                "coverage:zero-complete",
                CoverageState::Complete,
                Some(as_definition(&complete_definition)),
            ),
        ];

        let partial_plan = make("zero-partial");
        let partial_definition =
            definition("elements.core/depends_on", "elements.family/dependency");
        let partial_records = vec![
            partial_plan,
            partial_definition.clone(),
            coverage(
                "coverage:zero-partial",
                CoverageState::Partial,
                Some(as_definition(&partial_definition)),
            ),
        ];

        let cases = [
            Case {
                name: "one",
                records: one_records,
                state: ReconciliationState::Satisfied,
                code: subcode::NODE_ONE_CURRENT,
                hard_gate: true,
            },
            Case {
                name: "multiple",
                records: multiple_records,
                state: ReconciliationState::Ambiguous,
                code: subcode::NODE_MULTIPLE,
                hard_gate: true,
            },
            Case {
                name: "stale",
                records: stale_records,
                state: ReconciliationState::Stale,
                code: subcode::NODE_STALE,
                hard_gate: false,
            },
            Case {
                name: "zero-complete",
                records: complete_records,
                state: ReconciliationState::Missing,
                code: subcode::NODE_ZERO_COMPLETE,
                hard_gate: true,
            },
            Case {
                name: "zero-partial",
                records: partial_records,
                state: ReconciliationState::Indeterminate,
                code: subcode::NODE_ZERO_INCOMPLETE,
                hard_gate: false,
            },
        ];
        for case in cases {
            let output = ReconciliationService::evaluate(&case.records, &run())
                .unwrap_or_else(|error| panic!("{}: {error}", case.name));
            let local = outcome(
                &output,
                &format!("assertion:{}:1", case.name),
                ReconciliationAspect::Local,
            );
            assert_eq!(local.record.state, case.state, "{}", case.name);
            assert_eq!(local.record.subcode.as_str(), case.code, "{}", case.name);
            assert_eq!(local.hard_gate, case.hard_gate, "{}", case.name);
        }
    }

    #[test]
    fn required_and_prohibited_relationships_respect_coverage_and_freshness() {
        struct Case {
            name: &'static str,
            strength: AssertionStrength,
            edge: bool,
            coverage: CoverageState,
            incompatible_edge: bool,
            conflicting_coverage: bool,
            state: ReconciliationState,
            code: &'static str,
            hard_gate: bool,
        }
        let cases = [
            Case {
                name: "required-found",
                strength: AssertionStrength::Required,
                edge: true,
                coverage: CoverageState::Partial,
                incompatible_edge: false,
                conflicting_coverage: false,
                state: ReconciliationState::Satisfied,
                code: subcode::RELATIONSHIP_REQUIRED_FOUND,
                hard_gate: true,
            },
            Case {
                name: "required-missing",
                strength: AssertionStrength::Required,
                edge: false,
                coverage: CoverageState::Complete,
                incompatible_edge: false,
                conflicting_coverage: false,
                state: ReconciliationState::Missing,
                code: subcode::RELATIONSHIP_REQUIRED_MISSING,
                hard_gate: true,
            },
            Case {
                name: "required-partial",
                strength: AssertionStrength::Required,
                edge: false,
                coverage: CoverageState::Partial,
                incompatible_edge: false,
                conflicting_coverage: false,
                state: ReconciliationState::Indeterminate,
                code: subcode::RELATIONSHIP_REQUIRED_INDETERMINATE,
                hard_gate: false,
            },
            Case {
                name: "prohibited-found",
                strength: AssertionStrength::Prohibited,
                edge: true,
                coverage: CoverageState::Partial,
                incompatible_edge: false,
                conflicting_coverage: false,
                state: ReconciliationState::Violated,
                code: subcode::RELATIONSHIP_PROHIBITED_FOUND,
                hard_gate: true,
            },
            Case {
                name: "prohibited-absent",
                strength: AssertionStrength::Prohibited,
                edge: false,
                coverage: CoverageState::Complete,
                incompatible_edge: false,
                conflicting_coverage: false,
                state: ReconciliationState::Satisfied,
                code: subcode::RELATIONSHIP_PROHIBITED_ABSENT,
                hard_gate: true,
            },
            Case {
                name: "snapshot-conflict",
                strength: AssertionStrength::Required,
                edge: true,
                coverage: CoverageState::Complete,
                incompatible_edge: true,
                conflicting_coverage: false,
                state: ReconciliationState::Indeterminate,
                code: subcode::SNAPSHOT_INCOMPATIBLE,
                hard_gate: false,
            },
            Case {
                name: "provider-conflict",
                strength: AssertionStrength::Required,
                edge: false,
                coverage: CoverageState::Complete,
                incompatible_edge: false,
                conflicting_coverage: true,
                state: ReconciliationState::Indeterminate,
                code: subcode::PROVIDER_CONFLICT,
                hard_gate: false,
            },
        ];
        for case in cases {
            let type_id = "elements.core/depends_on";
            let assertion_revision = format!("assertion:{}:1", case.name);
            let assertion = accepted_assertion(
                &format!("assertion:{}", case.name),
                &assertion_revision,
                relationship_target(case.strength, type_id),
            );
            let definition = definition(type_id, "elements.family/dependency");
            let source = observed(&format!("el:{}:source", case.name), "semantic/source");
            let target = observed(&format!("el:{}:target", case.name), "semantic/target");
            let mut records = vec![
                assertion,
                definition.clone(),
                source.clone(),
                target.clone(),
                coverage(
                    &format!("coverage:{}", case.name),
                    case.coverage,
                    Some(as_definition(&definition)),
                ),
            ];
            if case.edge {
                let mut edge = relationship(
                    &format!("rel:{}", case.name),
                    as_observed(&source).id.as_str(),
                    as_observed(&target).id.as_str(),
                    as_definition(&definition),
                );
                if case.incompatible_edge {
                    let V6Record::ObservedRelationship(value) = &mut edge else {
                        unreachable!()
                    };
                    value.snapshot.snapshot_id = id("snapshot:other");
                    value.snapshot.content_witness = witness('7');
                    value.content_witness = zero_witness();
                    value.content_witness =
                        compute_v6_content_witness(&V6Record::ObservedRelationship(value.clone()))
                            .unwrap();
                }
                records.push(edge);
            }
            if case.conflicting_coverage {
                records.push(coverage(
                    &format!("coverage:{}:other", case.name),
                    CoverageState::Partial,
                    Some(as_definition(&definition)),
                ));
            }
            // An unplanned constituent and its lack of edges are open-world.
            records.push(observed(
                &format!("el:{}:unplanned", case.name),
                "semantic/unplanned",
            ));
            let output = ReconciliationService::evaluate(&records, &run())
                .unwrap_or_else(|error| panic!("{}: {error}", case.name));
            let aggregate = outcome(
                &output,
                &assertion_revision,
                ReconciliationAspect::Aggregate,
            );
            assert_eq!(aggregate.record.state, case.state, "{}", case.name);
            assert_eq!(
                aggregate.record.subcode.as_str(),
                case.code,
                "{}",
                case.name
            );
            assert_eq!(aggregate.hard_gate, case.hard_gate, "{}", case.name);
            assert!(
                !aggregate.record.input_witnesses.is_empty(),
                "{}",
                case.name
            );
            assert!(!aggregate.analyzer_witnesses.is_empty(), "{}", case.name);
        }
    }

    #[test]
    fn placement_supports_direct_descendant_level_skips_and_intermediate_policies() {
        struct Case {
            name: &'static str,
            placement: PlacementMatch,
            include_second_edge: bool,
            coverage: CoverageState,
            allowed: &'static [&'static str],
            prohibited: &'static [&'static str],
            state: ReconciliationState,
            code: &'static str,
        }
        let cases = [
            Case {
                name: "direct",
                placement: PlacementMatch::Direct,
                include_second_edge: false,
                coverage: CoverageState::Complete,
                allowed: &[],
                prohibited: &[],
                state: ReconciliationState::Satisfied,
                code: subcode::PLACEMENT_DIRECT_FOUND,
            },
            Case {
                name: "descendant-level-skip",
                placement: PlacementMatch::DescendantPath,
                include_second_edge: true,
                coverage: CoverageState::Complete,
                allowed: &["semantic/intermediate"],
                prohibited: &[],
                state: ReconciliationState::Satisfied,
                code: subcode::PLACEMENT_DESCENDANT_FOUND,
            },
            Case {
                name: "prohibited-intermediate",
                placement: PlacementMatch::DescendantPath,
                include_second_edge: true,
                coverage: CoverageState::Complete,
                allowed: &[],
                prohibited: &["semantic/intermediate"],
                state: ReconciliationState::Violated,
                code: subcode::PLACEMENT_PROHIBITED_INTERMEDIATE,
            },
            Case {
                name: "partial-decomposition",
                placement: PlacementMatch::DescendantPath,
                include_second_edge: false,
                coverage: CoverageState::Partial,
                allowed: &["semantic/intermediate"],
                prohibited: &[],
                state: ReconciliationState::Indeterminate,
                code: subcode::PLACEMENT_NO_PATH_INCOMPLETE,
            },
        ];
        for case in cases {
            let type_id = "elements.core/semantic_member_of";
            let assertion_revision = format!("assertion:{}:1", case.name);
            let assertion = accepted_assertion(
                &format!("assertion:{}", case.name),
                &assertion_revision,
                placement_target(case.placement, type_id, case.allowed, case.prohibited),
            );
            let definition = definition(type_id, "elements.family/composition");
            let source = observed(&format!("el:{}:source", case.name), "semantic/source");
            let target = observed(&format!("el:{}:target", case.name), "semantic/target");
            let intermediate = observed(
                &format!("el:{}:intermediate", case.name),
                "semantic/intermediate",
            );
            let first_target = if case.placement == PlacementMatch::Direct {
                as_observed(&target).id.as_str()
            } else {
                as_observed(&intermediate).id.as_str()
            };
            let mut records = vec![
                assertion,
                definition.clone(),
                source.clone(),
                target.clone(),
                intermediate.clone(),
                relationship(
                    &format!("rel:{}:first", case.name),
                    as_observed(&source).id.as_str(),
                    first_target,
                    as_definition(&definition),
                ),
                coverage(
                    &format!("coverage:{}", case.name),
                    case.coverage,
                    Some(as_definition(&definition)),
                ),
            ];
            if case.include_second_edge {
                records.push(relationship(
                    &format!("rel:{}:second", case.name),
                    as_observed(&intermediate).id.as_str(),
                    as_observed(&target).id.as_str(),
                    as_definition(&definition),
                ));
            }
            let output = ReconciliationService::evaluate(&records, &run())
                .unwrap_or_else(|error| panic!("{}: {error}", case.name));
            let aggregate = outcome(
                &output,
                &assertion_revision,
                ReconciliationAspect::Aggregate,
            );
            assert_eq!(aggregate.record.state, case.state, "{}", case.name);
            assert_eq!(
                aggregate.record.subcode.as_str(),
                case.code,
                "{}",
                case.name
            );
            if aggregate.record.state == ReconciliationState::Indeterminate {
                assert!(!aggregate.hard_gate, "{}", case.name);
            }
        }
    }

    #[test]
    fn unknown_types_endpoint_ambiguity_and_non_normative_intent_degrade_safely() {
        let unknown_revision = "assertion:unknown:1";
        let unknown = accepted_assertion(
            "assertion:unknown",
            unknown_revision,
            relationship_target(AssertionStrength::Required, "vendor.runtime/unknown_edge"),
        );
        let unknown_records = vec![
            unknown,
            observed("el:unknown:source", "semantic/source"),
            observed("el:unknown:target", "semantic/target"),
        ];
        let unknown_output = ReconciliationService::evaluate(&unknown_records, &run()).unwrap();
        let unknown = outcome(
            &unknown_output,
            unknown_revision,
            ReconciliationAspect::Aggregate,
        );
        assert_eq!(unknown.record.state, ReconciliationState::Indeterminate);
        assert_eq!(unknown.record.subcode.as_str(), subcode::DEFINITION_UNKNOWN);
        assert!(!unknown.hard_gate);

        let ambiguous_revision = "assertion:endpoint-ambiguous:1";
        let ambiguous = accepted_assertion(
            "assertion:endpoint-ambiguous",
            ambiguous_revision,
            relationship_target(AssertionStrength::Required, "elements.core/depends_on"),
        );
        let dependency = definition("elements.core/depends_on", "elements.family/dependency");
        let ambiguous_records = vec![
            ambiguous,
            dependency,
            observed("el:ambiguous:source-a", "semantic/source"),
            observed("el:ambiguous:source-b", "semantic/source"),
            observed("el:ambiguous:target", "semantic/target"),
        ];
        let ambiguous_output = ReconciliationService::evaluate(&ambiguous_records, &run()).unwrap();
        let ambiguous = outcome(
            &ambiguous_output,
            ambiguous_revision,
            ReconciliationAspect::Aggregate,
        );
        assert_eq!(ambiguous.record.state, ReconciliationState::Ambiguous);
        assert_eq!(
            ambiguous.record.subcode.as_str(),
            subcode::ENDPOINT_AMBIGUOUS
        );

        struct LifecycleCase {
            name: &'static str,
            lifecycle: AssertionLifecycle,
            provenance: V6ProvenanceKind,
            decision: Option<serde_json::Value>,
            state: ReconciliationState,
            code: &'static str,
        }
        let cases = [
            LifecycleCase {
                name: "proposed",
                lifecycle: AssertionLifecycle::Proposed,
                provenance: V6ProvenanceKind::Declared,
                decision: None,
                state: ReconciliationState::Indeterminate,
                code: subcode::ASSERTION_PROPOSED,
            },
            LifecycleCase {
                name: "inferred",
                lifecycle: AssertionLifecycle::Accepted,
                provenance: V6ProvenanceKind::Derived,
                decision: None,
                state: ReconciliationState::Indeterminate,
                code: subcode::ASSERTION_NON_AUTHORITATIVE,
            },
            LifecycleCase {
                name: "not-applicable",
                lifecycle: AssertionLifecycle::NotApplicable,
                provenance: V6ProvenanceKind::Declared,
                decision: Some(serde_json::json!({
                    "kind": "not_applicable",
                    "actor": "user:architect",
                    "authority_witness": witness('9'),
                    "decided_at": "2026-07-28T00:00:00Z",
                    "rationale": "not applicable"
                })),
                state: ReconciliationState::NotApplicable,
                code: subcode::ASSERTION_NOT_APPLICABLE,
            },
            LifecycleCase {
                name: "superseded",
                lifecycle: AssertionLifecycle::Superseded,
                provenance: V6ProvenanceKind::Declared,
                decision: Some(serde_json::json!({
                    "kind": "supersession",
                    "actor": "user:architect",
                    "authority_witness": witness('9'),
                    "decided_at": "2026-07-28T00:00:00Z",
                    "rationale": "superseded",
                    "replacement_assertion_id": "assertion:replacement"
                })),
                state: ReconciliationState::Superseded,
                code: subcode::ASSERTION_SUPERSEDED,
            },
        ];
        for case in cases {
            let revision = format!("assertion:{}:1", case.name);
            let base = accepted_assertion(
                &format!("assertion:{}", case.name),
                &revision,
                node_target(DirectRealization::Required),
            );
            let V6Record::PlannedAssertion(mut assertion) = base else {
                unreachable!()
            };
            assertion.lifecycle = case.lifecycle;
            assertion.provenance.kind = case.provenance;
            assertion.lifecycle_decision = case
                .decision
                .map(|value| serde_json::from_value(value).unwrap());
            // Derived accepted assertions still carry a syntactically valid
            // acceptance decision; the provenance is what makes them advisory.
            if case.name == "inferred" {
                assertion.lifecycle_decision = as_assertion(&accepted_assertion(
                    "assertion:decision-template",
                    "assertion:decision-template:1",
                    node_target(DirectRealization::Required),
                ))
                .lifecycle_decision
                .clone();
            }
            let records = vec![finalize_assertion(assertion)];
            let output = ReconciliationService::evaluate(&records, &run()).unwrap();
            let finding = outcome(&output, &revision, ReconciliationAspect::Aggregate);
            assert_eq!(finding.record.state, case.state, "{}", case.name);
            assert_eq!(finding.record.subcode.as_str(), case.code, "{}", case.name);
            assert!(!finding.hard_gate, "{}", case.name);
        }
    }
}
