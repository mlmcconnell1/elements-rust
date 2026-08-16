//! Read-only derivation of a proposed Specification 7.2 as-built baseline.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::Path,
};

use elements_schema::{
    ASSERTION_BASIS_SCHEMA_VERSION, ApplicabilityContext, AsBuiltAssertionBasis, AssertionBasis,
    AssertionBasisRecord, AssertionBasisScope, AssertionEndpoint, AssertionLifecycle,
    ContentWitness, DirectRealization, ObservedElementRecord, ObservedRelationshipRecord,
    PlacementMatch, PlannedArchitectureAssertion, PlannedAssertionTarget, PlannedElementEndpoint,
    ProjectId, RelationshipTypeId, SnapshotWitness, V6_PLANNED_ASSERTION_SCHEMA_VERSION,
    V6Identity, V6Provenance, V6ProvenanceKind, V6Record, compute_assertion_basis_witness,
    compute_v6_content_witness, decode_v6_record,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError, scaffold::DEFAULT_OBSERVATIONS_OUTPUT};

pub const AS_BUILT_BASELINE_PLAN_SCHEMA_VERSION: &str = "elements.as-built-baseline-plan/1.0";
pub const MAX_AS_BUILT_BASELINE_ASSERTIONS: usize = 256;
pub const DEFAULT_AS_BUILT_OUTPUT_BUDGET_BYTES: usize =
    elements_schema::INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES;

const OBSERVED_CONTAINMENT_RELATIONSHIP_TYPES: [&str; 2] = [
    "elements.core/source_contains",
    "elements.core/lexically_declares",
];

/// Versioned derivation policy. Every source category is explicit rather than
/// inferred from a missing field.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltDerivationPolicy {
    pub policy_id: V6Identity,
    pub policy_version: V6Identity,
    pub source_scope: AssertionBasisScope,
}

/// Exact caller-selected identities for one no-write baseline plan.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AsBuiltBaselineRequest {
    pub schema_version: String,
    pub plan_id: V6Identity,
    pub root_assertion_id: V6Identity,
    pub root_revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub policy: AsBuiltDerivationPolicy,
    /// Observed kinds admitted to the proposal. An empty list preserves the
    /// unfiltered kind selection; the observed codebase root is always kept.
    #[serde(default)]
    pub include_element_kinds: Vec<V6Identity>,
    /// Hard ceiling for generated assertion, basis, and effect records.
    #[serde(default = "default_assertion_budget")]
    pub assertion_budget: usize,
    /// Hard ceiling for the encoded no-write proposal and bootstrap package.
    #[serde(default = "default_output_budget_bytes")]
    pub output_budget_bytes: usize,
}

fn default_assertion_budget() -> usize {
    MAX_AS_BUILT_BASELINE_ASSERTIONS
}

fn default_output_budget_bytes() -> usize {
    DEFAULT_AS_BUILT_OUTPUT_BUDGET_BYTES
}

/// One deliberate omission from the bounded structural baseline.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltBaselineOmission {
    pub observed_element_id: String,
    pub reason: &'static str,
}

/// Complete, source-bound, read-only proposal for a future reviewed bootstrap.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AsBuiltBaselinePlan {
    pub schema_version: &'static str,
    pub record_type: &'static str,
    pub plan_id: V6Identity,
    pub source_snapshot: SnapshotWitness,
    pub source_content_witness: ContentWitness,
    pub policy: AsBuiltDerivationPolicy,
    pub include_element_kinds: Vec<V6Identity>,
    pub assertion_budget: usize,
    pub output_budget_bytes: usize,
    pub assertions: Vec<PlannedArchitectureAssertion>,
    pub basis_records: Vec<AssertionBasisRecord>,
    pub omissions: Vec<AsBuiltBaselineOmission>,
    pub effect_manifest: Vec<V6Identity>,
    pub plan_digest: ContentWitness,
}

/// Plans a deterministic as-built rooted intent graph from current persisted
/// observations without writing any authority or ledger.
///
/// # Errors
///
/// Returns a machine error for missing, malformed, mixed-snapshot, ambiguous,
/// unsupported, or oversized observations, or invalid request metadata.
pub fn plan_as_built_baseline(
    repository_root: &Path,
    request: &AsBuiltBaselineRequest,
) -> Result<AsBuiltBaselinePlan, MachineError> {
    validate_request(request)?;
    let path = repository_root.join(DEFAULT_OBSERVATIONS_OUTPUT);
    let bytes = fs::read(&path)
        .map_err(|error| crate::io_machine_error("read as-built observations", &path, &error))?;
    let records = decode_records(&bytes, &path)?;
    plan_from_observations(records, request)
}

#[allow(clippy::too_many_lines)] // Proposal construction keeps all deterministic effects visible together.
fn plan_from_observations(
    records: Vec<V6Record>,
    request: &AsBuiltBaselineRequest,
) -> Result<AsBuiltBaselinePlan, MachineError> {
    let mut elements = Vec::new();
    let mut relationships = Vec::new();
    for record in records {
        match record {
            V6Record::ObservedElement(value) => elements.push(value),
            V6Record::ObservedRelationship(value)
                if is_observed_containment_relationship(&value) =>
            {
                relationships.push(value);
            }
            _ => {}
        }
    }
    elements.sort_by(|left, right| left.id.cmp(&right.id));
    if elements.is_empty() {
        return Err(invalid("as-built planning requires observed elements"));
    }
    let snapshot = elements[0].snapshot.clone();
    if elements.iter().any(|element| element.snapshot != snapshot) {
        return Err(invalid(
            "as-built planning requires one exact observation snapshot",
        ));
    }
    let roots = elements
        .iter()
        .filter(|element| element.element_kind.as_str() == "codebase")
        .collect::<Vec<_>>();
    if roots.len() != 1 {
        return Err(invalid(
            "as-built planning requires exactly one observed codebase root",
        ));
    }
    let observed_root_id = roots[0].id.clone();
    let root_applicability = roots[0].applicability.clone();
    let project_id = root_applicability.project_id.clone();
    if elements
        .iter()
        .any(|element| element.applicability.project_id != project_id)
    {
        return Err(invalid(
            "as-built observations disagree on project identity",
        ));
    }

    let all_elements = elements;
    let (selected, omissions) = select_elements(all_elements.clone(), &observed_root_id, request)?;
    let generated_assertions = selected.len().saturating_mul(2).saturating_sub(1);
    if generated_assertions > request.assertion_budget {
        return Err(selection_budget_error(
            "as-built selected scope exceeds assertion budget",
            request,
            selected.len(),
            generated_assertions,
            &omissions,
        ));
    }

    let parent_by_child =
        observed_containment_parents(&all_elements, &relationships, &snapshot, &project_id)?;
    validate_observed_containment_paths(&selected, &observed_root_id, &parent_by_child)?;

    let suffix = &snapshot.content_witness.as_str()[7..19];
    let selected_ids = selected
        .iter()
        .map(|element| element.id.clone())
        .collect::<BTreeSet<_>>();
    let assertion_ids = selected
        .iter()
        .map(|element| {
            let assertion_id = if element.id == observed_root_id {
                request.root_assertion_id.clone()
            } else {
                V6Identity::new(format!(
                    "{}:observed:{}:{suffix}",
                    request.plan_id, element.id
                ))
                .map_err(|error| invalid(format!("derive assertion identity: {error}")))?
            };
            Ok((element.id.clone(), assertion_id))
        })
        .collect::<Result<BTreeMap<_, _>, MachineError>>()?;
    let mut assertions = Vec::with_capacity(generated_assertions);
    let mut bases = Vec::with_capacity(generated_assertions);
    let mut manifest = Vec::with_capacity(generated_assertions);
    let root = planned_node(
        request.root_assertion_id.clone(),
        request.root_revision_id.clone(),
        request,
        root_applicability,
        "Observed codebase",
        V6Identity::new("semantic/codebase").expect("static identity"),
    )?;
    manifest.push(root.id.clone());
    bases.push(as_built_basis(
        &root,
        vec![observed_root_id.clone()],
        request,
        &snapshot,
    )?);
    assertions.push(root);
    for element in selected
        .into_iter()
        .filter(|element| element.id != observed_root_id)
    {
        let assertion_id = assertion_ids
            .get(&element.id)
            .cloned()
            .expect("selected element has a generated assertion identity");
        let revision_id = V6Identity::new(format!("{assertion_id}:revision:1"))
            .map_err(|error| invalid(format!("derive assertion revision identity: {error}")))?;
        let name = element
            .name
            .clone()
            .unwrap_or_else(|| element.id.to_string());
        let assertion = planned_node(
            assertion_id,
            revision_id,
            request,
            element.applicability.clone(),
            &name,
            element.element_kind.clone(),
        )?;
        manifest.push(assertion.id.clone());
        bases.push(as_built_basis(
            &assertion,
            vec![element.id.clone()],
            request,
            &snapshot,
        )?);
        let (parent_id, path_ids) = selected_containment_parent(
            &element.id,
            &selected_ids,
            &observed_root_id,
            &parent_by_child,
        )?;
        let placement = planned_placement(
            assertion_ids
                .get(&parent_id)
                .expect("selected parent has a generated assertion identity"),
            assertion.assertion_id.clone(),
            request,
            element.applicability.clone(),
        )?;
        manifest.push(placement.id.clone());
        bases.push(as_built_basis(&placement, path_ids, request, &snapshot)?);
        assertions.push(assertion);
        assertions.push(placement);
    }
    let mut plan = AsBuiltBaselinePlan {
        schema_version: AS_BUILT_BASELINE_PLAN_SCHEMA_VERSION,
        record_type: "as_built_baseline_plan",
        plan_id: request.plan_id.clone(),
        source_snapshot: snapshot.clone(),
        source_content_witness: snapshot.content_witness.clone(),
        policy: request.policy.clone(),
        include_element_kinds: request.include_element_kinds.clone(),
        assertion_budget: request.assertion_budget,
        output_budget_bytes: request.output_budget_bytes,
        assertions,
        basis_records: bases,
        omissions,
        effect_manifest: manifest,
        plan_digest: zero_witness(),
    };
    plan.plan_digest = plan_witness(&plan)?;
    let encoded = serde_json::to_vec(&plan).map_err(|error| invalid(error.to_string()))?;
    if encoded.len() > request.output_budget_bytes {
        return Err(selection_budget_error(
            "as-built selected scope exceeds output budget",
            request,
            plan.assertions.len().div_ceil(2),
            plan.assertions.len(),
            &plan.omissions,
        )
        .with_detail("encoded_bytes", encoded.len().to_string()));
    }
    Ok(plan)
}

fn is_observed_containment_relationship(relationship: &ObservedRelationshipRecord) -> bool {
    OBSERVED_CONTAINMENT_RELATIONSHIP_TYPES.contains(&relationship.relationship_type_id.as_str())
}

fn observed_containment_parents(
    elements: &[ObservedElementRecord],
    relationships: &[ObservedRelationshipRecord],
    snapshot: &SnapshotWitness,
    project_id: &ProjectId,
) -> Result<BTreeMap<V6Identity, V6Identity>, MachineError> {
    let element_ids = elements
        .iter()
        .map(|element| element.id.clone())
        .collect::<BTreeSet<_>>();
    let mut parents = BTreeMap::new();
    for relationship in relationships {
        if relationship.snapshot != *snapshot {
            return Err(invalid(format!(
                "as-built containment relationship {} disagrees on observation snapshot",
                relationship.id
            )));
        }
        if relationship.applicability.project_id != *project_id {
            return Err(invalid(format!(
                "as-built containment relationship {} disagrees on project identity",
                relationship.id
            )));
        }
        if !element_ids.contains(&relationship.source_element_id)
            || !element_ids.contains(&relationship.target_element_id)
        {
            return Err(invalid(format!(
                "as-built containment relationship {} references an unknown observed Element",
                relationship.id
            )));
        }
        if relationship.source_element_id == relationship.target_element_id {
            return Err(invalid(format!(
                "as-built containment relationship {} is self-referential",
                relationship.id
            )));
        }
        if parents
            .insert(
                relationship.target_element_id.clone(),
                relationship.source_element_id.clone(),
            )
            .is_some()
        {
            return Err(invalid(format!(
                "observed Element {} has multiple containment parents",
                relationship.target_element_id
            )));
        }
    }
    Ok(parents)
}

fn validate_observed_containment_paths(
    elements: &[ObservedElementRecord],
    observed_root_id: &V6Identity,
    parent_by_child: &BTreeMap<V6Identity, V6Identity>,
) -> Result<(), MachineError> {
    if let Some(parent) = parent_by_child.get(observed_root_id) {
        return Err(invalid(format!(
            "observed codebase root {observed_root_id} has containment parent {parent}"
        )));
    }
    for element in elements {
        if element.id == *observed_root_id {
            continue;
        }
        let mut current = element.id.clone();
        let mut visited = BTreeSet::new();
        while current != *observed_root_id {
            if !visited.insert(current.clone()) {
                return Err(invalid(format!(
                    "observed containment contains a cycle at {}",
                    element.id
                )));
            }
            current = parent_by_child.get(&current).cloned().ok_or_else(|| {
                invalid(format!(
                    "observed Element {} has no containment path to codebase root {}",
                    element.id, observed_root_id
                ))
            })?;
        }
    }
    Ok(())
}

fn selected_containment_parent(
    child_id: &V6Identity,
    selected_ids: &BTreeSet<V6Identity>,
    observed_root_id: &V6Identity,
    parent_by_child: &BTreeMap<V6Identity, V6Identity>,
) -> Result<(V6Identity, Vec<V6Identity>), MachineError> {
    let mut current = child_id.clone();
    let mut path_ids = vec![child_id.clone()];
    loop {
        let parent_id = parent_by_child.get(&current).cloned().ok_or_else(|| {
            invalid(format!(
                "observed Element {child_id} has no containment parent"
            ))
        })?;
        path_ids.push(parent_id.clone());
        if selected_ids.contains(&parent_id) {
            return Ok((parent_id, path_ids));
        }
        if parent_id == *observed_root_id {
            return Ok((parent_id, path_ids));
        }
        current = parent_id;
    }
}

fn select_elements(
    elements: Vec<elements_schema::ObservedElementRecord>,
    observed_root_id: &V6Identity,
    request: &AsBuiltBaselineRequest,
) -> Result<
    (
        Vec<elements_schema::ObservedElementRecord>,
        Vec<AsBuiltBaselineOmission>,
    ),
    MachineError,
> {
    let patterns = request
        .policy
        .source_scope
        .path_patterns
        .iter()
        .map(|pattern| {
            glob::Pattern::new(pattern.as_str()).map_err(|error| {
                invalid(format!(
                    "malformed as-built path pattern {pattern}: {error}"
                ))
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let mut selected = Vec::new();
    let mut omissions = Vec::new();
    for element in elements {
        if element.id == *observed_root_id {
            selected.push(element);
        } else if !request.include_element_kinds.is_empty()
            && !request
                .include_element_kinds
                .contains(&element.element_kind)
        {
            omissions.push(AsBuiltBaselineOmission {
                observed_element_id: element.id.to_string(),
                reason: "excluded_by_kind",
            });
        } else if !patterns.is_empty() && !element_matches_any_path_pattern(&element, &patterns) {
            omissions.push(AsBuiltBaselineOmission {
                observed_element_id: element.id.to_string(),
                reason: "excluded_by_path",
            });
        } else {
            selected.push(element);
        }
    }
    if selected.len() == 1 {
        return Err(invalid(
            "as-built selection matched no non-root observed elements",
        ));
    }
    Ok((selected, omissions))
}

fn element_matches_any_path_pattern(
    element: &elements_schema::ObservedElementRecord,
    patterns: &[glob::Pattern],
) -> bool {
    element.source_fragments.iter().any(|fragment| {
        patterns
            .iter()
            .any(|pattern| pattern.matches_path(Path::new(fragment.repo_relative_path.as_str())))
    }) || element.semantic_locator.as_ref().is_some_and(|locator| {
        !locator.repo_relative_path.is_empty()
            && patterns
                .iter()
                .any(|pattern| pattern.matches_path(Path::new(&locator.repo_relative_path)))
    })
}

fn selection_budget_error(
    message: &str,
    request: &AsBuiltBaselineRequest,
    selected_elements: usize,
    generated_assertions: usize,
    omissions: &[AsBuiltBaselineOmission],
) -> MachineError {
    let excluded_by_kind = omissions
        .iter()
        .filter(|omission| omission.reason == "excluded_by_kind")
        .count();
    let excluded_by_path = omissions
        .iter()
        .filter(|omission| omission.reason == "excluded_by_path")
        .count();
    invalid(message)
        .with_detail("selected_elements", selected_elements.to_string())
        .with_detail("generated_assertions", generated_assertions.to_string())
        .with_detail("assertion_budget", request.assertion_budget.to_string())
        .with_detail(
            "output_budget_bytes",
            request.output_budget_bytes.to_string(),
        )
        .with_detail("excluded_by_kind", excluded_by_kind.to_string())
        .with_detail("excluded_by_path", excluded_by_path.to_string())
}

fn planned_node(
    assertion_id: V6Identity,
    revision_id: V6Identity,
    request: &AsBuiltBaselineRequest,
    applicability: ApplicabilityContext,
    name: &str,
    kind: V6Identity,
) -> Result<PlannedArchitectureAssertion, MachineError> {
    let mut record = PlannedArchitectureAssertion {
        schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
        record_type: "planned_architecture_assertion".into(),
        id: revision_id,
        assertion_id,
        revision: 1,
        content_witness: zero_witness(),
        recorded_at: request.recorded_at.clone(),
        project_id: applicability.project_id.clone(),
        lifecycle: AssertionLifecycle::Proposed,
        applicability,
        provenance: V6Provenance {
            kind: V6ProvenanceKind::Derived,
            actor: V6Identity::new("elements:as-built-planner").expect("static identity"),
            authority_witness: None,
        },
        rationale: "structurally derived from the selected scaffold snapshot".into(),
        target: PlannedAssertionTarget::Node {
            name: V6Identity::new(name)
                .map_err(|error| invalid(format!("observed name: {error}")))?,
            description: None,
            element_kind: kind,
            direct_realization: DirectRealization::Permitted,
        },
        realization_work_refs: vec![],
        lifecycle_decision: None,
    };
    record.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone()))
            .map_err(|error| invalid(error.to_string()))?;
    Ok(record)
}

fn planned_placement(
    root_assertion_id: &V6Identity,
    child_assertion_id: V6Identity,
    request: &AsBuiltBaselineRequest,
    applicability: ApplicabilityContext,
) -> Result<PlannedArchitectureAssertion, MachineError> {
    let assertion_id = V6Identity::new(format!("{child_assertion_id}:membership"))
        .map_err(|error| invalid(format!("derive placement identity: {error}")))?;
    let mut record = PlannedArchitectureAssertion {
        schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
        record_type: "planned_architecture_assertion".into(),
        id: V6Identity::new(format!("{assertion_id}:revision:1"))
            .map_err(|error| invalid(format!("derive placement revision identity: {error}")))?,
        assertion_id,
        revision: 1,
        content_witness: zero_witness(),
        recorded_at: request.recorded_at.clone(),
        project_id: applicability.project_id.clone(),
        lifecycle: AssertionLifecycle::Proposed,
        applicability,
        provenance: V6Provenance {
            kind: V6ProvenanceKind::Derived,
            actor: V6Identity::new("elements:as-built-planner").expect("static identity"),
            authority_witness: None,
        },
        rationale: "structurally derived containment under the observed codebase root".into(),
        target: PlannedAssertionTarget::Placement {
            ancestor: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                planned_element_id: root_assertion_id.clone(),
            }),
            descendant: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                planned_element_id: child_assertion_id,
            }),
            match_semantics: PlacementMatch::Direct,
            composition_type_ids: vec![
                RelationshipTypeId::new("elements.core/semantic_member_of")
                    .expect("static relationship"),
            ],
            composition_family_id: None,
            allowed_intermediate_kinds: vec![],
            prohibited_intermediate_kinds: vec![],
        },
        realization_work_refs: vec![],
        lifecycle_decision: None,
    };
    record.content_witness =
        compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone()))
            .map_err(|error| invalid(error.to_string()))?;
    Ok(record)
}

fn as_built_basis(
    assertion: &PlannedArchitectureAssertion,
    mut observed_element_ids: Vec<V6Identity>,
    request: &AsBuiltBaselineRequest,
    snapshot: &SnapshotWitness,
) -> Result<AssertionBasisRecord, MachineError> {
    observed_element_ids.sort();
    observed_element_ids.dedup();
    let mut record = AssertionBasisRecord {
        schema_version: ASSERTION_BASIS_SCHEMA_VERSION.into(),
        record_type: "assertion_basis".into(),
        id: V6Identity::new(format!("basis:{}", assertion.id))
            .map_err(|error| invalid(error.to_string()))?,
        assertion_id: assertion.assertion_id.clone(),
        assertion_revision_id: assertion.id.clone(),
        content_witness: zero_witness(),
        recorded_at: request.recorded_at.clone(),
        basis: AssertionBasis::AsBuilt(Box::new(AsBuiltAssertionBasis {
            scaffold_snapshot: snapshot.clone(),
            derivation_policy_id: request.policy.policy_id.clone(),
            derivation_policy_version: request.policy.policy_version.clone(),
            source_scope: request.policy.source_scope.clone(),
            observed_element_ids,
        })),
    };
    record.content_witness = compute_assertion_basis_witness(&record).map_err(invalid)?;
    Ok(record)
}

fn validate_request(request: &AsBuiltBaselineRequest) -> Result<(), MachineError> {
    if request.schema_version != AS_BUILT_BASELINE_PLAN_SCHEMA_VERSION {
        return Err(invalid("unsupported as-built baseline request schema"));
    }
    if request.assertion_budget == 0 || request.assertion_budget > MAX_AS_BUILT_BASELINE_ASSERTIONS
    {
        return Err(invalid(format!(
            "as-built assertion budget must be in 1..={MAX_AS_BUILT_BASELINE_ASSERTIONS}"
        )));
    }
    if request.output_budget_bytes == 0
        || request.output_budget_bytes > DEFAULT_AS_BUILT_OUTPUT_BUDGET_BYTES
    {
        return Err(invalid(format!(
            "as-built output budget must be in 1..={DEFAULT_AS_BUILT_OUTPUT_BUDGET_BYTES}"
        )));
    }
    let mut kinds = request
        .include_element_kinds
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    kinds.sort();
    if kinds.windows(2).any(|values| values[0] == values[1]) {
        return Err(invalid("as-built include_element_kinds must be unique"));
    }
    Ok(())
}

fn decode_records(bytes: &[u8], path: &Path) -> Result<Vec<V6Record>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("{} is not UTF-8: {error}", path.display())))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line)
                .map_err(|error| invalid(format!("decode {}: {error}", path.display())))
        })
        .collect()
}

fn plan_witness(plan: &AsBuiltBaselinePlan) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(plan).map_err(|error| invalid(error.to_string()))?;
    if let serde_json::Value::Object(object) = &mut value {
        object.remove("plan_digest");
    }
    let bytes = serde_json::to_vec(&value).map_err(|error| invalid(error.to_string()))?;
    ContentWitness::new(format!(
        "sha256:{:x}",
        Sha256::digest(
            [
                b"elements.as-built-baseline-plan/1\0".as_slice(),
                bytes.as_slice()
            ]
            .concat()
        )
    ))
    .map_err(|error| invalid(error.to_string()))
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("valid witness")
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::{
        as_built_bootstrap::{AsBuiltBootstrapAttribution, plan_as_built_bootstrap},
        as_built_projection::{AsBuiltDivergence, project_as_built_baselines},
        assertion_basis_store::DEFAULT_ASSERTION_BASIS_STORE,
        atomic_intent_withdrawal::{
            ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION, AtomicIntentWithdrawalRequest,
            AtomicIntentWithdrawalSelection, apply_withdrawal, plan_withdrawal,
        },
        intent_set_add_root::plan_add_root,
        intent_set_replace::plan_replace,
        intent_set_transaction_gate::{
            DEFAULT_V6_AUTHORITY, IntentSetApplyInput, IntentSetDecisionInput, apply_approved,
            finalize_plan, record_decision, retain_plan, validate_plan,
        },
    };
    use elements_schema::{
        AssertionLifecycleDecision, AssertionLifecycleDecisionKind, DirectRealization,
        INTENT_SET_TRANSACTION_OPERATIONS, IntentSetDecisionDisposition, IntentSetEffectOperation,
        ObservedSourceFragment, PlannedAssertionTarget, V6Provenance, V6ProvenanceKind,
    };

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }
    fn request() -> AsBuiltBaselineRequest {
        AsBuiltBaselineRequest {
            schema_version: AS_BUILT_BASELINE_PLAN_SCHEMA_VERSION.into(),
            plan_id: id("baseline:demo"),
            root_assertion_id: id("assertion:root"),
            root_revision_id: id("assertion-revision:root:1"),
            recorded_at: id("2026-08-13T00:00:00Z"),
            policy: AsBuiltDerivationPolicy {
                policy_id: id("policy:structural"),
                policy_version: id("1.0"),
                source_scope: AssertionBasisScope {
                    scope_id: id("scope:repo"),
                    production_sources: id("include"),
                    tests: id("exclude"),
                    generated_code: id("exclude"),
                    third_party_code: id("exclude"),
                    unsupported_languages: id("omit"),
                    path_patterns: vec![],
                },
            },
            include_element_kinds: vec![],
            assertion_budget: MAX_AS_BUILT_BASELINE_ASSERTIONS,
            output_budget_bytes: DEFAULT_AS_BUILT_OUTPUT_BUDGET_BYTES,
        }
    }

    fn observations() -> Vec<V6Record> {
        let mut api = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .filter_map(|line| decode_v6_record(line).ok())
            .find_map(|record| match record {
                V6Record::ObservedElement(value) => Some(value),
                _ => None,
            })
            .unwrap();
        let mut root = api.clone();
        root.id = id("el:codebase");
        root.revision_id = id("observed-element:codebase:1");
        root.element_kind = id("codebase");
        root.name = Some("Codebase".into());
        root.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(root.clone())).unwrap();
        api.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(api.clone())).unwrap();
        vec![
            V6Record::ObservedElement(root.clone()),
            V6Record::ObservedElement(api.clone()),
            observed_relationship(
                "relationship:root-api",
                &root,
                &api,
                "elements.core/source_contains",
            ),
        ]
    }

    fn observed_relationship(
        relationship_id: &str,
        parent: &ObservedElementRecord,
        child: &ObservedElementRecord,
        relationship_type: &str,
    ) -> V6Record {
        let mut relationship = ObservedRelationshipRecord {
            schema_version: elements_schema::V6_SEMANTIC_GRAPH_SCHEMA_VERSION.into(),
            record_type: "observed_relationship".into(),
            id: id(relationship_id),
            revision_id: id(&format!("{relationship_id}:revision:1")),
            source_element_id: parent.id.clone(),
            target_element_id: child.id.clone(),
            relationship_type_id: RelationshipTypeId::new(relationship_type).unwrap(),
            relationship_definition_revision_id: None,
            relationship_definition_witness: None,
            content_witness: zero_witness(),
            snapshot: parent.snapshot.clone(),
            applicability: parent.applicability.clone(),
            provenance: parent.provenance.clone(),
            recorded_at: parent.recorded_at.clone(),
            extensions: BTreeMap::new(),
        };
        relationship.content_witness =
            compute_v6_content_witness(&V6Record::ObservedRelationship(relationship.clone()))
                .unwrap();
        V6Record::ObservedRelationship(relationship)
    }

    fn scoped_observations() -> Vec<V6Record> {
        let base = observations();
        let root = base
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.element_kind.as_str() == "codebase" => {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        let template = base
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.id != root.id => Some(value.clone()),
                _ => None,
            })
            .unwrap();
        let observed = |id_value: &str, kind: &str, path: &str| {
            let mut value = template.clone();
            value.id = id(id_value);
            value.revision_id = id(&format!("observed-element:{id_value}:1"));
            value.element_kind = id(kind);
            value.name = Some(id_value.into());
            value
                .semantic_locator
                .get_or_insert_with(Default::default)
                .repo_relative_path = path.into();
            value.source_fragments = (kind != "directory")
                .then(|| ObservedSourceFragment {
                    repo_relative_path: id(path),
                    language: id("rust"),
                    line_start: None,
                    line_end: None,
                    input_witness: ContentWitness::new(format!("sha256:{}", "b".repeat(64)))
                        .unwrap(),
                })
                .into_iter()
                .collect();
            value.content_witness =
                compute_v6_content_witness(&V6Record::ObservedElement(value.clone())).unwrap();
            value
        };
        let directory = observed("el:directory:src", "directory", "src/directory.marker");
        let file_lib = observed("el:file:lib", "file", "src/lib.rs");
        let function_lib = observed("el:function:lib", "function", "src/lib.rs");
        let file_test = observed("el:file:test", "file", "tests/lib.rs");
        vec![
            V6Record::ObservedElement(root.clone()),
            V6Record::ObservedElement(directory.clone()),
            V6Record::ObservedElement(file_lib.clone()),
            V6Record::ObservedElement(function_lib.clone()),
            V6Record::ObservedElement(file_test.clone()),
            observed_relationship(
                "relationship:root-directory",
                &root,
                &directory,
                "elements.core/source_contains",
            ),
            observed_relationship(
                "relationship:directory-file",
                &directory,
                &file_lib,
                "elements.core/source_contains",
            ),
            observed_relationship(
                "relationship:file-function",
                &file_lib,
                &function_lib,
                "elements.core/lexically_declares",
            ),
            observed_relationship(
                "relationship:root-test-file",
                &root,
                &file_test,
                "elements.core/source_contains",
            ),
        ]
    }

    fn observed_element(records: &[V6Record], element_id: &str) -> ObservedElementRecord {
        records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.id.as_str() == element_id => {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing observed element {element_id}"))
    }

    fn node_assertion_id(plan: &AsBuiltBaselinePlan, name: &str) -> V6Identity {
        plan.assertions
            .iter()
            .find_map(|assertion| match &assertion.target {
                PlannedAssertionTarget::Node {
                    name: node_name, ..
                } if node_name.as_str() == name => Some(assertion.assertion_id.clone()),
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing planned node {name}"))
    }

    fn placement_ancestor(plan: &AsBuiltBaselinePlan, descendant: &V6Identity) -> V6Identity {
        plan.assertions
            .iter()
            .find_map(|assertion| match &assertion.target {
                PlannedAssertionTarget::Placement {
                    ancestor: AssertionEndpoint::PlannedElement(ancestor),
                    descendant: AssertionEndpoint::PlannedElement(candidate),
                    ..
                } if candidate.planned_element_id == *descendant => {
                    Some(ancestor.planned_element_id.clone())
                }
                _ => None,
            })
            .unwrap_or_else(|| panic!("missing placement for {descendant}"))
    }

    fn placement_basis_ids(plan: &AsBuiltBaselinePlan, descendant: &V6Identity) -> Vec<V6Identity> {
        let placement = plan
            .assertions
            .iter()
            .find(|assertion| {
                matches!(
                    &assertion.target,
                    PlannedAssertionTarget::Placement {
                        descendant: AssertionEndpoint::PlannedElement(candidate),
                        ..
                    } if candidate.planned_element_id == *descendant
                )
            })
            .unwrap();
        match &plan
            .basis_records
            .iter()
            .find(|record| record.assertion_revision_id == placement.id)
            .unwrap()
            .basis
        {
            AssertionBasis::AsBuilt(basis) => basis.observed_element_ids.clone(),
            _ => panic!("placement basis is not as-built evidence"),
        }
    }

    fn assert_placement_endpoints_resolve(plan: &AsBuiltBaselinePlan) {
        let planned_ids = plan
            .assertions
            .iter()
            .map(|assertion| assertion.assertion_id.clone())
            .collect::<BTreeSet<_>>();
        for assertion in &plan.assertions {
            let PlannedAssertionTarget::Placement {
                ancestor: AssertionEndpoint::PlannedElement(ancestor),
                descendant: AssertionEndpoint::PlannedElement(descendant),
                ..
            } = &assertion.target
            else {
                continue;
            };
            assert!(planned_ids.contains(&ancestor.planned_element_id));
            assert!(planned_ids.contains(&descendant.planned_element_id));
        }
    }

    fn assert_invalid_without_writes(records: Vec<V6Record>, expected_message: &str) {
        let root = tempfile::tempdir().unwrap();
        let authority = root.path().join("authority.jsonl");
        let basis = root.path().join("basis.jsonl");
        fs::write(&authority, b"authority-before").unwrap();
        fs::write(&basis, b"basis-before").unwrap();
        let error = plan_from_observations(records, &request()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(
            error.message.contains(expected_message),
            "{} did not contain {expected_message:?}",
            error.message
        );
        assert_eq!(fs::read(authority).unwrap(), b"authority-before");
        assert_eq!(fs::read(basis).unwrap(), b"basis-before");
    }

    #[test]
    fn nested_scaffold_preserves_each_observed_ancestor_and_basis_path() {
        let plan = plan_from_observations(scoped_observations(), &request()).unwrap();
        let root = node_assertion_id(&plan, "Observed codebase");
        let directory = node_assertion_id(&plan, "el:directory:src");
        let file = node_assertion_id(&plan, "el:file:lib");
        let function = node_assertion_id(&plan, "el:function:lib");
        let test_file = node_assertion_id(&plan, "el:file:test");

        assert_eq!(placement_ancestor(&plan, &directory), root);
        assert_eq!(placement_ancestor(&plan, &file), directory);
        assert_eq!(placement_ancestor(&plan, &function), file);
        assert_eq!(placement_ancestor(&plan, &test_file), root);
        assert_eq!(
            placement_basis_ids(&plan, &function),
            vec![id("el:file:lib"), id("el:function:lib")]
        );
        assert_placement_endpoints_resolve(&plan);
    }

    #[test]
    fn selected_scope_compresses_through_omitted_ancestors_deterministically() {
        let mut selected_request = request();
        selected_request.include_element_kinds = vec![id("file"), id("function")];
        let first = plan_from_observations(scoped_observations(), &selected_request).unwrap();
        let second = plan_from_observations(scoped_observations(), &selected_request).unwrap();
        assert_eq!(first, second);

        let root = node_assertion_id(&first, "Observed codebase");
        let file = node_assertion_id(&first, "el:file:lib");
        let function = node_assertion_id(&first, "el:function:lib");
        let test_file = node_assertion_id(&first, "el:file:test");
        assert_eq!(placement_ancestor(&first, &file), root);
        assert_eq!(placement_ancestor(&first, &function), file);
        assert_eq!(placement_ancestor(&first, &test_file), root);
        assert!(first.omissions.iter().any(|omission| {
            omission.observed_element_id == "el:directory:src"
                && omission.reason == "excluded_by_kind"
        }));
        assert_placement_endpoints_resolve(&first);
    }

    #[test]
    fn dependency_relationships_do_not_change_planned_containment() {
        let baseline = plan_from_observations(scoped_observations(), &request()).unwrap();
        let mut values = scoped_observations();
        let root = observed_element(&values, "el:codebase");
        let function = observed_element(&values, "el:function:lib");
        values.push(observed_relationship(
            "relationship:root-depends-on-function",
            &root,
            &function,
            "elements.core/depends_on",
        ));
        assert_eq!(
            plan_from_observations(values, &request()).unwrap(),
            baseline
        );
    }

    #[test]
    fn malformed_containment_evidence_is_rejected_before_output() {
        let mut missing_parent = scoped_observations();
        missing_parent.retain(|record| {
            !matches!(
                record,
                V6Record::ObservedRelationship(value)
                    if value.id.as_str() == "relationship:directory-file"
            )
        });
        assert_invalid_without_writes(missing_parent, "no containment path");

        let mut duplicate_parent = scoped_observations();
        let root = observed_element(&duplicate_parent, "el:codebase");
        let file = observed_element(&duplicate_parent, "el:file:test");
        duplicate_parent.push(observed_relationship(
            "relationship:duplicate-root-test-file",
            &root,
            &file,
            "elements.core/source_contains",
        ));
        assert_invalid_without_writes(duplicate_parent, "multiple containment parents");

        let mut cycle = scoped_observations();
        let file = observed_element(&cycle, "el:file:lib");
        let directory = observed_element(&cycle, "el:directory:src");
        let V6Record::ObservedRelationship(root_directory) = cycle
            .iter_mut()
            .find(|record| {
                matches!(
                    record,
                    V6Record::ObservedRelationship(value)
                        if value.id.as_str() == "relationship:root-directory"
                )
            })
            .unwrap()
        else {
            unreachable!()
        };
        root_directory.source_element_id = file.id;
        root_directory.target_element_id = directory.id;
        assert_invalid_without_writes(cycle, "contains a cycle");

        let mut foreign_snapshot = scoped_observations();
        let V6Record::ObservedRelationship(relationship) = foreign_snapshot
            .iter_mut()
            .find(|record| {
                matches!(
                    record,
                    V6Record::ObservedRelationship(value)
                        if value.id.as_str() == "relationship:root-directory"
                )
            })
            .unwrap()
        else {
            unreachable!()
        };
        relationship.snapshot.snapshot_id = id("snapshot:foreign");
        assert_invalid_without_writes(foreign_snapshot, "observation snapshot");

        let mut foreign_project = scoped_observations();
        let V6Record::ObservedRelationship(relationship) = foreign_project
            .iter_mut()
            .find(|record| {
                matches!(
                    record,
                    V6Record::ObservedRelationship(value)
                        if value.id.as_str() == "relationship:root-directory"
                )
            })
            .unwrap()
        else {
            unreachable!()
        };
        relationship.applicability.project_id =
            elements_schema::ProjectId::new("project:foreign").unwrap();
        assert_invalid_without_writes(foreign_project, "project identity");
    }

    fn adoption_correspondence_history(
        assertion: &PlannedArchitectureAssertion,
        index: usize,
        selected_head: bool,
    ) -> Vec<V6Record> {
        let mut template = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .filter_map(|line| decode_v6_record(line).ok())
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value),
                _ => None,
            })
            .unwrap();
        template.correspondence_id = id(&format!("correspondence:adoption:{index}"));
        template.planned_assertion_id = assertion.assertion_id.clone();
        template.planned_assertion_revision_id = assertion.id.clone();
        template.planned_assertion_witness = assertion.content_witness.clone();
        template.input_witnesses = vec![assertion.content_witness.clone()];
        template.supersedes = None;
        template.content_witness = zero_witness();
        template.content_witness =
            compute_v6_content_witness(&V6Record::Correspondence(template.clone())).unwrap();

        let mut history = Vec::new();
        for revision in 1..=3 {
            let mut current = template.clone();
            current.revision = revision;
            current.revision_id = id(&format!(
                "correspondence-revision:adoption:{index}:{revision}"
            ));
            if revision == 3 && !selected_head {
                current.candidates.clear();
                current.selected_primary_element_id = None;
                current.confidence = None;
            }
            current.content_witness = zero_witness();
            current.content_witness =
                compute_v6_content_witness(&V6Record::Correspondence(current.clone())).unwrap();
            history.push(V6Record::Correspondence(current));
        }
        history
    }

    fn write_adoption_fixture(
        root: &std::path::Path,
        existing_root: &PlannedArchitectureAssertion,
        selected_head: bool,
    ) -> Vec<u8> {
        let mut records = vec![V6Record::PlannedAssertion(existing_root.clone())];
        for index in 0..3 {
            records.extend(adoption_correspondence_history(
                existing_root,
                index,
                selected_head,
            ));
        }
        let mut bytes = Vec::new();
        for record in records {
            serde_json::to_writer(&mut bytes, &record).unwrap();
            bytes.push(b'\n');
        }
        fs::create_dir_all(root.join(".elements")).unwrap();
        fs::write(root.join(DEFAULT_V6_AUTHORITY), &bytes).unwrap();
        bytes
    }

    fn configured_adoption_fixture(
        selected_head: bool,
    ) -> (
        tempfile::TempDir,
        AsBuiltBaselinePlan,
        AsBuiltBootstrapAttribution,
        V6Identity,
        Vec<u8>,
    ) {
        let root = tempfile::tempdir().unwrap();
        let mut replacement_request = request();
        replacement_request.root_assertion_id = id("assertion:adopted-root");
        replacement_request.root_revision_id = id("assertion-revision:adopted-root:1");
        let baseline = plan_from_observations(observations(), &replacement_request).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let mut existing = baseline.assertions[0].clone();
        existing.id = id("assertion-revision:transitional-root:1");
        existing.assertion_id = id("assertion:transitional-root");
        existing.lifecycle = AssertionLifecycle::Accepted;
        existing.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: actor.clone(),
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        existing.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(existing.clone())).unwrap();
        let before = write_adoption_fixture(root.path(), &existing, selected_head);
        (root, baseline, attribution, actor, before)
    }

    fn apply_bootstrap(
        root: &std::path::Path,
        baseline: &AsBuiltBaselinePlan,
        attribution: &AsBuiltBootstrapAttribution,
        actor: &V6Identity,
    ) -> crate::as_built_bootstrap::AsBuiltBootstrapPlan {
        let package = plan_as_built_bootstrap(root, baseline, attribution).unwrap();
        retain_plan(root, &package.v6_transaction).unwrap();
        record_decision(
            root,
            &package.v6_transaction,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: actor.clone(),
                reason: "reviewed complete as-built baseline".into(),
                decided_at: id("2026-08-13T12:01:00Z"),
            },
        )
        .unwrap();
        apply_approved(
            root,
            &package.v6_transaction,
            &IntentSetApplyInput {
                actor: actor.clone(),
                applied_at: id("2026-08-13T12:02:00Z"),
            },
        )
        .unwrap();
        package
    }

    fn assert_prospective_assertions(
        root: &std::path::Path,
        append_jsonl: &str,
    ) -> Vec<PlannedArchitectureAssertion> {
        let mut records = fs::read_to_string(root.join(DEFAULT_V6_AUTHORITY))
            .unwrap()
            .lines()
            .map(decode_v6_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        records.extend(
            append_jsonl
                .lines()
                .map(decode_v6_record)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
        );
        let assertions = records
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion) => Some(assertion),
                _ => None,
            })
            .collect::<Vec<_>>();
        elements_core::planned_assertions::RetainedAssertions::try_from_records(assertions.clone())
            .unwrap();
        assertions
    }

    fn assert_transaction_retained_conformance(
        root: &std::path::Path,
        plan: &elements_schema::IntentSetTransactionPlan,
    ) {
        let mut records = fs::read_to_string(root.join(DEFAULT_V6_AUTHORITY))
            .unwrap_or_default()
            .lines()
            .map(decode_v6_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap();
        records.extend(
            plan.append_jsonl
                .lines()
                .map(decode_v6_record)
                .collect::<Result<Vec<_>, _>>()
                .unwrap(),
        );
        let assertions = records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion) => Some(assertion.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        elements_core::planned_assertions::RetainedAssertions::try_from_records(assertions)
            .unwrap();
        elements_core::correspondence::RetainedCorrespondences::try_from_records(records).unwrap();
    }

    #[test]
    fn plan_is_deterministic_rooted_and_does_not_require_authority_bytes() {
        let first = plan_from_observations(observations(), &request()).unwrap();
        let second = plan_from_observations(observations(), &request()).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.assertions.len(), 3);
        assert_eq!(first.basis_records.len(), 3);
        assert!(
            first
                .assertions
                .iter()
                .all(|value| value.lifecycle == AssertionLifecycle::Proposed)
        );
        assert!(
            first
                .assertions
                .iter()
                .any(|value| matches!(value.target, PlannedAssertionTarget::Placement { .. }))
        );
        assert!(
            first
                .basis_records
                .iter()
                .all(|value| matches!(value.basis, AssertionBasis::AsBuilt(_)))
        );
    }

    #[test]
    fn mixed_snapshots_are_rejected_before_a_plan_exists() {
        let mut values = observations();
        let V6Record::ObservedElement(value) = &mut values[1] else {
            unreachable!()
        };
        value.snapshot.snapshot_id = id("snapshot:other");
        value.content_witness =
            compute_v6_content_witness(&V6Record::ObservedElement(value.clone())).unwrap();
        assert!(
            plan_from_observations(values, &request())
                .unwrap_err()
                .message
                .contains("one exact observation snapshot")
        );
    }

    #[test]
    fn policy_bytes_are_part_of_the_source_bound_plan_digest() {
        let original = plan_from_observations(observations(), &request()).unwrap();
        let mut changed_request = request();
        changed_request.policy.policy_version = id("2.0");
        let changed = plan_from_observations(observations(), &changed_request).unwrap();
        assert_ne!(original.plan_digest, changed.plan_digest);
    }

    #[test]
    fn selection_scopes_directory_only_and_reports_kind_omissions() {
        let mut selected_request = request();
        selected_request.include_element_kinds = vec![id("directory")];
        selected_request.policy.source_scope.path_patterns = vec![];
        let plan = plan_from_observations(scoped_observations(), &selected_request).unwrap();
        assert_eq!(plan.assertions.len(), 3);
        assert_eq!(
            plan.omissions
                .iter()
                .map(|value| (value.observed_element_id.as_str(), value.reason))
                .collect::<Vec<_>>(),
            vec![
                ("el:file:lib", "excluded_by_kind"),
                ("el:file:test", "excluded_by_kind"),
                ("el:function:lib", "excluded_by_kind"),
            ]
        );
        assert!(plan.basis_records.iter().all(|record| match &record.basis {
            AssertionBasis::AsBuilt(basis) => basis.source_scope.path_patterns.is_empty(),
            _ => false,
        }));
    }

    #[test]
    fn selection_path_patterns_retain_root_and_change_the_digest() {
        let mut directory_only = request();
        directory_only.include_element_kinds = vec![id("directory")];
        directory_only.policy.source_scope.path_patterns = vec![];
        let directory_plan =
            plan_from_observations(scoped_observations(), &directory_only).unwrap();

        let mut source_slice = request();
        source_slice.include_element_kinds = vec![id("directory"), id("file"), id("function")];
        source_slice.policy.source_scope.path_patterns = vec![id("src/**")];
        let first = plan_from_observations(scoped_observations(), &source_slice).unwrap();
        let second = plan_from_observations(scoped_observations(), &source_slice).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.assertions.len(), 7);
        assert!(
            first
                .omissions
                .iter()
                .any(|value| value.observed_element_id == "el:file:test"
                    && value.reason == "excluded_by_path")
        );
        assert_ne!(directory_plan.plan_digest, first.plan_digest);
    }

    #[test]
    fn selection_budget_rejects_without_truncating() {
        let mut selected_request = request();
        selected_request.include_element_kinds = vec![id("directory"), id("file"), id("function")];
        selected_request.policy.source_scope.path_patterns = vec![];
        selected_request.assertion_budget = 3;
        let error = plan_from_observations(scoped_observations(), &selected_request).unwrap_err();
        assert!(error.message.contains("exceeds assertion budget"));
        assert_eq!(error.details.get("selected_elements"), Some(&"5".into()));
        assert_eq!(error.details.get("generated_assertions"), Some(&"9".into()));
    }

    #[test]
    fn output_budget_rejects_the_complete_plan() {
        let mut selected_request = request();
        selected_request.output_budget_bytes = 1;
        let error = plan_from_observations(observations(), &selected_request).unwrap_err();
        assert!(error.message.contains("exceeds output budget"));
        assert!(error.details.contains_key("encoded_bytes"));
    }

    #[test]
    fn bootstrap_package_is_reviewed_and_applied_with_matching_basis_records() {
        let root = tempfile::tempdir().unwrap();
        let baseline = plan_from_observations(observations(), &request()).unwrap();
        let actor = id("user:architect");
        let package = plan_as_built_bootstrap(
            root.path(),
            &baseline,
            &AsBuiltBootstrapAttribution {
                actor: actor.clone(),
                authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64)))
                    .unwrap(),
                decided_at: id("2026-08-13T12:00:00Z"),
                rationale: id("review:as-built-baseline"),
            },
        )
        .unwrap();
        assert_eq!(
            package.v6_transaction.operation,
            elements_schema::IntentSetTransactionOperation::Bootstrap
        );
        assert_eq!(package.basis_records.len(), baseline.assertions.len());
        retain_plan(root.path(), &package.v6_transaction).unwrap();
        record_decision(
            root.path(),
            &package.v6_transaction,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: actor.clone(),
                reason: "reviewed complete as-built baseline".into(),
                decided_at: id("2026-08-13T12:01:00Z"),
            },
        )
        .unwrap();
        apply_approved(
            root.path(),
            &package.v6_transaction,
            &IntentSetApplyInput {
                actor,
                applied_at: id("2026-08-13T12:02:00Z"),
            },
        )
        .unwrap();
        assert_eq!(
            fs::read_to_string(root.path().join(DEFAULT_V6_AUTHORITY))
                .unwrap()
                .lines()
                .count(),
            baseline.assertions.len()
        );
        assert_eq!(
            fs::read_to_string(root.path().join(DEFAULT_ASSERTION_BASIS_STORE))
                .unwrap()
                .lines()
                .count(),
            baseline.basis_records.len()
        );

        let observations_path = root.path().join(DEFAULT_OBSERVATIONS_OUTPUT);
        fs::create_dir_all(observations_path.parent().unwrap()).unwrap();
        let initial_observations = observations()
            .into_iter()
            .map(|record| serde_json::to_string(&record).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&observations_path, format!("{initial_observations}\n")).unwrap();
        let authority_before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        assert!(
            project_as_built_baselines(root.path())
                .unwrap()
                .iter()
                .all(|row| row.divergence == AsBuiltDivergence::Current)
        );

        let reduced_observations = observations()
            .into_iter()
            .take(1)
            .map(|record| serde_json::to_string(&record).unwrap())
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&observations_path, format!("{reduced_observations}\n")).unwrap();
        assert!(
            project_as_built_baselines(root.path())
                .unwrap()
                .iter()
                .any(|row| row.divergence == AsBuiltDivergence::Diverged)
        );
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            authority_before
        );
    }

    #[test]
    fn bootstrap_attaches_basis_to_matching_accepted_root_without_reappending_it() {
        let root = tempfile::tempdir().unwrap();
        let baseline = plan_from_observations(observations(), &request()).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let mut existing = baseline.assertions[0].clone();
        let PlannedAssertionTarget::Node {
            name,
            description,
            direct_realization,
            ..
        } = &mut existing.target
        else {
            unreachable!("baseline root is a node assertion");
        };
        *name = id("HHP-Lab-as-built-intent-root");
        *description = Some("replacement semantic/codebase root".into());
        *direct_realization = DirectRealization::Required;
        existing.lifecycle = AssertionLifecycle::Accepted;
        existing.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: actor.clone(),
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        existing.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(existing.clone())).unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", serde_json::to_string(&existing).unwrap()),
        )
        .unwrap();

        let package = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap();
        assert!(
            package
                .v6_transaction
                .assertion_effects
                .iter()
                .any(|effect| {
                    effect.operation == IntentSetEffectOperation::AttachBasis
                        && effect.revision_id == existing.id
                        && effect.previous_content_witness == Some(existing.content_witness.clone())
                })
        );
        assert_eq!(package.basis_records.len(), baseline.basis_records.len());
        assert_eq!(
            package.v6_transaction.append_jsonl.lines().count(),
            baseline.assertions.len() - 1
        );
    }

    #[test]
    fn bootstrap_rejects_incompatible_same_id_basis_without_writes() {
        let root = tempfile::tempdir().unwrap();
        let baseline = plan_from_observations(observations(), &request()).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let mut existing = baseline.assertions[0].clone();
        existing.lifecycle = AssertionLifecycle::Accepted;
        existing.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor,
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        existing.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(existing.clone())).unwrap();
        let mut retained_basis = baseline.basis_records[0].clone();
        let elements_schema::AssertionBasis::AsBuilt(basis) = &mut retained_basis.basis else {
            unreachable!("baseline basis is as-built");
        };
        basis.observed_element_ids.push(id("el:other"));
        basis.observed_element_ids.sort();
        retained_basis.content_witness = compute_assertion_basis_witness(&retained_basis).unwrap();

        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", serde_json::to_string(&existing).unwrap()),
        )
        .unwrap();
        fs::write(
            root.path().join(DEFAULT_ASSERTION_BASIS_STORE),
            format!("{}\n", serde_json::to_string(&retained_basis).unwrap()),
        )
        .unwrap();
        let authority_before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        let basis_before = fs::read(root.path().join(DEFAULT_ASSERTION_BASIS_STORE)).unwrap();

        let error = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap_err();
        assert!(error.message.contains("same stable as-built root identity"));
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            authority_before
        );
        assert_eq!(
            fs::read(root.path().join(DEFAULT_ASSERTION_BASIS_STORE)).unwrap(),
            basis_before
        );
    }

    #[test]
    fn bootstrap_rejects_incompatible_same_id_root_without_writes() {
        let root = tempfile::tempdir().unwrap();
        let baseline = plan_from_observations(observations(), &request()).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let mut existing = baseline.assertions[0].clone();
        existing.applicability = serde_json::from_value(serde_json::json!({
            "project_id": "project:test",
            "semantic_plane": "elements.plane/source"
        }))
        .unwrap();
        existing.lifecycle = AssertionLifecycle::Accepted;
        existing.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: actor.clone(),
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        existing.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(existing.clone())).unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", serde_json::to_string(&existing).unwrap()),
        )
        .unwrap();
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();

        let error = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap_err();
        assert!(error.message.contains("same stable as-built root identity"));
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );
    }

    #[test]
    fn bootstrap_adopts_only_a_clean_transitional_root() {
        let root = tempfile::tempdir().unwrap();
        let mut replacement_request = request();
        replacement_request.root_assertion_id = id("assertion:as-built-root");
        replacement_request.root_revision_id = id("assertion-revision:as-built-root:1");
        replacement_request.plan_id = id("baseline:adopt");
        let baseline = plan_from_observations(observations(), &replacement_request).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let mut transitional = baseline.assertions[0].clone();
        transitional.id = id("assertion-revision:transitional-root:1");
        transitional.assertion_id = id("assertion:transitional-root");
        transitional.lifecycle = AssertionLifecycle::Accepted;
        transitional.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: actor.clone(),
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        transitional.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(transitional.clone())).unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", serde_json::to_string(&transitional).unwrap()),
        )
        .unwrap();

        let package = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap();
        let effects = &package.v6_transaction.assertion_effects;
        assert_eq!(
            effects
                .iter()
                .filter(|effect| {
                    effect.operation == IntentSetEffectOperation::AppendRevision
                        && effect.assertion_id == transitional.assertion_id
                })
                .count(),
            1
        );
        let appended_root = effects
            .iter()
            .find(|effect| {
                effect.operation == IntentSetEffectOperation::AppendNew
                    && effect.assertion_id == baseline.assertions[0].assertion_id
            })
            .unwrap();
        assert_eq!(appended_root.revision_id, baseline.assertions[0].id);
        assert!(appended_root.previous_revision_id.is_none());
        let superseded_root = package
            .v6_transaction
            .append_jsonl
            .lines()
            .map(decode_v6_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .into_iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(assertion)
                    if assertion.assertion_id == transitional.assertion_id =>
                {
                    Some(assertion)
                }
                _ => None,
            })
            .unwrap();
        assert_eq!(
            superseded_root
                .lifecycle_decision
                .as_ref()
                .and_then(|decision| decision.replacement_assertion_id.as_ref()),
            Some(&baseline.assertions[0].assertion_id)
        );
        assert!(
            package
                .basis_records
                .iter()
                .any(|basis| basis.assertion_revision_id == baseline.assertions[0].id)
        );
        assert_prospective_assertions(root.path(), &package.v6_transaction.append_jsonl);
        assert_eq!(
            package.v6_transaction.append_jsonl.lines().count(),
            baseline.assertions.len() + 1
        );
    }

    #[test]
    fn bootstrap_adoption_rejects_live_proposed_or_deferred_children_without_writes() {
        for lifecycle in [AssertionLifecycle::Proposed, AssertionLifecycle::Deferred] {
            let root = tempfile::tempdir().unwrap();
            let mut replacement_request = request();
            replacement_request.root_assertion_id = id("assertion:as-built-root");
            replacement_request.root_revision_id = id("assertion-revision:as-built-root:1");
            replacement_request.plan_id = id("baseline:adopt");
            let baseline = plan_from_observations(observations(), &replacement_request).unwrap();
            let actor = id("user:architect");
            let attribution = AsBuiltBootstrapAttribution {
                actor: actor.clone(),
                authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64)))
                    .unwrap(),
                decided_at: id("2026-08-13T12:00:00Z"),
                rationale: id("review:as-built-baseline"),
            };
            let mut transitional = baseline.assertions[0].clone();
            transitional.id = id("assertion-revision:transitional-root:1");
            transitional.assertion_id = id("assertion:transitional-root");
            transitional.lifecycle = AssertionLifecycle::Accepted;
            transitional.lifecycle_decision = Some(AssertionLifecycleDecision {
                kind: AssertionLifecycleDecisionKind::Acceptance,
                actor: actor.clone(),
                authority_witness: attribution.authority_witness.clone(),
                decided_at: attribution.decided_at.clone(),
                rationale: attribution.rationale.clone(),
                replacement_assertion_id: None,
            });
            transitional.content_witness =
                compute_v6_content_witness(&V6Record::PlannedAssertion(transitional.clone()))
                    .unwrap();

            let mut child = baseline.assertions[1].clone();
            child.lifecycle = lifecycle;
            child.lifecycle_decision = None;
            child.content_witness =
                compute_v6_content_witness(&V6Record::PlannedAssertion(child.clone())).unwrap();

            fs::create_dir_all(root.path().join(".elements")).unwrap();
            let authority = root.path().join(DEFAULT_V6_AUTHORITY);
            fs::write(
                &authority,
                format!(
                    "{}\n{}\n",
                    serde_json::to_string(&transitional).unwrap(),
                    serde_json::to_string(&child).unwrap()
                ),
            )
            .unwrap();
            let before = fs::read(&authority).unwrap();

            let error = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap_err();
            assert!(error.message.contains("no live child assertions"));
            assert_eq!(fs::read(&authority).unwrap(), before);
        }
    }

    #[test]
    fn bootstrap_adoption_uses_cleared_correspondence_heads_and_retains_history() {
        let (root, baseline, attribution, actor, prefix) = configured_adoption_fixture(false);
        let package = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap();
        assert_prospective_assertions(root.path(), &package.v6_transaction.append_jsonl);
        retain_plan(root.path(), &package.v6_transaction).unwrap();
        record_decision(
            root.path(),
            &package.v6_transaction,
            IntentSetDecisionInput {
                decision: IntentSetDecisionDisposition::Accept,
                actor: actor.clone(),
                reason: "reviewed cleared correspondence history".into(),
                decided_at: id("2026-08-13T12:01:00Z"),
            },
        )
        .unwrap();
        apply_approved(
            root.path(),
            &package.v6_transaction,
            &IntentSetApplyInput {
                actor,
                applied_at: id("2026-08-13T12:02:00Z"),
            },
        )
        .unwrap();

        let after = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        assert!(after.starts_with(&prefix));
        assert_eq!(
            std::str::from_utf8(&after)
                .unwrap()
                .lines()
                .filter(|line| line.contains("\"record_type\":\"correspondence_revision\""))
                .count(),
            9
        );
        let repeat = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap_err();
        assert!(repeat.message.contains("no uncovered assertions"));
    }

    #[test]
    fn bootstrap_adoption_rejects_selected_current_correspondence_without_writes() {
        let (root, baseline, attribution, _, before) = configured_adoption_fixture(true);
        let error = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap_err();
        assert!(error.message.contains("no live child assertions"));
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );
    }

    #[test]
    fn bootstrap_rejects_distinct_root_revision_identity_collision_without_writes() {
        let root = tempfile::tempdir().unwrap();
        let mut replacement_request = request();
        replacement_request.root_assertion_id = id("assertion:adopted-root");
        replacement_request.root_revision_id = id("assertion-revision:adopted-root:1");
        replacement_request.plan_id = id("baseline:adopt");
        let baseline = plan_from_observations(observations(), &replacement_request).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let mut transitional = baseline.assertions[0].clone();
        transitional.id = baseline.assertions[0].id.clone();
        transitional.assertion_id = id("assertion:transitional-root");
        transitional.lifecycle = AssertionLifecycle::Accepted;
        transitional.lifecycle_decision = Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor,
            authority_witness: attribution.authority_witness.clone(),
            decided_at: attribution.decided_at.clone(),
            rationale: attribution.rationale.clone(),
            replacement_assertion_id: None,
        });
        transitional.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(transitional.clone())).unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", serde_json::to_string(&transitional).unwrap()),
        )
        .unwrap();
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();

        let error = plan_as_built_bootstrap(root.path(), &baseline, &attribution).unwrap_err();
        assert!(
            error
                .message
                .contains("prospective planned assertion history")
        );
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );
    }

    #[test]
    fn bootstrap_allows_terminal_history_and_retained_basis_records() {
        let root = tempfile::tempdir().unwrap();
        let mut directory_request = request();
        directory_request.include_element_kinds = vec![id("directory")];
        let baseline = plan_from_observations(scoped_observations(), &directory_request).unwrap();
        let actor = id("user:architect");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:as-built-baseline"),
        };
        let first = apply_bootstrap(root.path(), &baseline, &attribution, &actor);

        let mut refinement_request = directory_request.clone();
        refinement_request.include_element_kinds =
            vec![id("directory"), id("file"), id("function")];
        let refinement =
            plan_from_observations(scoped_observations(), &refinement_request).unwrap();
        let addition = plan_as_built_bootstrap(root.path(), &refinement, &attribution).unwrap();
        assert_eq!(
            addition.v6_transaction.operation,
            elements_schema::IntentSetTransactionOperation::AsBuiltAddition
        );
        assert_eq!(addition.basis_records.len(), 6);

        let mut replacement_request = request();
        replacement_request.plan_id = id("baseline:replacement");
        replacement_request.root_assertion_id = id("assertion:replacement-root");
        replacement_request.root_revision_id = id("assertion-revision:replacement-root:1");
        let replacement = plan_from_observations(observations(), &replacement_request).unwrap();
        assert!(
            plan_as_built_bootstrap(root.path(), &baseline, &attribution)
                .unwrap_err()
                .message
                .contains("no uncovered assertions")
        );

        let accepted = fs::read_to_string(root.path().join(DEFAULT_V6_AUTHORITY))
            .unwrap()
            .lines()
            .map(decode_v6_record)
            .collect::<Result<Vec<_>, _>>()
            .unwrap()
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion) => Some(assertion),
                _ => None,
            })
            .collect::<Vec<_>>();
        let withdrawal = plan_withdrawal(
            root.path(),
            AtomicIntentWithdrawalRequest {
                schema_version: ATOMIC_INTENT_WITHDRAWAL_SCHEMA_VERSION.into(),
                withdrawals: accepted
                    .iter()
                    .enumerate()
                    .map(|(index, assertion)| AtomicIntentWithdrawalSelection {
                        assertion_id: assertion.assertion_id.clone(),
                        expected_revision_id: assertion.id.clone(),
                        expected_content_witness: assertion.content_witness.clone(),
                        revision_id: id(&format!("assertion-revision:retired:{index}:2")),
                        recorded_at: id("2026-08-13T12:03:00Z"),
                        provenance: V6Provenance {
                            kind: V6ProvenanceKind::Declared,
                            actor: actor.clone(),
                            authority_witness: None,
                        },
                        actor: actor.clone(),
                        authority_witness: ContentWitness::new(format!(
                            "sha256:{}",
                            "b".repeat(64)
                        ))
                        .unwrap(),
                        rationale: id("withdrawal:brownfield-reset"),
                    })
                    .collect(),
                expansion: vec![],
            },
        )
        .unwrap();
        apply_withdrawal(root.path(), &withdrawal).unwrap();

        let second = plan_as_built_bootstrap(root.path(), &replacement, &attribution).unwrap();
        assert_ne!(
            second.basis_source_content_witness,
            first.basis_source_content_witness
        );
        assert_eq!(
            fs::read_to_string(root.path().join(DEFAULT_ASSERTION_BASIS_STORE))
                .unwrap()
                .lines()
                .count(),
            first.basis_records.len()
        );
    }

    #[test]
    fn every_intent_set_planner_uses_the_shared_finalization_contract() {
        let add_root_repository = crate::intent_set_add_root::tests::authority_root();
        let add_root = plan_add_root(
            add_root_repository.path(),
            &crate::intent_set_add_root::tests::request(),
        )
        .unwrap();

        let replace_repository = tempfile::tempdir().unwrap();
        crate::intent_set_replace::tests::write_records(
            &replace_repository,
            &crate::intent_set_replace::tests::old_set(),
        );
        let replace = plan_replace(
            replace_repository.path(),
            &crate::intent_set_replace::tests::request(),
        )
        .unwrap();

        let bootstrap_repository = tempfile::tempdir().unwrap();
        let baseline = plan_from_observations(observations(), &request()).unwrap();
        let actor = id("user:conformance-reviewer");
        let attribution = AsBuiltBootstrapAttribution {
            actor: actor.clone(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            decided_at: id("2026-08-13T12:00:00Z"),
            rationale: id("review:planner-conformance"),
        };
        let bootstrap =
            plan_as_built_bootstrap(bootstrap_repository.path(), &baseline, &attribution)
                .unwrap()
                .v6_transaction;

        let addition_repository = tempfile::tempdir().unwrap();
        let mut directory_request = request();
        directory_request.include_element_kinds = vec![id("directory")];
        let directory_baseline =
            plan_from_observations(scoped_observations(), &directory_request).unwrap();
        apply_bootstrap(
            addition_repository.path(),
            &directory_baseline,
            &attribution,
            &actor,
        );
        let mut refinement_request = directory_request;
        refinement_request.include_element_kinds =
            vec![id("directory"), id("file"), id("function")];
        let refinement =
            plan_from_observations(scoped_observations(), &refinement_request).unwrap();
        let addition =
            plan_as_built_bootstrap(addition_repository.path(), &refinement, &attribution)
                .unwrap()
                .v6_transaction;

        let plans = [
            ("add_root", add_root_repository.path(), add_root),
            ("replace", replace_repository.path(), replace),
            ("bootstrap", bootstrap_repository.path(), bootstrap),
            ("as_built_addition", addition_repository.path(), addition),
        ];
        assert_eq!(
            plans
                .iter()
                .map(|(_, _, plan)| plan.operation)
                .collect::<Vec<_>>(),
            INTENT_SET_TRANSACTION_OPERATIONS
        );
        for (planner, repository, plan) in plans {
            validate_plan(&plan).unwrap();
            assert_transaction_retained_conformance(repository, &plan);
            assert!(plan.append_jsonl.ends_with('\n'));
            assert_eq!(
                plan.assertion_effects
                    .iter()
                    .map(|effect| &effect.revision_id)
                    .chain(
                        plan.correspondence_effects
                            .iter()
                            .map(|effect| &effect.revision_id)
                    )
                    .collect::<std::collections::BTreeSet<_>>(),
                plan.affected_revision_ids.iter().collect()
            );

            let mut malformed = plan.clone();
            malformed.assertion_effects[0].revision_content_witness =
                ContentWitness::new(format!("sha256:{}", "f".repeat(64))).unwrap();
            assert!(
                finalize_plan(malformed).is_err(),
                "{planner} bypassed finalization"
            );
        }
    }
}
