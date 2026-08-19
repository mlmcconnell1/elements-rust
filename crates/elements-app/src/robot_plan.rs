//! Stable, bounded projections of planned architecture intent.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    path::PathBuf,
};

use elements_core::{
    CompositionResolution, IntentContext, MappingResolution, PlannedResolution,
    PlannedResolutionState, RealizationFreshness, ReconciliationCategory, ReconciliationFinding,
    ReconciliationState, current_planned_elements, intent, live_planning_lifecycle,
    planned_revision_counts, resolve_planned_elements,
};
use elements_schema::{
    IntentLifecycle, IntentRecord, MappingCardinality, MappingRequirement, PlannedElementKind,
    PlannedLifecycleDecision, PlannedSpecificity, PrimaryRealizationDeclaration, Provenance,
    RealizationExpectation, RealizationWorkReference,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    DatasetContext, ErrorKind, MachineError,
    robot_reconcile::{self, IntentEvaluationOptions},
};

pub const DEFAULT_PLAN_LIMIT: usize = 200;
pub const MAX_PLAN_LIMIT: usize = 1_000;
pub const PRESERVE_BEAD_ADVISORY: &str = "preserve_bead_for_managed_change";
pub const PRESERVE_BEAD_MESSAGE: &str = "If a Bead is created and this gap is implemented, cite its ID in the resulting managed Element change bead_refs.";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanAdvisory {
    pub code: &'static str,
    pub message: &'static str,
}

/// Compatibility projection metadata for retained v5 intent. v5 records do
/// not contain a semantic/codebase root, so they remain readable for history
/// but are never reported as an active rooted set.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetProfile {
    pub lifecycle: &'static str,
    pub applicability: &'static str,
    pub roots: Vec<String>,
    pub top_level_constituents: Vec<String>,
    pub node_closure: Vec<String>,
    pub valid: bool,
    pub active: bool,
    pub issues: Vec<PlanAdvisory>,
}

fn legacy_intent_set_profile() -> IntentSetProfile {
    IntentSetProfile {
        lifecycle: "rootless",
        applicability: "indeterminate",
        roots: Vec::new(),
        top_level_constituents: Vec::new(),
        node_closure: Vec::new(),
        valid: false,
        active: false,
        issues: vec![PlanAdvisory {
            code: "rootless_legacy_intent",
            message: "retained v5 intent has no active semantic/codebase root; inspect history or migrate it through the reviewed root gate",
        }],
    }
}

#[derive(Clone, Debug)]
pub struct PlanOptions {
    pub offset: usize,
    pub limit: usize,
    pub parent_id: Option<String>,
    pub lifecycle: BTreeSet<IntentLifecycle>,
    pub specificity: BTreeSet<PlannedSpecificity>,
    pub mismatches_only: bool,
    pub actionable_only: bool,
}

impl Default for PlanOptions {
    fn default() -> Self {
        Self {
            offset: 0,
            limit: DEFAULT_PLAN_LIMIT,
            parent_id: None,
            lifecycle: BTreeSet::new(),
            specificity: BTreeSet::new(),
            mismatches_only: false,
            actionable_only: false,
        }
    }
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlanConformance {
    Conforming,
    Gap,
    Underspecified,
    NotEvaluated,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MappingEvidence {
    pub kind: &'static str,
    pub value: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MappingView {
    pub id: String,
    pub requirement: MappingRequirement,
    pub cardinality: MappingCardinality,
    pub status: String,
    pub observed_ids: Vec<String>,
    pub evidence: Vec<MappingEvidence>,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlanRevisionView {
    pub id: String,
    pub revision: u64,
    pub content_witness: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub recorded_at: String,
    pub provenance: Provenance,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PrimaryRealizationView {
    pub declaration: PrimaryRealizationDeclaration,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub binding_revision_id: String,
    pub status: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub observed_id: String,
    pub candidate_ids: Vec<String>,
    pub overlap_plan_ids: Vec<String>,
    pub freshness: String,
    pub applicability: String,
    pub reasons: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct SupportingEvidenceView {
    pub observed_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub observed_state_witness: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub role: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub rationale: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RealizationInputsView {
    pub planned_element_id: String,
    pub planned_revision_id: String,
    pub planned_content_witness: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub realization_binding_revision_id: String,
    pub scaffold_path: PathBuf,
    pub scaffold_content_witness: String,
    pub freshness: String,
    pub repository: String,
    pub branch: String,
    pub profile: String,
    pub environment: String,
    pub policy_intent_ids: Vec<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlannedNodeView {
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub schema_version: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan_kind: Option<PlannedElementKind>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_revision: Option<PlanRevisionView>,
    #[serde(skip_serializing_if = "is_zero_u64")]
    pub revision_count: u64,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub availability: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub parent_id: Option<String>,
    pub child_ids: Vec<String>,
    pub name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub description: String,
    pub specificity: PlannedSpecificity,
    pub lifecycle: IntentLifecycle,
    pub realization: RealizationExpectation,
    pub provenance: Provenance,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    pub resolution_status: String,
    pub observed_ids: Vec<String>,
    pub applicable: bool,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub applicability_state: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub primary_realization: Option<PrimaryRealizationView>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub authoritative_inputs: Option<RealizationInputsView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supporting_evidence: Vec<SupportingEvidenceView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub realization_work_refs: Vec<RealizationWorkReference>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub lifecycle_decisions: Vec<PlannedLifecycleDecision>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub supersedes: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub superseded_by: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composition: Option<CompositionResolution>,
    pub mappings: Vec<MappingView>,
    pub mismatch_reasons: Vec<String>,
    pub conformance: PlanConformance,
    pub actionable: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde callback receives fields by reference
const fn is_zero_u64(value: &u64) -> bool {
    *value == 0
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlannedRelationshipView {
    pub id: String,
    pub source_id: String,
    pub target_id: String,
    pub kind: elements_schema::PlannedRelationshipKind,
    pub lifecycle: IntentLifecycle,
    pub realization: RealizationExpectation,
    pub provenance: Provenance,
    pub state: ReconciliationState,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub mismatch_reason: String,
    pub observed_ids: Vec<String>,
    pub conformance: PlanConformance,
    pub actionable: bool,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanResponse {
    pub status: &'static str,
    pub intent_path: PathBuf,
    #[serde(skip_serializing_if = "is_zero")]
    pub awaiting_review_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<robot_reconcile::EvaluationReason>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<robot_reconcile::EvaluationAction>,
    pub total: usize,
    pub offset: usize,
    pub limit: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub next_offset: Option<usize>,
    pub nodes: Vec<PlannedNodeView>,
    pub relationships: Vec<PlannedRelationshipView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<PlanAdvisory>,
    pub intent_set: Option<IntentSetProfile>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanNodeResponse {
    pub status: &'static str,
    pub intent_path: PathBuf,
    pub node: PlannedNodeView,
    pub relationships: Vec<PlannedRelationshipView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<PlanAdvisory>,
    pub intent_set: Option<IntentSetProfile>,
}

/// Return the filtered planned hierarchy and planned relationships.
///
/// # Errors
/// Returns typed errors for invalid intent or an unreadable intent artifact.
pub fn plan(
    context: &DatasetContext,
    evaluation: &IntentEvaluationOptions,
    options: &PlanOptions,
) -> Result<PlanResponse, MachineError> {
    let (path, records) = read_intent(context)?;
    if records.is_empty() && !path.is_file() {
        return Ok(PlanResponse {
            status: "no_intent_loaded",
            intent_path: path,
            awaiting_review_count: 0,
            reasons: Vec::new(),
            actions: Vec::new(),
            total: 0,
            offset: options.offset,
            limit: bounded_limit(options.limit),
            truncated: false,
            next_offset: None,
            nodes: Vec::new(),
            relationships: Vec::new(),
            advisories: Vec::new(),
            intent_set: None,
        });
    }
    let projection = project(context, evaluation, &records)?;
    let status = projection_status(&projection.nodes, &projection.relationships);
    let (awaiting_review_count, reasons, actions) =
        robot_reconcile::evaluation_guidance(&records, status == "evaluated");
    let mut nodes = projection.nodes;
    let mut relationships = projection.relationships;
    nodes.retain(|node| {
        (options.parent_id.is_none()
            || options.parent_id.as_deref() == Some("") && node.parent_id.is_none()
            || node.parent_id.as_deref() == options.parent_id.as_deref())
            && (options.lifecycle.is_empty() || options.lifecycle.contains(&node.lifecycle))
            && (options.specificity.is_empty() || options.specificity.contains(&node.specificity))
            && (!options.mismatches_only || !node.mismatch_reasons.is_empty())
            && (!options.actionable_only || node.actionable)
    });
    if options.actionable_only {
        relationships.retain(|relationship| relationship.actionable);
    } else if options.mismatches_only {
        relationships
            .retain(|relationship| relationship.conformance != PlanConformance::Conforming);
    }
    let total = nodes.len();
    let limit = bounded_limit(options.limit);
    let start = options.offset.min(total);
    let end = start.saturating_add(limit).min(total);
    let truncated = end < total;
    let nodes = nodes[start..end].to_vec();
    let advisories =
        advisory_if(options.actionable_only && (!nodes.is_empty() || !relationships.is_empty()));
    Ok(PlanResponse {
        status,
        intent_path: path,
        awaiting_review_count,
        reasons,
        actions,
        total,
        offset: start,
        limit,
        truncated,
        next_offset: truncated.then_some(end),
        nodes,
        relationships,
        advisories,
        intent_set: Some(legacy_intent_set_profile()),
    })
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip_serializing_if requires &T
const fn is_zero(value: &usize) -> bool {
    *value == 0
}

/// Return one planned node and all planned relationships touching it.
///
/// # Errors
/// Returns `not_found` for an unknown planned element and typed intent errors.
pub fn plan_node(
    context: &DatasetContext,
    evaluation: &IntentEvaluationOptions,
    id: &str,
) -> Result<PlanNodeResponse, MachineError> {
    let (path, records) = read_intent(context)?;
    let projection = project(context, evaluation, &records)?;
    let status = projection_status(&projection.nodes, &projection.relationships);
    let node = projection
        .nodes
        .into_iter()
        .find(|node| node.id == id)
        .ok_or_else(|| {
            MachineError::new(
                ErrorKind::NotFound,
                format!("planned element does not exist: {id}"),
                false,
            )
            .with_detail("id", id)
        })?;
    let relationships: Vec<PlannedRelationshipView> = projection
        .relationships
        .into_iter()
        .filter(|relationship| relationship.source_id == id || relationship.target_id == id)
        .collect();
    let actionable = node.actionable
        || relationships
            .iter()
            .any(|relationship: &PlannedRelationshipView| relationship.actionable);
    Ok(PlanNodeResponse {
        status,
        intent_path: path,
        node,
        relationships,
        advisories: advisory_if(actionable),
        intent_set: Some(legacy_intent_set_profile()),
    })
}

fn advisory_if(include: bool) -> Vec<PlanAdvisory> {
    if include {
        vec![PlanAdvisory {
            code: PRESERVE_BEAD_ADVISORY,
            message: PRESERVE_BEAD_MESSAGE,
        }]
    } else {
        Vec::new()
    }
}

struct Projection {
    nodes: Vec<PlannedNodeView>,
    relationships: Vec<PlannedRelationshipView>,
}

struct PlanProjectionContext<'a> {
    dataset_path: &'a std::path::Path,
    intent_context: &'a IntentContext,
    records: &'a [IntentRecord],
    resolutions: &'a BTreeMap<String, PlannedResolution>,
    reconciliation: &'a elements_core::ReconciliationResult,
    revision_counts: &'a BTreeMap<String, u64>,
    scaffold_content_witness: &'a str,
    not_applicable: &'a BTreeSet<&'a str>,
}

fn projection_status(
    nodes: &[PlannedNodeView],
    relationships: &[PlannedRelationshipView],
) -> &'static str {
    if nodes
        .iter()
        .all(|node| node.conformance == PlanConformance::NotEvaluated)
        && relationships
            .iter()
            .all(|relationship| relationship.conformance == PlanConformance::NotEvaluated)
    {
        "not_evaluated"
    } else {
        "evaluated"
    }
}

fn project(
    context: &DatasetContext,
    evaluation: &IntentEvaluationOptions,
    records: &[IntentRecord],
) -> Result<Projection, MachineError> {
    let intent_context = IntentContext {
        repository: evaluation.repository.clone(),
        branch: evaluation.branch.clone(),
        profile: evaluation.profile.clone(),
        environment: evaluation.environment.clone(),
        scaffold_freshness: robot_reconcile::realization_freshness(context),
    };
    let resolutions = resolve_planned_elements(&context.model, records, &intent_context);
    let reconciliation = robot_reconcile::reconciliation(context, evaluation)?.result;
    let findings = reconciliation
        .findings
        .iter()
        .map(|finding| (finding.intent_id.as_str(), finding))
        .collect::<BTreeMap<_, _>>();
    let current_plans = current_planned_elements(records);
    let revision_counts = planned_revision_counts(records);
    let scaffold_content_witness = content_witness(&context.dataset_path)?;
    let not_applicable = reconciliation
        .not_applicable_intent_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let projection = PlanProjectionContext {
        dataset_path: &context.dataset_path,
        intent_context: &intent_context,
        records,
        resolutions: &resolutions,
        reconciliation: &reconciliation,
        revision_counts: &revision_counts,
        scaffold_content_witness: &scaffold_content_witness,
        not_applicable: &not_applicable,
    };
    let nodes = project_nodes(&current_plans, &projection);
    let relationships = project_relationships(records, &findings);
    Ok(Projection {
        nodes,
        relationships,
    })
}

fn project_nodes(
    current_plans: &BTreeMap<String, &elements_schema::PlannedElement>,
    projection: &PlanProjectionContext<'_>,
) -> Vec<PlannedNodeView> {
    let mut lifecycle_decisions = BTreeMap::<String, Vec<PlannedLifecycleDecision>>::new();
    for record in projection.records {
        if let IntentRecord::PlannedElement(element) = record
            && let Some(decision) = &element.lifecycle_decision
        {
            lifecycle_decisions
                .entry(element.stable_id().to_owned())
                .or_default()
                .push(decision.clone());
        }
    }
    let mut children = BTreeMap::<String, Vec<String>>::new();
    for element in current_plans.values() {
        if let Some(parent) = &element.parent_id {
            children
                .entry(parent.clone())
                .or_default()
                .push(element.stable_id().to_owned());
        }
    }
    for ids in children.values_mut() {
        ids.sort();
    }
    let mut nodes = current_plans
        .values()
        .map(|element| {
            let stable_id = element.stable_id();
            project_node(
                element,
                projection,
                children.remove(stable_id).unwrap_or_default(),
                lifecycle_decisions.remove(stable_id).unwrap_or_default(),
            )
        })
        .collect::<Vec<_>>();
    nodes.sort_by(|left, right| left.id.cmp(&right.id));
    nodes
}

fn project_node(
    element: &elements_schema::PlannedElement,
    projection: &PlanProjectionContext<'_>,
    child_ids: Vec<String>,
    lifecycle_decisions: Vec<PlannedLifecycleDecision>,
) -> PlannedNodeView {
    let stable_id = element.stable_id();
    let resolution = projection.resolutions.get(stable_id);
    let applicable = !projection.not_applicable.contains(stable_id);
    let reasons = mismatch_reasons(&projection.reconciliation.findings, stable_id);
    let conformance = node_conformance(
        element.lifecycle,
        element.realization,
        resolution,
        &projection.reconciliation.findings,
        stable_id,
    );
    let is_v5 = element.is_v5();
    PlannedNodeView {
        id: stable_id.to_owned(),
        schema_version: if is_v5 {
            element.common.schema_version.clone()
        } else {
            String::new()
        },
        plan_kind: is_v5.then_some(element.plan_kind).flatten(),
        current_revision: is_v5.then(|| PlanRevisionView {
            id: element.common.id.clone(),
            revision: element.revision,
            content_witness: element.content_witness.clone(),
            recorded_at: element.recorded_at.clone(),
            provenance: element.common.provenance,
        }),
        revision_count: if is_v5 {
            projection
                .revision_counts
                .get(stable_id)
                .copied()
                .unwrap_or_default()
        } else {
            0
        },
        availability: if is_v5 {
            "available".into()
        } else {
            String::new()
        },
        parent_id: element.parent_id.clone(),
        child_ids,
        name: element.name.clone(),
        description: element.description.clone(),
        specificity: element.specificity,
        lifecycle: element.lifecycle,
        realization: element.realization,
        provenance: element.common.provenance,
        confidence: element.common.confidence,
        resolution_status: node_status(element.lifecycle, resolution),
        observed_ids: resolution.map_or_else(Vec::new, |value| value.observed_ids.clone()),
        applicable,
        applicability_state: if is_v5 {
            if applicable {
                "applicable".into()
            } else {
                "not_applicable".into()
            }
        } else {
            String::new()
        },
        primary_realization: is_v5
            .then(|| primary_realization_view(element, resolution, applicable, &reasons))
            .flatten(),
        authoritative_inputs: is_v5.then(|| RealizationInputsView {
            planned_element_id: stable_id.to_owned(),
            planned_revision_id: element.common.id.clone(),
            planned_content_witness: element.content_witness.clone(),
            realization_binding_revision_id: element.realization_binding_revision_id.clone(),
            scaffold_path: projection.dataset_path.to_path_buf(),
            scaffold_content_witness: projection.scaffold_content_witness.to_owned(),
            freshness: freshness_name(projection.intent_context.scaffold_freshness).into(),
            repository: projection.intent_context.repository.clone(),
            branch: projection.intent_context.branch.clone(),
            profile: projection.intent_context.profile.clone(),
            environment: projection.intent_context.environment.clone(),
            policy_intent_ids: realization_policy_ids(projection.records, element),
        }),
        supporting_evidence: supporting_evidence_view(is_v5, resolution),
        realization_work_refs: element.realization_work_refs.clone(),
        lifecycle_decisions,
        supersedes: element.supersedes.clone(),
        superseded_by: element
            .lifecycle_decision
            .as_ref()
            .and_then(|decision| decision.replacement_id.clone())
            .into_iter()
            .collect(),
        composition: resolution.and_then(|value| value.composition.clone()),
        mappings: mapping_views(element, resolution),
        mismatch_reasons: reasons,
        conformance,
        actionable: conformance == PlanConformance::Gap,
    }
}

fn supporting_evidence_view(
    is_v5: bool,
    resolution: Option<&PlannedResolution>,
) -> Vec<SupportingEvidenceView> {
    if !is_v5 {
        return Vec::new();
    }
    resolution.map_or_else(Vec::new, |value| {
        value
            .supporting_observed_ids
            .iter()
            .map(|id| SupportingEvidenceView {
                observed_id: id.clone(),
                observed_state_witness: String::new(),
                role: String::new(),
                rationale: String::new(),
            })
            .collect()
    })
}

fn project_relationships(
    records: &[IntentRecord],
    findings: &BTreeMap<&str, &elements_core::ReconciliationFinding>,
) -> Vec<PlannedRelationshipView> {
    let mut relationships = records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedRelationship(value) => {
                let finding = findings.get(value.common.id.as_str()).copied();
                let conformance =
                    relationship_conformance(value.lifecycle, value.realization, finding);
                Some(PlannedRelationshipView {
                    id: value.common.id.clone(),
                    source_id: value.source_id.clone(),
                    target_id: value.target_id.clone(),
                    kind: value.kind,
                    lifecycle: value.lifecycle,
                    realization: value.realization,
                    provenance: value.common.provenance,
                    state: finding.map_or(ReconciliationState::Indeterminate, |item| item.state),
                    mismatch_reason: finding
                        .filter(|item| item.state != ReconciliationState::Satisfied)
                        .map_or_else(String::new, |item| item.reason.clone()),
                    observed_ids: finding.map_or_else(Vec::new, |item| item.observed_ids.clone()),
                    conformance,
                    actionable: conformance == PlanConformance::Gap,
                })
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    relationships.sort_by(|left, right| left.id.cmp(&right.id));
    relationships
}

fn content_witness(path: &std::path::Path) -> Result<String, MachineError> {
    let bytes = fs::read(path).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("read scaffold witness {}: {error}", path.display()),
            true,
        )
        .with_detail("path", path.display().to_string())
    })?;
    Ok(format!("sha256:{:x}", Sha256::digest(bytes)))
}

fn realization_policy_ids(
    records: &[IntentRecord],
    element: &elements_schema::PlannedElement,
) -> Vec<String> {
    let selected_layers = match &element.primary_realization {
        Some(PrimaryRealizationDeclaration::Selector { selector }) => selector
            .layers
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>(),
        _ => BTreeSet::new(),
    };
    records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::Layer(layer) if selected_layers.contains(layer.name.as_str()) => {
                Some(layer.common.id.clone())
            }
            IntentRecord::Applicability(applicability)
                if applicability
                    .intent_ids
                    .iter()
                    .any(|id| id == element.stable_id()) =>
            {
                Some(applicability.common.id.clone())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn primary_realization_view(
    element: &elements_schema::PlannedElement,
    resolution: Option<&PlannedResolution>,
    applicable: bool,
    reasons: &[String],
) -> Option<PrimaryRealizationView> {
    let declaration = element.primary_realization.clone()?;
    let status = if !applicable
        || matches!(
            element.lifecycle,
            IntentLifecycle::Withdrawn
                | IntentLifecycle::NotApplicable
                | IntentLifecycle::Superseded
        ) {
        "not_applicable"
    } else if !live_planning_lifecycle(element.lifecycle) {
        "not_evaluated"
    } else {
        match resolution.map(|value| value.state) {
            Some(PlannedResolutionState::Missing) => "missing",
            Some(PlannedResolutionState::Matched) => "realized",
            Some(PlannedResolutionState::Ambiguous) => "ambiguous",
            Some(PlannedResolutionState::Overlap) => "overlap",
            Some(PlannedResolutionState::Stale) => "stale",
            Some(
                PlannedResolutionState::Unmapped
                | PlannedResolutionState::Composed
                | PlannedResolutionState::Indeterminate
                | PlannedResolutionState::Partial
                | PlannedResolutionState::Conflict,
            )
            | None => "indeterminate",
        }
    };
    Some(PrimaryRealizationView {
        declaration,
        binding_revision_id: element.realization_binding_revision_id.clone(),
        status: status.into(),
        observed_id: resolution
            .filter(|value| value.state == PlannedResolutionState::Matched)
            .and_then(|value| value.observed_ids.first())
            .cloned()
            .unwrap_or_default(),
        candidate_ids: resolution.map_or_else(Vec::new, |value| value.observed_ids.clone()),
        overlap_plan_ids: resolution.map_or_else(Vec::new, |value| value.overlap_plan_ids.clone()),
        freshness: resolution
            .map_or("indeterminate", |value| freshness_name(value.freshness))
            .into(),
        applicability: if applicable {
            "applicable".into()
        } else {
            "not_applicable".into()
        },
        reasons: reasons.to_vec(),
    })
}

const fn freshness_name(freshness: RealizationFreshness) -> &'static str {
    match freshness {
        RealizationFreshness::Current => "current",
        RealizationFreshness::Stale => "stale",
        RealizationFreshness::Indeterminate => "indeterminate",
    }
}

fn mapping_views(
    element: &elements_schema::PlannedElement,
    resolution: Option<&PlannedResolution>,
) -> Vec<MappingView> {
    let resolved = resolution
        .map(|value| {
            value
                .mappings
                .iter()
                .map(|mapping| (mapping.mapping_id.as_str(), mapping))
                .collect::<BTreeMap<_, _>>()
        })
        .unwrap_or_default();
    let mut result = element
        .mappings
        .iter()
        .map(|mapping| {
            let resolution = resolved.get(mapping.id.as_str()).copied();
            MappingView {
                id: mapping.id.clone(),
                requirement: mapping.requirement,
                cardinality: mapping.cardinality,
                status: mapping_status(resolution),
                observed_ids: resolution.map_or_else(Vec::new, |value| value.observed_ids.clone()),
                evidence: mapping_evidence(mapping),
                rationale: mapping.rationale.clone(),
            }
        })
        .collect::<Vec<_>>();
    result.sort_by(|left, right| left.id.cmp(&right.id));
    result
}

fn mapping_status(resolution: Option<&MappingResolution>) -> String {
    resolution.map_or_else(
        || "not_evaluated".into(),
        |value| {
            if value.ambiguous {
                "ambiguous"
            } else if value.satisfied {
                "matched"
            } else if value.observed_ids.is_empty() {
                "missing"
            } else {
                "cardinality_mismatch"
            }
            .into()
        },
    )
}

fn mapping_evidence(mapping: &elements_schema::ObservedMapping) -> Vec<MappingEvidence> {
    let mut result = mapping
        .element_ids
        .iter()
        .map(|value| MappingEvidence {
            kind: "element_id",
            value: value.clone(),
        })
        .collect::<Vec<_>>();
    result.extend(
        mapping
            .semantic_locators
            .iter()
            .map(|locator| MappingEvidence {
                kind: "semantic_locator",
                value: serde_json::to_string(locator).expect("semantic locator serializes"),
            }),
    );
    if let Some(selector) = &mapping.selector {
        result.push(MappingEvidence {
            kind: "selector",
            value: serde_json::to_string(selector).expect("selector serializes"),
        });
    }
    result.sort_by(|left, right| {
        left.kind
            .cmp(right.kind)
            .then_with(|| left.value.cmp(&right.value))
    });
    result
}

fn node_status(lifecycle: IntentLifecycle, resolution: Option<&PlannedResolution>) -> String {
    if !live_planning_lifecycle(lifecycle) {
        return "not_evaluated_lifecycle".into();
    }
    resolution.map_or_else(
        || "not_applicable".into(),
        |value| {
            match value.state {
                PlannedResolutionState::Unmapped => "unmapped",
                PlannedResolutionState::Missing => "missing",
                PlannedResolutionState::Matched => "matched",
                PlannedResolutionState::Composed => "composed",
                PlannedResolutionState::Indeterminate => "indeterminate",
                PlannedResolutionState::Stale => "stale",
                PlannedResolutionState::Ambiguous => "ambiguous",
                PlannedResolutionState::Overlap => "overlap",
                PlannedResolutionState::Partial => "partial",
                PlannedResolutionState::Conflict => "conflict",
            }
            .into()
        },
    )
}

fn mismatch_reasons(findings: &[ReconciliationFinding], id: &str) -> Vec<String> {
    findings
        .iter()
        .filter(|finding| {
            finding.state != ReconciliationState::Satisfied
                && (finding.intent_id == id
                    || (finding.category == ReconciliationCategory::PlannedHierarchy
                        && finding.planned_ids.iter().any(|planned| planned == id)))
        })
        .map(|finding| finding.reason.clone())
        .filter(|reason| !reason.is_empty())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn node_conformance(
    lifecycle: IntentLifecycle,
    realization: RealizationExpectation,
    resolution: Option<&PlannedResolution>,
    findings: &[ReconciliationFinding],
    id: &str,
) -> PlanConformance {
    if !live_planning_lifecycle(lifecycle) || realization == RealizationExpectation::NotApplicable {
        return PlanConformance::NotEvaluated;
    }
    if findings.iter().any(|finding| {
        matches!(
            finding.state,
            ReconciliationState::Missing
                | ReconciliationState::Violated
                | ReconciliationState::Unexpected
        ) && (finding.intent_id == id || finding.planned_ids.iter().any(|planned| planned == id))
    }) {
        return PlanConformance::Gap;
    }
    match resolution.map(|value| value.state) {
        Some(
            PlannedResolutionState::Missing
            | PlannedResolutionState::Ambiguous
            | PlannedResolutionState::Overlap
            | PlannedResolutionState::Partial
            | PlannedResolutionState::Conflict,
        ) => PlanConformance::Gap,
        Some(PlannedResolutionState::Matched | PlannedResolutionState::Composed) => {
            PlanConformance::Conforming
        }
        Some(
            PlannedResolutionState::Unmapped
            | PlannedResolutionState::Indeterminate
            | PlannedResolutionState::Stale,
        )
        | None => PlanConformance::Underspecified,
    }
}

fn relationship_conformance(
    lifecycle: IntentLifecycle,
    realization: RealizationExpectation,
    finding: Option<&ReconciliationFinding>,
) -> PlanConformance {
    if !live_planning_lifecycle(lifecycle) || realization == RealizationExpectation::NotApplicable {
        return PlanConformance::NotEvaluated;
    }
    match finding.map(|value| value.state) {
        Some(ReconciliationState::Satisfied) => PlanConformance::Conforming,
        Some(
            ReconciliationState::Missing
            | ReconciliationState::Violated
            | ReconciliationState::Unexpected,
        ) => PlanConformance::Gap,
        Some(ReconciliationState::Indeterminate) | None => PlanConformance::Underspecified,
    }
}

fn bounded_limit(limit: usize) -> usize {
    if limit == 0 {
        DEFAULT_PLAN_LIMIT
    } else {
        limit.min(MAX_PLAN_LIMIT)
    }
}

fn read_intent(context: &DatasetContext) -> Result<(PathBuf, Vec<IntentRecord>), MachineError> {
    let path = robot_reconcile::intent_path(context);
    let report = match intent::read_file(&path) {
        Ok(report) => report,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            return Ok((path, Vec::new()));
        }
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!("read architecture intent {}: {error}", path.display()),
                true,
            )
            .with_detail("path", path.display().to_string()));
        }
    };
    if let Some(diagnostic) = report.diagnostics.first() {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid architecture intent {}:{}:{}: {}",
                path.display(),
                diagnostic.line,
                diagnostic.column,
                diagnostic.message
            ),
            false,
        )
        .with_detail("path", path.display().to_string())
        .with_detail("diagnostic_count", report.diagnostics.len().to_string()));
    }
    Ok((path, report.records))
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn context(root: &std::path::Path) -> DatasetContext {
        let dataset = root.join("elements.scaffold.jsonl");
        fs::write(
            &dataset,
            concat!(
                "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"app\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"contains\",\"parent\":\"pkg\",\"child\":\"file\",\"is_primary\":true}\n"
            ),
        )
        .unwrap();
        DatasetContext::load(Some(&dataset), root).unwrap()
    }

    fn write_plan(context: &DatasetContext) {
        fs::write(
            robot_reconcile::intent_path(context),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:concept\",\"provenance\":\"declared\",\"name\":\"Concept\",\"specificity\":\"conceptual\",\"lifecycle\":\"accepted\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:file\",\"provenance\":\"declared\",\"name\":\"File\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:concept\",\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:future\",\"provenance\":\"imported\",\"name\":\"Future\",\"specificity\":\"function\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"future\",\"element_ids\":[\"future\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:later\",\"provenance\":\"declared\",\"name\":\"Later\",\"specificity\":\"capability\",\"lifecycle\":\"deferred\"}\n"
            ),
        )
        .unwrap();
    }

    #[test]
    fn plan_is_bounded_filterable_and_exposes_mapping_evidence() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        write_plan(&context);
        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                limit: 1,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(response.total, 4);
        assert!(response.truncated);
        assert_eq!(response.next_offset, Some(1));

        let detail = plan_node(&context, &IntentEvaluationOptions::default(), "plan:file").unwrap();
        assert_eq!(detail.node.parent_id.as_deref(), Some("plan:concept"));
        assert_eq!(detail.node.resolution_status, "matched");
        assert_eq!(detail.node.mappings[0].status, "matched");
        assert_eq!(detail.node.mappings[0].evidence[0].kind, "element_id");
        assert_eq!(detail.node.provenance, Provenance::Declared);
        assert!(detail.advisories.is_empty());
    }

    #[test]
    fn v5_plan_projection_is_current_revisioned_singular_and_overlap_explicit() {
        let root = tempfile::tempdir().unwrap();
        let mut context = context(root.path());
        context.repository_root = Some(root.path().to_path_buf());
        fs::write(
            robot_reconcile::intent_path(&context),
            concat!(
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:1\",\"planned_element_id\":\"plan:api\",\"revision\":1,\"content_witness\":\"sha256:0000000000000000000000000000000000000000000000000000000000000000\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Old API\",\"specificity\":\"file\",\"lifecycle\":\"proposed\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"future\"},\"realization_binding_revision_id\":\"binding:api:1\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:2\",\"planned_element_id\":\"plan:api\",\"revision\":2,\"content_witness\":\"sha256:1111111111111111111111111111111111111111111111111111111111111111\",\"recorded_at\":\"2026-07-23T01:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"file\"},\"realization_binding_revision_id\":\"binding:api:2\",\"supporting_observed_evidence\":[{\"id\":\"package\",\"element_ids\":[\"pkg\"],\"rationale\":\"container\"}],\"realization_work_refs\":[{\"bead_ref\":{\"reference_version\":\"4.0\",\"provider\":\"beads\",\"record_kind\":\"issue\",\"native_id\":\"work:api\"},\"role\":\"realize\",\"rationale\":\"implement API\",\"provenance\":\"declared\",\"recorded_at\":\"2026-07-23T00:30:00Z\"}]}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:duplicate:1\",\"planned_element_id\":\"plan:duplicate\",\"revision\":1,\"content_witness\":\"sha256:2222222222222222222222222222222222222222222222222222222222222222\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Duplicate\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"file\"},\"realization_binding_revision_id\":\"binding:duplicate:1\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:retired:1\",\"planned_element_id\":\"plan:retired\",\"revision\":1,\"content_witness\":\"sha256:3333333333333333333333333333333333333333333333333333333333333333\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:test\",\"name\":\"Retired\",\"specificity\":\"file\",\"lifecycle\":\"withdrawn\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"lifecycle_decision\":{\"kind\":\"withdrawal\",\"rationale\":\"no implementation desired\",\"provenance\":\"declared\",\"recorded_at\":\"2026-07-23T00:00:00Z\"}}\n"
            ),
        )
        .unwrap();

        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions::default(),
        )
        .unwrap();
        assert_eq!(response.total, 3);
        let api = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:api")
            .unwrap();
        assert_eq!(api.schema_version, "elements.intent/3.0");
        assert_eq!(api.plan_kind, Some(PlannedElementKind::Concrete));
        assert_eq!(api.current_revision.as_ref().unwrap().revision, 2);
        assert_eq!(api.revision_count, 2);
        assert_eq!(api.resolution_status, "overlap");
        let primary = api.primary_realization.as_ref().unwrap();
        assert_eq!(primary.status, "overlap");
        assert!(primary.observed_id.is_empty());
        assert_eq!(primary.candidate_ids, ["file"]);
        assert_eq!(primary.overlap_plan_ids, ["plan:duplicate"]);
        assert_eq!(primary.freshness, "indeterminate");
        let inputs = api.authoritative_inputs.as_ref().unwrap();
        assert_eq!(inputs.planned_revision_id, "plan-revision:api:2");
        assert_eq!(inputs.realization_binding_revision_id, "binding:api:2");
        assert!(inputs.scaffold_content_witness.starts_with("sha256:"));
        assert_eq!(api.supporting_evidence[0].observed_id, "pkg");
        assert_eq!(
            api.realization_work_refs[0]
                .bead_ref
                .as_external()
                .native_id()
                .as_str(),
            "work:api"
        );
        assert_eq!(api.conformance, PlanConformance::Gap);

        let retired = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:retired")
            .unwrap();
        assert!(retired.primary_realization.is_none());
        assert_eq!(retired.lifecycle_decisions.len(), 1);
        assert_eq!(retired.conformance, PlanConformance::NotEvaluated);

        let encoded = serde_json::to_value(api).unwrap();
        assert_eq!(encoded["id"], "plan:api");
        assert_eq!(encoded["current_revision"]["id"], "plan-revision:api:2");
        assert_eq!(encoded["primary_realization"]["status"], "overlap");
    }

    #[test]
    fn mismatch_and_lifecycle_filters_are_deterministic() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        write_plan(&context);
        let mismatches = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                mismatches_only: true,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(
            mismatches
                .nodes
                .iter()
                .map(|node| node.id.as_str())
                .collect::<Vec<_>>(),
            ["plan:concept", "plan:future", "plan:later"]
        );
        assert!(mismatches.nodes.iter().any(|node| {
            node.mismatch_reasons
                .iter()
                .any(|reason| reason.contains("underspecified"))
        }));

        let actionable = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                actionable_only: true,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(actionable.nodes.len(), 1);
        assert_eq!(actionable.nodes[0].id, "plan:future");
        assert_eq!(actionable.nodes[0].conformance, PlanConformance::Gap);
        assert!(actionable.nodes[0].actionable);
        assert_eq!(actionable.advisories.len(), 1);
        assert_eq!(actionable.advisories[0].code, PRESERVE_BEAD_ADVISORY);
        assert_eq!(
            mismatches
                .nodes
                .iter()
                .find(|node| node.id == "plan:concept")
                .unwrap()
                .conformance,
            PlanConformance::Underspecified
        );

        let deferred = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                lifecycle: BTreeSet::from([IntentLifecycle::Deferred]),
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(deferred.nodes.len(), 1);
        assert!(deferred.advisories.is_empty());
        assert_eq!(deferred.nodes[0].resolution_status, "unmapped");
        assert_eq!(
            deferred.nodes[0].conformance,
            PlanConformance::Underspecified
        );
    }

    #[test]
    fn parent_filter_applies_before_pagination() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        write_plan(&context);
        let roots = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                parent_id: Some(String::new()),
                limit: 1,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(roots.total, 3);
        assert_eq!(roots.nodes.len(), 1);
        assert!(roots.nodes[0].parent_id.is_none());

        let children = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                parent_id: Some("plan:concept".into()),
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(children.total, 1);
        assert_eq!(children.nodes[0].id, "plan:file");
    }

    #[test]
    fn actionable_relationship_advises_list_and_touching_node_once() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        fs::write(
            robot_reconcile::intent_path(&context),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:file\",\"provenance\":\"declared\",\"name\":\"File\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:pkg\",\"provenance\":\"declared\",\"name\":\"Package\",\"specificity\":\"package\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"pkg\",\"element_ids\":[\"pkg\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_relationship\",\"id\":\"plan-rel:file-pkg\",\"provenance\":\"declared\",\"source_id\":\"plan:file\",\"target_id\":\"plan:pkg\",\"kind\":\"depends_on\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"observed_kinds\":[\"import\"]}\n"
            ),
        )
        .unwrap();
        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                actionable_only: true,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert!(response.nodes.is_empty());
        assert_eq!(response.relationships.len(), 1);
        assert!(response.relationships[0].actionable);
        assert_eq!(response.advisories.len(), 1);

        let detail = plan_node(&context, &IntentEvaluationOptions::default(), "plan:file").unwrap();
        assert!(!detail.node.actionable);
        assert!(detail.relationships[0].actionable);
        assert_eq!(detail.advisories.len(), 1);
    }

    #[test]
    fn live_unaccepted_lifecycles_are_actionable_while_terminal_history_is_not() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        fs::write(
            robot_reconcile::intent_path(&context),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:proposed\",\"provenance\":\"declared\",\"name\":\"Proposed\",\"specificity\":\"file\",\"lifecycle\":\"proposed\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"missing\",\"element_ids\":[\"missing:proposed\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:deferred\",\"provenance\":\"declared\",\"name\":\"Deferred\",\"specificity\":\"file\",\"lifecycle\":\"deferred\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"missing\",\"element_ids\":[\"missing:deferred\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:superseded\",\"provenance\":\"declared\",\"name\":\"Superseded\",\"specificity\":\"file\",\"lifecycle\":\"superseded\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"missing\",\"element_ids\":[\"missing:superseded\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:replacement\",\"provenance\":\"declared\",\"name\":\"Replacement\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"supersedes\":[\"plan:superseded\"],\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file\"]}]}\n"
            ),
        )
        .unwrap();
        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions {
                actionable_only: true,
                ..PlanOptions::default()
            },
        )
        .unwrap();
        assert_eq!(response.total, 2);
        assert_eq!(response.advisories.len(), 1);
        for id in ["plan:proposed", "plan:deferred"] {
            let detail = plan_node(&context, &IntentEvaluationOptions::default(), id).unwrap();
            assert!(detail.node.actionable, "{id}");
            assert_eq!(detail.advisories.len(), 1, "{id}");
        }
        let superseded = plan_node(
            &context,
            &IntentEvaluationOptions::default(),
            "plan:superseded",
        )
        .unwrap();
        assert!(!superseded.node.actionable);
        assert!(superseded.advisories.is_empty());
    }

    #[test]
    fn proposed_only_plan_is_evaluated_without_review_gate() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        fs::write(
            robot_reconcile::intent_path(&context),
            "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:later\",\"provenance\":\"declared\",\"name\":\"Later\",\"specificity\":\"capability\",\"lifecycle\":\"proposed\"}\n",
        )
        .unwrap();
        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions::default(),
        )
        .unwrap();
        assert_eq!(response.status, "evaluated");
        assert_eq!(response.awaiting_review_count, 0);
        assert!(response.reasons.is_empty());
        assert!(response.actions.is_empty());
        assert_eq!(
            response.nodes[0].conformance,
            PlanConformance::Underspecified
        );
        assert_eq!(
            plan_node(&context, &IntentEvaluationOptions::default(), "plan:later")
                .unwrap()
                .status,
            "evaluated"
        );
    }

    #[test]
    fn composed_parent_reports_child_derived_conformance() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        fs::write(
            robot_reconcile::intent_path(&context),
            concat!(
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:composed\",\"provenance\":\"declared\",\"name\":\"Composed\",\"specificity\":\"capability\",\"lifecycle\":\"accepted\",\"realization\":\"composed\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:child\",\"provenance\":\"declared\",\"name\":\"Child\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:composed\",\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file\"]}]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:concept\",\"provenance\":\"declared\",\"name\":\"Concept\",\"specificity\":\"conceptual\",\"lifecycle\":\"accepted\",\"realization\":\"unspecified\"}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:concept-child\",\"provenance\":\"declared\",\"name\":\"Concept child\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:concept\",\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file\"]}]}\n"
            ),
        )
        .unwrap();

        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions::default(),
        )
        .unwrap();
        let composed = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:composed")
            .unwrap();
        assert_eq!(composed.resolution_status, "composed");
        assert_eq!(composed.conformance, PlanConformance::Conforming);
        assert_eq!(composed.observed_ids, ["file"]);
        assert_eq!(
            composed.composition.as_ref().unwrap().satisfied_child_ids,
            ["plan:child"]
        );
        assert!(composed.mappings.is_empty());

        let concept = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:concept")
            .unwrap();
        assert_eq!(concept.resolution_status, "unmapped");
        assert_eq!(concept.conformance, PlanConformance::Underspecified);
        assert!(concept.composition.is_none());
    }

    #[test]
    fn tracked_planned_intent_fixture_is_valid_and_reconciles() {
        let source =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/planned-intent");
        let fixture = tempfile::tempdir().unwrap();
        fs::copy(
            source.join("elements.intent.jsonl"),
            fixture.path().join("elements.intent.jsonl"),
        )
        .unwrap();
        assert!(
            std::process::Command::new("git")
                .args(["init", "--quiet"])
                .arg(fixture.path())
                .status()
                .unwrap()
                .success()
        );
        fs::copy(
            source.join("elements.scaffold.jsonl"),
            fixture.path().join("elements.scaffold.jsonl"),
        )
        .unwrap();
        let context = DatasetContext::load(
            Some(&fixture.path().join("elements.scaffold.jsonl")),
            fixture.path(),
        )
        .unwrap();
        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions::default(),
        )
        .unwrap();
        assert_eq!(response.nodes.len(), 6);
        assert_eq!(response.relationships.len(), 1);
        assert_eq!(
            response.relationships[0].state,
            ReconciliationState::Indeterminate
        );
        let application = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:application")
            .unwrap();
        assert_eq!(application.resolution_status, "indeterminate");
        assert_eq!(application.conformance, PlanConformance::Underspecified);
        let package = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:package")
            .unwrap();
        assert_eq!(package.resolution_status, "indeterminate");
        assert_eq!(package.observed_ids, ["pkg:app"]);
        let api = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:api")
            .unwrap();
        assert_eq!(api.current_revision.as_ref().unwrap().revision, 2);
        assert!(
            response
                .nodes
                .iter()
                .filter(|node| matches!(node.id.as_str(), "plan:api" | "plan:storage"))
                .all(|node| node.resolution_status == "indeterminate")
        );
    }
}
