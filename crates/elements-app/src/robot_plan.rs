//! Stable, bounded projections of planned architecture intent.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::PathBuf,
};

use elements_core::{
    CompositionResolution, IntentContext, MappingResolution, PlannedResolution,
    PlannedResolutionState, ReconciliationCategory, ReconciliationFinding, ReconciliationState,
    intent, resolve_planned_elements,
};
use elements_schema::{
    IntentLifecycle, IntentRecord, MappingCardinality, MappingRequirement, PlannedSpecificity,
    Provenance, RealizationExpectation,
};
use serde::{Deserialize, Serialize};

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

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlannedNodeView {
    pub id: String,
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
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composition: Option<CompositionResolution>,
    pub mappings: Vec<MappingView>,
    pub mismatch_reasons: Vec<String>,
    pub conformance: PlanConformance,
    pub actionable: bool,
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
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PlanNodeResponse {
    pub status: &'static str,
    pub intent_path: PathBuf,
    pub node: PlannedNodeView,
    pub relationships: Vec<PlannedRelationshipView>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub advisories: Vec<PlanAdvisory>,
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
    };
    let resolutions = resolve_planned_elements(&context.model, records, &intent_context);
    let reconciliation = robot_reconcile::reconciliation(context, evaluation)?.result;
    let findings = reconciliation
        .findings
        .iter()
        .map(|finding| (finding.intent_id.as_str(), finding))
        .collect::<BTreeMap<_, _>>();
    let mut children = BTreeMap::<String, Vec<String>>::new();
    for record in records {
        if let IntentRecord::PlannedElement(element) = record
            && let Some(parent) = &element.parent_id
        {
            children
                .entry(parent.clone())
                .or_default()
                .push(element.common.id.clone());
        }
    }
    for ids in children.values_mut() {
        ids.sort();
    }
    let mut nodes = records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedElement(element) => {
                let resolution = resolutions.get(&element.common.id);
                let conformance = node_conformance(
                    element.lifecycle,
                    element.realization,
                    resolution,
                    &reconciliation.findings,
                    &element.common.id,
                );
                Some(PlannedNodeView {
                    id: element.common.id.clone(),
                    parent_id: element.parent_id.clone(),
                    child_ids: children.remove(&element.common.id).unwrap_or_default(),
                    name: element.name.clone(),
                    description: element.description.clone(),
                    specificity: element.specificity,
                    lifecycle: element.lifecycle,
                    realization: element.realization,
                    provenance: element.common.provenance,
                    confidence: element.common.confidence,
                    resolution_status: node_status(element.lifecycle, resolution),
                    observed_ids: resolution
                        .map_or_else(Vec::new, |value| value.observed_ids.clone()),
                    composition: resolution.and_then(|value| value.composition.clone()),
                    mappings: mapping_views(element, resolution),
                    mismatch_reasons: mismatch_reasons(
                        &reconciliation.findings,
                        &element.common.id,
                    ),
                    conformance,
                    actionable: conformance == PlanConformance::Gap,
                })
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    nodes.sort_by(|left, right| left.id.cmp(&right.id));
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
    Ok(Projection {
        nodes,
        relationships,
    })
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
    if lifecycle != IntentLifecycle::Accepted {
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
                PlannedResolutionState::Ambiguous => "ambiguous",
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
    if lifecycle != IntentLifecycle::Accepted
        || realization == RealizationExpectation::NotApplicable
    {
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
            | PlannedResolutionState::Partial
            | PlannedResolutionState::Conflict,
        ) => PlanConformance::Gap,
        Some(PlannedResolutionState::Matched | PlannedResolutionState::Composed) => {
            PlanConformance::Conforming
        }
        Some(PlannedResolutionState::Unmapped | PlannedResolutionState::Indeterminate) | None => {
            PlanConformance::Underspecified
        }
    }
}

fn relationship_conformance(
    lifecycle: IntentLifecycle,
    realization: RealizationExpectation,
    finding: Option<&ReconciliationFinding>,
) -> PlanConformance {
    if lifecycle != IntentLifecycle::Accepted
        || realization == RealizationExpectation::NotApplicable
    {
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
            ["plan:concept", "plan:future"]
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
        assert_eq!(
            deferred.nodes[0].resolution_status,
            "not_evaluated_lifecycle"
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
    fn inactive_lifecycles_never_emit_actionable_advisory() {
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
        assert_eq!(response.total, 0);
        assert!(response.advisories.is_empty());
        for id in ["plan:proposed", "plan:deferred", "plan:superseded"] {
            let detail = plan_node(&context, &IntentEvaluationOptions::default(), id).unwrap();
            assert!(!detail.node.actionable, "{id}");
            assert!(detail.advisories.is_empty(), "{id}");
        }
    }

    #[test]
    fn plan_status_reports_when_every_item_is_not_evaluated() {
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
        assert_eq!(response.status, "not_evaluated");
        assert_eq!(response.awaiting_review_count, 1);
        assert_eq!(response.reasons[0].code, "proposed_intent_awaiting_review");
        assert_eq!(response.actions[0].code, "review_lifecycle_promotion");
        assert!(response.actions[0].requires_human_approval);
        assert_eq!(response.nodes[0].conformance, PlanConformance::NotEvaluated);
        assert_eq!(
            plan_node(&context, &IntentEvaluationOptions::default(), "plan:later")
                .unwrap()
                .status,
            "not_evaluated"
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
        let fixture =
            std::path::Path::new(env!("CARGO_MANIFEST_DIR")).join("../../testdata/planned-intent");
        let context =
            DatasetContext::load(Some(&fixture.join("elements.scaffold.jsonl")), &fixture).unwrap();
        let response = plan(
            &context,
            &IntentEvaluationOptions::default(),
            &PlanOptions::default(),
        )
        .unwrap();
        assert_eq!(response.nodes.len(), 4);
        assert_eq!(response.relationships.len(), 1);
        assert_eq!(
            response.relationships[0].state,
            ReconciliationState::Satisfied
        );
        assert!(
            response.nodes.iter().any(|node| {
                node.id == "plan:application" && node.resolution_status == "unmapped"
            })
        );
        let package = response
            .nodes
            .iter()
            .find(|node| node.id == "plan:package")
            .unwrap();
        assert_eq!(package.mappings[0].status, "not_evaluated");
        assert!(package.mappings[0].observed_ids.is_empty());
        assert!(
            response
                .nodes
                .iter()
                .filter(|node| matches!(node.id.as_str(), "plan:api" | "plan:storage"))
                .all(|node| node.resolution_status == "matched")
        );
    }
}
