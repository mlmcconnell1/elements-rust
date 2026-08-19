//! Deterministic observed-versus-intended architecture reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    Dependency, Element, IntentLifecycle, IntentRecord, IntentSelector, LayerIntent,
    MappingCardinality, MappingRequirement, ObservedMapping, PlannedElement, PlannedElementKind,
    PlannedRelationship, PolicyEnforcement, PrimaryRealizationDeclaration, Provenance,
    RealizationExpectation, RelationshipDisposition, RelationshipRule, SourceTrace,
    SupportingObservedEvidence,
};
use serde::Serialize;

use crate::ArchitectureModel;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IntentContext {
    pub repository: String,
    pub branch: String,
    pub profile: String,
    pub environment: String,
    pub scaffold_freshness: RealizationFreshness,
}

#[derive(Clone, Copy, Debug, Default, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum RealizationFreshness {
    #[default]
    Current,
    Stale,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationState {
    Satisfied,
    Violated,
    Missing,
    Unexpected,
    Indeterminate,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReconciliationCategory {
    Boundary,
    Relationship,
    Ownership,
    UndeclaredRelationship,
    PlannedElement,
    PlannedHierarchy,
    PlannedRelationship,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedResolutionState {
    Unmapped,
    Missing,
    Matched,
    Composed,
    Indeterminate,
    Stale,
    Ambiguous,
    Overlap,
    Partial,
    Conflict,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MappingResolution {
    pub mapping_id: String,
    pub requirement: MappingRequirement,
    pub cardinality: MappingCardinality,
    pub observed_ids: Vec<String>,
    pub satisfied: bool,
    pub ambiguous: bool,
}

#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct CompositionResolution {
    pub required_child_ids: Vec<String>,
    pub satisfied_child_ids: Vec<String>,
    pub missing_child_ids: Vec<String>,
    pub indeterminate_child_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PlannedResolution {
    pub plan_id: String,
    pub revision_id: String,
    pub revision: u64,
    pub content_witness: String,
    pub realization_binding_revision_id: String,
    pub state: PlannedResolutionState,
    pub freshness: RealizationFreshness,
    pub observed_ids: Vec<String>,
    pub overlap_plan_ids: Vec<String>,
    pub supporting_observed_ids: Vec<String>,
    pub mappings: Vec<MappingResolution>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub composition: Option<CompositionResolution>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ReconciliationEvidence {
    pub kind: String,
    pub id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub source_id: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub target_id: String,
    pub provenance: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceTrace>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ReconciliationFinding {
    pub id: String,
    pub state: ReconciliationState,
    pub category: ReconciliationCategory,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub intent_id: String,
    pub message: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub reason: String,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub planned_ids: Vec<String>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub observed_ids: Vec<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enforcement: Option<PolicyEnforcement>,
    pub evidence: Vec<ReconciliationEvidence>,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ReconciliationSummary {
    pub satisfied: usize,
    pub violated: usize,
    pub missing: usize,
    pub unexpected: usize,
    pub indeterminate: usize,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct ReconciliationResult {
    pub findings: Vec<ReconciliationFinding>,
    pub summary: ReconciliationSummary,
    pub evaluated_intent_ids: Vec<String>,
    pub not_applicable_intent_ids: Vec<String>,
}

/// Whether a legacy planned record belongs to the implicit current live view.
///
/// The legacy intent format has no explicit view selector. Specification 8
/// therefore treats every nonterminal current head as comparable while
/// retaining terminal heads as presentation/history only.
#[must_use]
pub const fn live_planning_lifecycle(lifecycle: IntentLifecycle) -> bool {
    matches!(
        lifecycle,
        IntentLifecycle::Proposed | IntentLifecycle::Accepted | IntentLifecycle::Deferred
    )
}

/// Return one current planned record per stable living planned identity.
///
/// Legacy records have one effective revision. Specification 5.0 histories
/// select the greatest retained revision without discarding earlier records
/// from the canonical stream.
#[must_use]
pub fn current_planned_elements(records: &[IntentRecord]) -> BTreeMap<String, &PlannedElement> {
    let mut current = BTreeMap::<String, &PlannedElement>::new();
    for record in records {
        let IntentRecord::PlannedElement(plan) = record else {
            continue;
        };
        current
            .entry(plan.stable_id().to_owned())
            .and_modify(|prior| {
                if plan.revision > prior.revision {
                    *prior = plan;
                }
            })
            .or_insert(plan);
    }
    current
}

/// Count retained planned revisions by stable living identity.
#[must_use]
pub fn planned_revision_counts(records: &[IntentRecord]) -> BTreeMap<String, u64> {
    let mut counts = BTreeMap::new();
    for record in records {
        if let IntentRecord::PlannedElement(plan) = record {
            *counts.entry(plan.stable_id().to_owned()).or_default() += 1;
        }
    }
    counts
}

fn current_intent_records(records: &[IntentRecord]) -> Vec<&IntentRecord> {
    let current = current_planned_elements(records);
    records
        .iter()
        .filter(|record| match record {
            IntentRecord::PlannedElement(plan) => current
                .get(plan.stable_id())
                .is_some_and(|selected| selected.common.id == plan.common.id),
            _ => true,
        })
        .collect()
}

fn intent_identity(record: &IntentRecord) -> &str {
    match record {
        IntentRecord::PlannedElement(plan) => plan.stable_id(),
        _ => &record.common().id,
    }
}

/// Reconcile observed elements and dependency edges against applicable intent.
///
/// `changed_ids` provides an incremental result view. Evaluation remains global
/// so aggregate rules cannot change meaning; only findings whose evidence or
/// intent ID intersects the supplied set are returned.
#[must_use]
#[allow(clippy::too_many_lines)] // single orchestration preserves global policy and plan semantics
pub fn reconcile(
    model: &ArchitectureModel,
    records: &[IntentRecord],
    context: &IntentContext,
    changed_ids: Option<&BTreeSet<String>>,
) -> ReconciliationResult {
    let current_records = current_intent_records(records);
    let mut applicability = applicability(&current_records, context);
    let inactive_planned = current_records
        .iter()
        .filter_map(|record| match *record {
            IntentRecord::PlannedElement(value) if !live_planning_lifecycle(value.lifecycle) => {
                Some(value.stable_id())
            }
            IntentRecord::PlannedRelationship(value)
                if !live_planning_lifecycle(value.lifecycle) =>
            {
                Some(value.common.id.as_str())
            }
            _ => None,
        })
        .collect::<BTreeSet<_>>();
    applicability
        .evaluated
        .retain(|id| !inactive_planned.contains(id.as_str()));
    let layer_intents = current_records
        .iter()
        .filter_map(|record| match *record {
            IntentRecord::Layer(value) if applicability.applies(&value.common.id) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    let layers = element_layers(model, &layer_intents);
    let mut findings = Vec::new();
    let mut relationship_rules = Vec::new();
    let planned_elements = current_records
        .iter()
        .filter_map(|record| match *record {
            IntentRecord::PlannedElement(value)
                if applicability.applies(value.stable_id())
                    && live_planning_lifecycle(value.lifecycle) =>
            {
                Some((value.stable_id().to_owned(), value))
            }
            _ => None,
        })
        .collect::<BTreeMap<_, _>>();
    let planned_resolutions = resolve_planned_elements(model, records, context);

    for record in current_records {
        let id = intent_identity(record);
        if !applicability.applies(id) {
            continue;
        }
        match record {
            IntentRecord::IntendedBoundary(intent) => {
                findings.push(evaluate_boundary(model, intent, &layers));
            }
            IntentRecord::RelationshipRule(rule) => {
                relationship_rules.push(rule);
                findings.push(evaluate_relationship(model, rule, &layers));
            }
            IntentRecord::Ownership(intent) => {
                let subjects = matching_elements(model, &intent.subject, &layers);
                findings.push(finding(
                    if subjects.is_empty() {
                        ReconciliationState::Missing
                    } else {
                        ReconciliationState::Satisfied
                    },
                    ReconciliationCategory::Ownership,
                    &intent.common.id,
                    if subjects.is_empty() {
                        "ownership selector matched no observed elements"
                    } else {
                        "ownership intent has observed subjects"
                    },
                    None,
                    std::iter::once(intent_evidence(&intent.common))
                        .chain(subjects.into_iter().map(element_evidence))
                        .collect(),
                ));
            }
            IntentRecord::PlannedElement(plan) if live_planning_lifecycle(plan.lifecycle) => {
                let resolution = &planned_resolutions[plan.stable_id()];
                findings.push(evaluate_planned_element(
                    plan,
                    resolution,
                    model,
                    &planned_elements,
                    &planned_resolutions,
                ));
                if let Some(parent_id) = &plan.parent_id
                    && let (Some(parent), Some(parent_resolution)) = (
                        planned_elements.get(parent_id),
                        planned_resolutions.get(parent_id),
                    )
                    && let Some(hierarchy) = evaluate_planned_hierarchy(
                        model,
                        plan,
                        resolution,
                        parent,
                        parent_resolution,
                    )
                {
                    findings.push(hierarchy);
                }
            }
            IntentRecord::PlannedRelationship(relationship)
                if live_planning_lifecycle(relationship.lifecycle) =>
            {
                findings.push(evaluate_planned_relationship(
                    model,
                    relationship,
                    &planned_resolutions,
                ));
            }
            IntentRecord::Layer(_)
            | IntentRecord::Applicability(_)
            | IntentRecord::PlannedElement(_)
            | IntentRecord::PlannedRelationship(_) => {}
        }
    }

    if relationship_rules
        .iter()
        .any(|rule| rule.disposition == RelationshipDisposition::Allowed)
    {
        for dependency in model.dependencies() {
            if !relationship_rules
                .iter()
                .any(|rule| relationship_matches(model, dependency, rule, &layers))
            {
                findings.push(finding(
                    ReconciliationState::Unexpected,
                    ReconciliationCategory::UndeclaredRelationship,
                    "",
                    "observed relationship is not declared by an applicable allowed rule",
                    Some(PolicyEnforcement::Warning),
                    vec![dependency_evidence(dependency)],
                ));
            }
        }
    }

    findings.sort_by(|left, right| left.id.cmp(&right.id));
    findings.dedup_by(|left, right| left.id == right.id);
    if let Some(changed) = changed_ids {
        findings.retain(|finding| {
            changed.contains(&finding.intent_id)
                || finding.evidence.iter().any(|evidence| {
                    changed.contains(&evidence.id)
                        || changed.contains(&evidence.source_id)
                        || changed.contains(&evidence.target_id)
                })
        });
    }
    let summary = summarize(&findings);
    ReconciliationResult {
        findings,
        summary,
        evaluated_intent_ids: applicability.evaluated,
        not_applicable_intent_ids: applicability.not_applicable,
    }
}

struct Applicability {
    evaluated: Vec<String>,
    not_applicable: Vec<String>,
    active: BTreeSet<String>,
    controlled: BTreeSet<String>,
}

impl Applicability {
    fn applies(&self, id: &str) -> bool {
        !self.controlled.contains(id) || self.active.contains(id)
    }
}

fn applicability(records: &[&IntentRecord], context: &IntentContext) -> Applicability {
    let mut controlled = BTreeSet::new();
    let mut active = BTreeSet::new();
    for record in records {
        if let IntentRecord::Applicability(value) = record {
            controlled.extend(value.intent_ids.iter().cloned());
            if condition(&value.repositories, &context.repository)
                && condition(&value.branches, &context.branch)
                && condition(&value.profiles, &context.profile)
                && condition(&value.environments, &context.environment)
            {
                active.extend(value.intent_ids.iter().cloned());
            }
        }
    }
    let mut evaluated = Vec::new();
    let mut not_applicable = Vec::new();
    for record in records {
        if matches!(record, IntentRecord::Applicability(_)) {
            continue;
        }
        let id = intent_identity(record).to_owned();
        if !controlled.contains(&id) || active.contains(&id) {
            evaluated.push(id);
        } else {
            not_applicable.push(id);
        }
    }
    Applicability {
        evaluated,
        not_applicable,
        active,
        controlled,
    }
}

fn condition(patterns: &[String], value: &str) -> bool {
    patterns.is_empty() || patterns.iter().any(|pattern| glob(pattern, value))
}

fn element_layers(
    model: &ArchitectureModel,
    layers: &[&LayerIntent],
) -> BTreeMap<String, BTreeSet<String>> {
    let mut result = BTreeMap::new();
    for element in model.elements() {
        let mut assigned = BTreeSet::new();
        for layer in layers {
            if selector_matches(element, &layer.members, &BTreeSet::new(), true) {
                assigned.insert(layer.name.clone());
            }
        }
        result.insert(element.common.id.clone(), assigned);
    }
    result
}

fn evaluate_boundary(
    model: &ArchitectureModel,
    intent: &elements_schema::IntendedBoundary,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> ReconciliationFinding {
    let boundaries = matching_elements(model, &intent.boundary, layers);
    let members = matching_elements(model, &intent.members, layers);
    let boundary_ids = boundaries
        .iter()
        .map(|element| element.common.id.as_str())
        .collect::<BTreeSet<_>>();
    let outside = members
        .iter()
        .copied()
        .filter(|member| !has_ancestor(model, &member.common.id, &boundary_ids))
        .collect::<Vec<_>>();
    let state = if boundaries.is_empty() || members.is_empty() {
        ReconciliationState::Missing
    } else if outside.is_empty() {
        ReconciliationState::Satisfied
    } else {
        ReconciliationState::Violated
    };
    let mut evidence = vec![intent_evidence(&intent.common)];
    evidence.extend(boundaries.into_iter().map(element_evidence));
    evidence.extend(outside.into_iter().map(element_evidence));
    finding(
        state,
        ReconciliationCategory::Boundary,
        &intent.common.id,
        match state {
            ReconciliationState::Missing => {
                "boundary or member selector matched no observed elements"
            }
            ReconciliationState::Violated => "observed members exist outside the intended boundary",
            _ => "observed members are contained by the intended boundary",
        },
        Some(PolicyEnforcement::Error),
        evidence,
    )
}

fn has_ancestor(model: &ArchitectureModel, member: &str, boundaries: &BTreeSet<&str>) -> bool {
    if boundaries.contains(member) {
        return true;
    }
    let mut pending = vec![member.to_owned()];
    let mut visited = BTreeSet::new();
    while let Some(id) = pending.pop() {
        if !visited.insert(id.clone()) {
            continue;
        }
        for relation in model.presentation_parents(&id) {
            if boundaries.contains(relation.parent.as_str()) {
                return true;
            }
            pending.push(relation.parent.clone());
        }
    }
    false
}

fn evaluate_relationship(
    model: &ArchitectureModel,
    rule: &RelationshipRule,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> ReconciliationFinding {
    let matches = model
        .dependencies()
        .filter(|dependency| relationship_matches(model, dependency, rule, layers))
        .collect::<Vec<_>>();
    let state = match (rule.disposition, matches.is_empty()) {
        (RelationshipDisposition::Allowed, true) => ReconciliationState::Missing,
        (RelationshipDisposition::Allowed, false) | (RelationshipDisposition::Forbidden, true) => {
            ReconciliationState::Satisfied
        }
        (RelationshipDisposition::Forbidden, false) => ReconciliationState::Violated,
    };
    let mut evidence = vec![intent_evidence(&rule.common)];
    evidence.extend(matches.into_iter().map(dependency_evidence));
    finding(
        state,
        ReconciliationCategory::Relationship,
        &rule.common.id,
        match (rule.disposition, state) {
            (RelationshipDisposition::Allowed, ReconciliationState::Missing) => {
                "intended allowed relationship was not observed"
            }
            (RelationshipDisposition::Allowed, _) => "intended allowed relationship was observed",
            (RelationshipDisposition::Forbidden, ReconciliationState::Violated) => {
                "forbidden relationship was observed"
            }
            (RelationshipDisposition::Forbidden, _) => "no forbidden relationship was observed",
        },
        rule.enforcement,
        evidence,
    )
}

fn evaluate_planned_element(
    plan: &PlannedElement,
    resolution: &PlannedResolution,
    model: &ArchitectureModel,
    planned_elements: &BTreeMap<String, &PlannedElement>,
    planned_resolutions: &BTreeMap<String, PlannedResolution>,
) -> ReconciliationFinding {
    let (state, message) = match resolution.state {
        PlannedResolutionState::Unmapped => (
            ReconciliationState::Indeterminate,
            "planned element is deliberately underspecified".into(),
        ),
        PlannedResolutionState::Missing => (
            ReconciliationState::Missing,
            resolution.composition.as_ref().map_or_else(
                || "required planned-element mapping matched no observed implementation".into(),
                |composition| {
                    format!(
                        "composed planned element has missing required children: {}",
                        composition.missing_child_ids.join(", ")
                    )
                },
            ),
        ),
        PlannedResolutionState::Matched => (
            ReconciliationState::Satisfied,
            "planned element has a determinate observed implementation".into(),
        ),
        PlannedResolutionState::Composed => (
            ReconciliationState::Satisfied,
            "planned element is satisfied by all required child Elements".into(),
        ),
        PlannedResolutionState::Indeterminate => (
            ReconciliationState::Indeterminate,
            resolution.composition.as_ref().map_or_else(
                || "planned-element realization is indeterminate".into(),
                |composition| {
                    format!(
                        "composed planned element has indeterminate required children: {}",
                        composition.indeterminate_child_ids.join(", ")
                    )
                },
            ),
        ),
        PlannedResolutionState::Stale => (
            ReconciliationState::Indeterminate,
            "planned element retained a prior primary candidate, but scaffold freshness is stale"
                .into(),
        ),
        PlannedResolutionState::Ambiguous => (
            ReconciliationState::Indeterminate,
            "primary realization declaration matched more than one observed Element".into(),
        ),
        PlannedResolutionState::Overlap => (
            ReconciliationState::Indeterminate,
            format!(
                "observed Element is also claimed as primary realization by: {}",
                resolution.overlap_plan_ids.join(", ")
            ),
        ),
        PlannedResolutionState::Partial => (
            ReconciliationState::Indeterminate,
            "some required planned-element mappings are not satisfied".into(),
        ),
        PlannedResolutionState::Conflict => (
            ReconciliationState::Indeterminate,
            "planned-element mapping declarations resolve incompatibly".into(),
        ),
    };
    let mut evidence = vec![intent_evidence(&plan.common)];
    evidence.extend(
        resolution
            .observed_ids
            .iter()
            .filter_map(|id| model.element(id).map(element_evidence)),
    );
    if let Some(composition) = &resolution.composition {
        for child_id in &composition.required_child_ids {
            if let Some(child) = planned_elements.get(child_id) {
                evidence.push(composed_child_evidence(&child.common));
            }
            if let Some(child_resolution) = planned_resolutions.get(child_id) {
                evidence.extend(
                    child_resolution
                        .observed_ids
                        .iter()
                        .filter_map(|id| model.element(id).map(element_evidence)),
                );
            }
        }
    }
    finding(
        state,
        ReconciliationCategory::PlannedElement,
        plan.stable_id(),
        &message,
        None,
        evidence,
    )
}

fn evaluate_planned_hierarchy(
    model: &ArchitectureModel,
    child: &PlannedElement,
    child_resolution: &PlannedResolution,
    parent: &PlannedElement,
    parent_resolution: &PlannedResolution,
) -> Option<ReconciliationFinding> {
    if child_resolution.state != PlannedResolutionState::Matched
        || parent_resolution.state != PlannedResolutionState::Matched
        || child_resolution.observed_ids.is_empty()
        || parent_resolution.observed_ids.is_empty()
    {
        return None;
    }
    let parent_ids = parent_resolution
        .observed_ids
        .iter()
        .map(String::as_str)
        .collect::<BTreeSet<_>>();
    let outside = child_resolution
        .observed_ids
        .iter()
        .filter(|id| !has_ancestor(model, id, &parent_ids))
        .collect::<Vec<_>>();
    let state = if outside.is_empty() {
        ReconciliationState::Satisfied
    } else {
        ReconciliationState::Violated
    };
    let mut evidence = vec![
        intent_evidence(&child.common),
        intent_evidence(&parent.common),
    ];
    evidence.extend(
        child_resolution
            .observed_ids
            .iter()
            .filter_map(|id| model.element(id).map(element_evidence)),
    );
    finding(
        state,
        ReconciliationCategory::PlannedHierarchy,
        child.stable_id(),
        if outside.is_empty() {
            "mapped planned child is contained by its mapped planned parent"
        } else {
            "mapped planned child exists outside its mapped planned parent"
        },
        Some(PolicyEnforcement::Error),
        evidence,
    )
    .into()
}

fn evaluate_planned_relationship(
    model: &ArchitectureModel,
    relationship: &PlannedRelationship,
    resolutions: &BTreeMap<String, PlannedResolution>,
) -> ReconciliationFinding {
    let source = resolutions.get(&relationship.source_id);
    let target = resolutions.get(&relationship.target_id);
    let determinate = |resolution: Option<&PlannedResolution>| {
        resolution.is_some_and(|value| {
            matches!(
                value.state,
                PlannedResolutionState::Matched | PlannedResolutionState::Composed
            ) && !value.observed_ids.is_empty()
        })
    };
    let matches = if determinate(source) && determinate(target) {
        let source_ids = source
            .expect("checked")
            .observed_ids
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        let target_ids = target
            .expect("checked")
            .observed_ids
            .iter()
            .map(String::as_str)
            .collect::<BTreeSet<_>>();
        model
            .dependencies()
            .filter(|dependency| {
                has_ancestor(model, &dependency.source, &source_ids)
                    && has_ancestor(model, &dependency.target, &target_ids)
                    && relationship.observed_kinds.contains(&dependency.kind)
            })
            .collect::<Vec<_>>()
    } else {
        Vec::new()
    };
    let (state, message) = if relationship.realization != RealizationExpectation::Expected {
        (
            ReconciliationState::Indeterminate,
            "planned relationship makes no observed realization claim",
        )
    } else if !determinate(source) || !determinate(target) {
        (
            ReconciliationState::Indeterminate,
            "planned relationship endpoints do not have determinate observed mappings",
        )
    } else if matches.is_empty() {
        (
            ReconciliationState::Missing,
            "planned relationship was not observed",
        )
    } else {
        (
            ReconciliationState::Satisfied,
            "planned relationship was observed",
        )
    };
    let mut evidence = vec![intent_evidence(&relationship.common)];
    evidence.extend(matches.into_iter().map(dependency_evidence));
    finding(
        state,
        ReconciliationCategory::PlannedRelationship,
        &relationship.common.id,
        message,
        relationship.enforcement,
        evidence,
    )
}

fn relationship_matches(
    model: &ArchitectureModel,
    dependency: &Dependency,
    rule: &RelationshipRule,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> bool {
    rule.relationship_kinds.contains(&dependency.kind)
        && model.element(&dependency.source).is_some_and(|element| {
            selector_matches(
                element,
                &rule.sources,
                layers.get(&dependency.source).unwrap_or(&BTreeSet::new()),
                false,
            )
        })
        && model.element(&dependency.target).is_some_and(|element| {
            selector_matches(
                element,
                &rule.targets,
                layers.get(&dependency.target).unwrap_or(&BTreeSet::new()),
                false,
            )
        })
}

fn matching_elements<'a>(
    model: &'a ArchitectureModel,
    selector: &IntentSelector,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<&'a Element> {
    model
        .elements()
        .filter(|element| {
            selector_matches(
                element,
                selector,
                layers.get(&element.common.id).unwrap_or(&BTreeSet::new()),
                false,
            )
        })
        .collect()
}

/// Resolve a planned element only from its explicit observed mapping declarations.
///
/// Results and evidence are ordered by canonical IDs, independent of input order.
#[must_use]
pub fn resolve_planned_element(
    model: &ArchitectureModel,
    plan: &PlannedElement,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> PlannedResolution {
    resolve_planned_element_with_freshness(model, plan, layers, RealizationFreshness::Current)
}

fn resolve_planned_element_with_freshness(
    model: &ArchitectureModel,
    plan: &PlannedElement,
    layers: &BTreeMap<String, BTreeSet<String>>,
    freshness: RealizationFreshness,
) -> PlannedResolution {
    if plan.realization == RealizationExpectation::Composed {
        let mut resolution =
            empty_planned_resolution(plan, PlannedResolutionState::Indeterminate, freshness);
        resolution.composition = Some(CompositionResolution::default());
        return resolution;
    }
    if plan.is_v5() {
        let supporting_observed_ids = plan
            .supporting_observed_evidence
            .iter()
            .flat_map(|evidence| resolve_supporting_evidence(model, evidence, layers))
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect();
        let observed_ids = plan
            .primary_realization
            .as_ref()
            .map_or_else(Vec::new, |declaration| {
                resolve_primary_declaration(model, declaration, layers)
            });
        let state = match observed_ids.len() {
            0 => PlannedResolutionState::Missing,
            1 if freshness == RealizationFreshness::Current => PlannedResolutionState::Matched,
            1 if freshness == RealizationFreshness::Stale => PlannedResolutionState::Stale,
            1 => PlannedResolutionState::Indeterminate,
            _ => PlannedResolutionState::Ambiguous,
        };
        return PlannedResolution {
            plan_id: plan.stable_id().to_owned(),
            revision_id: plan.common.id.clone(),
            revision: plan.revision,
            content_witness: plan.content_witness.clone(),
            realization_binding_revision_id: plan.realization_binding_revision_id.clone(),
            state,
            freshness,
            observed_ids,
            overlap_plan_ids: Vec::new(),
            supporting_observed_ids,
            mappings: Vec::new(),
            composition: None,
        };
    }
    if plan.realization != RealizationExpectation::Expected || plan.mappings.is_empty() {
        return empty_planned_resolution(plan, PlannedResolutionState::Unmapped, freshness);
    }
    resolve_legacy_planned_element(model, plan, layers, freshness)
}

fn resolve_legacy_planned_element(
    model: &ArchitectureModel,
    plan: &PlannedElement,
    layers: &BTreeMap<String, BTreeSet<String>>,
    freshness: RealizationFreshness,
) -> PlannedResolution {
    let mut resolutions = plan
        .mappings
        .iter()
        .map(|mapping| resolve_mapping(model, mapping, layers))
        .collect::<Vec<_>>();
    resolutions.sort_by(|left, right| left.mapping_id.cmp(&right.mapping_id));
    let required = resolutions
        .iter()
        .filter(|mapping| mapping.requirement == MappingRequirement::Required)
        .collect::<Vec<_>>();
    let any_ambiguous = required.iter().any(|mapping| mapping.ambiguous);
    let satisfied_count = required.iter().filter(|mapping| mapping.satisfied).count();
    let nonempty = required
        .iter()
        .filter(|mapping| !mapping.observed_ids.is_empty())
        .map(|mapping| {
            mapping
                .observed_ids
                .iter()
                .cloned()
                .collect::<BTreeSet<_>>()
        })
        .collect::<Vec<_>>();
    let conflict = nonempty.iter().enumerate().any(|(index, left)| {
        nonempty[index + 1..]
            .iter()
            .any(|right| left.is_disjoint(right))
    });
    let state = if conflict {
        PlannedResolutionState::Conflict
    } else if any_ambiguous {
        PlannedResolutionState::Ambiguous
    } else if required.is_empty() || satisfied_count == required.len() {
        PlannedResolutionState::Matched
    } else if satisfied_count == 0 {
        PlannedResolutionState::Missing
    } else {
        PlannedResolutionState::Partial
    };
    let observed_ids = resolutions
        .iter()
        .flat_map(|mapping| mapping.observed_ids.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    PlannedResolution {
        plan_id: plan.stable_id().to_owned(),
        revision_id: plan.common.id.clone(),
        revision: plan.revision,
        content_witness: plan.content_witness.clone(),
        realization_binding_revision_id: plan.realization_binding_revision_id.clone(),
        state,
        freshness,
        observed_ids,
        overlap_plan_ids: Vec::new(),
        supporting_observed_ids: Vec::new(),
        mappings: resolutions,
        composition: None,
    }
}

fn empty_planned_resolution(
    plan: &PlannedElement,
    state: PlannedResolutionState,
    freshness: RealizationFreshness,
) -> PlannedResolution {
    PlannedResolution {
        plan_id: plan.stable_id().to_owned(),
        revision_id: plan.common.id.clone(),
        revision: plan.revision,
        content_witness: plan.content_witness.clone(),
        realization_binding_revision_id: plan.realization_binding_revision_id.clone(),
        state,
        freshness,
        observed_ids: Vec::new(),
        overlap_plan_ids: Vec::new(),
        supporting_observed_ids: Vec::new(),
        mappings: Vec::new(),
        composition: None,
    }
}

fn resolve_primary_declaration(
    model: &ArchitectureModel,
    declaration: &PrimaryRealizationDeclaration,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let observed = match declaration {
        PrimaryRealizationDeclaration::ElementId { element_id } => model
            .element(element_id)
            .map(|element| vec![element.common.id.clone()])
            .unwrap_or_default(),
        PrimaryRealizationDeclaration::SemanticLocator { semantic_locator } => model
            .elements_by_locator(semantic_locator)
            .into_iter()
            .map(|element| element.common.id.clone())
            .collect(),
        PrimaryRealizationDeclaration::Selector { selector } => {
            matching_elements(model, selector, layers)
                .into_iter()
                .map(|element| element.common.id.clone())
                .collect()
        }
    };
    observed
        .into_iter()
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect()
}

fn resolve_supporting_evidence(
    model: &ArchitectureModel,
    evidence: &SupportingObservedEvidence,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> Vec<String> {
    let mut observed = BTreeSet::new();
    observed.extend(
        evidence
            .element_ids
            .iter()
            .filter(|id| model.element(id).is_some())
            .cloned(),
    );
    for locator in &evidence.semantic_locators {
        observed.extend(
            model
                .elements_by_locator(locator)
                .into_iter()
                .map(|element| element.common.id.clone()),
        );
    }
    if let Some(selector) = &evidence.selector {
        observed.extend(
            matching_elements(model, selector, layers)
                .into_iter()
                .map(|element| element.common.id.clone()),
        );
    }
    observed.into_iter().collect()
}

/// Resolve every current live, applicable planned element with the same layer
/// and applicability semantics used by [`reconcile`].
#[must_use]
pub fn resolve_planned_elements(
    model: &ArchitectureModel,
    records: &[IntentRecord],
    context: &IntentContext,
) -> BTreeMap<String, PlannedResolution> {
    let current_records = current_intent_records(records);
    let applicability = applicability(&current_records, context);
    let layer_intents = current_records
        .iter()
        .filter_map(|record| match *record {
            IntentRecord::Layer(value) if applicability.applies(&value.common.id) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    let layers = element_layers(model, &layer_intents);
    let planned_elements = current_planned_elements(records);
    let mut children_by_parent = BTreeMap::<String, Vec<&PlannedElement>>::new();
    for plan in planned_elements.values() {
        if let Some(parent_id) = &plan.parent_id {
            children_by_parent
                .entry(parent_id.clone())
                .or_default()
                .push(plan);
        }
    }
    for children in children_by_parent.values_mut() {
        children.sort_by(|left, right| left.stable_id().cmp(right.stable_id()));
    }
    let mut resolved = BTreeMap::new();
    let mut visiting = BTreeSet::new();
    let evaluated_ids = planned_elements
        .values()
        .filter(|value| {
            live_planning_lifecycle(value.lifecycle) && applicability.applies(value.stable_id())
        })
        .map(|value| value.stable_id().to_owned())
        .collect::<Vec<_>>();
    for id in evaluated_ids
        .iter()
        .filter(|id| planned_elements[*id].realization != RealizationExpectation::Composed)
    {
        resolve_planned_element_tree(
            id,
            model,
            &layers,
            &planned_elements,
            &children_by_parent,
            &applicability,
            context.scaffold_freshness,
            &mut resolved,
            &mut visiting,
        );
    }
    apply_primary_overlap(&planned_elements, &mut resolved);
    for id in evaluated_ids
        .iter()
        .filter(|id| planned_elements[*id].realization == RealizationExpectation::Composed)
    {
        resolve_planned_element_tree(
            id,
            model,
            &layers,
            &planned_elements,
            &children_by_parent,
            &applicability,
            context.scaffold_freshness,
            &mut resolved,
            &mut visiting,
        );
    }
    resolved
}

#[allow(clippy::too_many_arguments)]
fn resolve_planned_element_tree(
    id: &str,
    model: &ArchitectureModel,
    layers: &BTreeMap<String, BTreeSet<String>>,
    planned_elements: &BTreeMap<String, &PlannedElement>,
    children_by_parent: &BTreeMap<String, Vec<&PlannedElement>>,
    applicability: &Applicability,
    freshness: RealizationFreshness,
    resolved: &mut BTreeMap<String, PlannedResolution>,
    visiting: &mut BTreeSet<String>,
) -> PlannedResolution {
    if let Some(resolution) = resolved.get(id) {
        return resolution.clone();
    }
    let plan = planned_elements[id];
    if plan.realization != RealizationExpectation::Composed {
        let resolution = resolve_planned_element_with_freshness(model, plan, layers, freshness);
        resolved.insert(id.into(), resolution.clone());
        return resolution;
    }
    if !visiting.insert(id.into()) {
        let mut resolution =
            empty_planned_resolution(plan, PlannedResolutionState::Indeterminate, freshness);
        resolution.composition = Some(CompositionResolution::default());
        return resolution;
    }

    let children = children_by_parent
        .get(id)
        .into_iter()
        .flatten()
        .filter(|child| {
            child.lifecycle != IntentLifecycle::Superseded
                && child.realization != RealizationExpectation::NotApplicable
                && applicability.applies(child.stable_id())
        })
        .copied()
        .collect::<Vec<_>>();
    let mut composition = CompositionResolution::default();
    let mut observed_ids = BTreeSet::new();
    for child in children {
        composition
            .required_child_ids
            .push(child.stable_id().to_owned());
        if !live_planning_lifecycle(child.lifecycle) {
            composition
                .indeterminate_child_ids
                .push(child.stable_id().to_owned());
            continue;
        }
        let child_resolution = resolve_planned_element_tree(
            child.stable_id(),
            model,
            layers,
            planned_elements,
            children_by_parent,
            applicability,
            freshness,
            resolved,
            visiting,
        );
        observed_ids.extend(child_resolution.observed_ids.iter().cloned());
        match child_resolution.state {
            PlannedResolutionState::Matched | PlannedResolutionState::Composed => composition
                .satisfied_child_ids
                .push(child.stable_id().to_owned()),
            PlannedResolutionState::Missing => {
                composition
                    .missing_child_ids
                    .push(child.stable_id().to_owned());
            }
            PlannedResolutionState::Unmapped
            | PlannedResolutionState::Indeterminate
            | PlannedResolutionState::Stale
            | PlannedResolutionState::Ambiguous
            | PlannedResolutionState::Overlap
            | PlannedResolutionState::Partial
            | PlannedResolutionState::Conflict => composition
                .indeterminate_child_ids
                .push(child.stable_id().to_owned()),
        }
    }
    if composition.required_child_ids.is_empty() {
        composition.indeterminate_child_ids.push(id.into());
    }
    let state = if !composition.missing_child_ids.is_empty() {
        PlannedResolutionState::Missing
    } else if !composition.indeterminate_child_ids.is_empty() {
        PlannedResolutionState::Indeterminate
    } else {
        PlannedResolutionState::Composed
    };
    visiting.remove(id);
    let mut resolution = empty_planned_resolution(plan, state, freshness);
    resolution.observed_ids = observed_ids.into_iter().collect();
    resolution.composition = Some(composition);
    resolved.insert(id.into(), resolution.clone());
    resolution
}

fn apply_primary_overlap(
    plans: &BTreeMap<String, &PlannedElement>,
    resolutions: &mut BTreeMap<String, PlannedResolution>,
) {
    let mut claimants = BTreeMap::<String, Vec<String>>::new();
    for (plan_id, plan) in plans {
        if !plan.is_v5()
            || plan.plan_kind != Some(PlannedElementKind::Concrete)
            || !live_planning_lifecycle(plan.lifecycle)
        {
            continue;
        }
        let Some(resolution) = resolutions.get(plan_id) else {
            continue;
        };
        if resolution.observed_ids.len() == 1 {
            claimants
                .entry(resolution.observed_ids[0].clone())
                .or_default()
                .push(plan_id.clone());
        }
    }
    for plan_ids in claimants.values_mut().filter(|ids| ids.len() > 1) {
        plan_ids.sort();
        for plan_id in plan_ids.iter() {
            if let Some(resolution) = resolutions.get_mut(plan_id) {
                resolution.state = PlannedResolutionState::Overlap;
                resolution.overlap_plan_ids = plan_ids
                    .iter()
                    .filter(|other| *other != plan_id)
                    .cloned()
                    .collect();
            }
        }
    }
}

fn resolve_mapping(
    model: &ArchitectureModel,
    mapping: &ObservedMapping,
    layers: &BTreeMap<String, BTreeSet<String>>,
) -> MappingResolution {
    let mut observed = BTreeSet::new();
    observed.extend(
        mapping
            .element_ids
            .iter()
            .filter(|id| model.element(id).is_some())
            .cloned(),
    );
    for locator in &mapping.semantic_locators {
        observed.extend(
            model
                .elements_by_locator(locator)
                .into_iter()
                .map(|element| element.common.id.clone()),
        );
    }
    if let Some(selector) = &mapping.selector {
        observed.extend(
            matching_elements(model, selector, layers)
                .into_iter()
                .map(|element| element.common.id.clone()),
        );
    }
    let count = observed.len();
    let ambiguous = matches!(
        mapping.cardinality,
        MappingCardinality::One | MappingCardinality::ZeroOrOne
    ) && count > 1;
    let cardinality_satisfied = match mapping.cardinality {
        MappingCardinality::One => count == 1,
        MappingCardinality::OneOrMore => count >= 1,
        MappingCardinality::ZeroOrOne => count <= 1,
        MappingCardinality::Any => true,
    };
    // An expected required mapping with no evidence is missing even for a
    // permissive cardinality; `any` means unbounded, not deliberately unmapped.
    let satisfied = cardinality_satisfied
        && (mapping.requirement == MappingRequirement::Supporting || count > 0);
    MappingResolution {
        mapping_id: mapping.id.clone(),
        requirement: mapping.requirement,
        cardinality: mapping.cardinality,
        observed_ids: observed.into_iter().collect(),
        satisfied,
        ambiguous,
    }
}

fn selector_matches(
    element: &Element,
    selector: &IntentSelector,
    layers: &BTreeSet<String>,
    ignore_layers: bool,
) -> bool {
    let path = element.semantic_locator.as_ref().map_or("", |locator| {
        if locator.repo_relative_path.is_empty() {
            &locator.package_path
        } else {
            &locator.repo_relative_path
        }
    });
    (selector.element_ids.is_empty() || selector.element_ids.contains(&element.common.id))
        && (selector.kinds.is_empty()
            || selector
                .kinds
                .iter()
                .any(|kind| kind == &kind_name(element.kind)))
        && (selector.path_globs.is_empty()
            || selector
                .path_globs
                .iter()
                .any(|pattern| glob(pattern, path)))
        && (selector.languages.is_empty() || selector.languages.contains(&element.language))
        && (selector.tags.is_empty() || selector.tags.iter().any(|tag| element.tags.contains(tag)))
        && (ignore_layers
            || selector.layers.is_empty()
            || selector.layers.iter().any(|layer| layers.contains(layer)))
}

fn glob(pattern: &str, value: &str) -> bool {
    let (pattern, value) = (pattern.as_bytes(), value.as_bytes());
    let (mut p, mut v, mut star, mut checkpoint) = (0, 0, None, 0);
    while v < value.len() {
        if p < pattern.len() && (pattern[p] == b'?' || pattern[p] == value[v]) {
            p += 1;
            v += 1;
        } else if p < pattern.len() && pattern[p] == b'*' {
            while p < pattern.len() && pattern[p] == b'*' {
                p += 1;
            }
            star = Some(p);
            checkpoint = v;
        } else if let Some(after_star) = star {
            checkpoint += 1;
            v = checkpoint;
            p = after_star;
        } else {
            return false;
        }
    }
    pattern[p..].iter().all(|byte| *byte == b'*')
}

fn finding(
    state: ReconciliationState,
    category: ReconciliationCategory,
    intent_id: &str,
    message: &str,
    enforcement: Option<PolicyEnforcement>,
    mut evidence: Vec<ReconciliationEvidence>,
) -> ReconciliationFinding {
    evidence.sort_by(|left, right| {
        left.kind
            .cmp(&right.kind)
            .then_with(|| left.id.cmp(&right.id))
    });
    // An intent-backed finding keeps its identity as observed evidence and
    // reconciliation state change. Undeclared relationships have no intent,
    // so the canonical observed edge is their durable identity instead.
    let subject = if intent_id.is_empty() {
        evidence
            .iter()
            .find(|item| item.kind == "dependency")
            .map_or("", |item| item.id.as_str())
    } else {
        intent_id
    };
    let identity = format!("{category:?}|{subject}");
    let is_planned = matches!(
        category,
        ReconciliationCategory::PlannedElement
            | ReconciliationCategory::PlannedHierarchy
            | ReconciliationCategory::PlannedRelationship
    );
    let planned_ids = if is_planned {
        evidence
            .iter()
            .filter(|item| item.kind == "intent")
            .map(|item| item.id.clone())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };
    let observed_ids = if is_planned {
        evidence
            .iter()
            .filter(|item| item.kind == "element" || item.kind == "dependency")
            .flat_map(|item| {
                [
                    item.id.clone(),
                    item.source_id.clone(),
                    item.target_id.clone(),
                ]
            })
            .filter(|id| !id.is_empty())
            .collect::<BTreeSet<_>>()
            .into_iter()
            .collect()
    } else {
        Vec::new()
    };
    ReconciliationFinding {
        id: format!("recon:{:016x}", fnv1a(identity.as_bytes())),
        state,
        category,
        intent_id: intent_id.into(),
        message: message.into(),
        reason: if is_planned {
            message.into()
        } else {
            String::new()
        },
        planned_ids,
        observed_ids,
        enforcement,
        evidence,
    }
}

fn intent_evidence(common: &elements_schema::IntentCommon) -> ReconciliationEvidence {
    ReconciliationEvidence {
        kind: "intent".into(),
        id: common.id.clone(),
        source_id: String::new(),
        target_id: String::new(),
        provenance: provenance(common.provenance),
        source: common.source.clone(),
    }
}

fn composed_child_evidence(common: &elements_schema::IntentCommon) -> ReconciliationEvidence {
    ReconciliationEvidence {
        kind: "composed_child".into(),
        id: common.id.clone(),
        source_id: String::new(),
        target_id: String::new(),
        provenance: provenance(common.provenance),
        source: common.source.clone(),
    }
}

fn element_evidence(element: &Element) -> ReconciliationEvidence {
    ReconciliationEvidence {
        kind: "element".into(),
        id: element.common.id.clone(),
        source_id: String::new(),
        target_id: String::new(),
        provenance: element
            .common
            .provenance
            .map_or_else(|| "unknown".into(), provenance),
        source: element.common.source.clone(),
    }
}

fn dependency_evidence(dependency: &Dependency) -> ReconciliationEvidence {
    ReconciliationEvidence {
        kind: "dependency".into(),
        id: dependency.common.id.clone(),
        source_id: dependency.source.clone(),
        target_id: dependency.target.clone(),
        provenance: dependency
            .common
            .provenance
            .map_or_else(|| "unknown".into(), provenance),
        source: dependency.common.source.clone(),
    }
}

fn provenance(value: Provenance) -> String {
    serde_json::to_value(value)
        .expect("provenance serializes")
        .as_str()
        .expect("provenance is a string")
        .into()
}

fn kind_name(value: elements_schema::ElementKind) -> String {
    serde_json::to_value(value)
        .expect("kind serializes")
        .as_str()
        .expect("kind is a string")
        .into()
}

const fn fnv1a(bytes: &[u8]) -> u64 {
    let mut hash = 0xcbf2_9ce4_8422_2325;
    let mut index = 0;
    while index < bytes.len() {
        hash ^= bytes[index] as u64;
        hash = hash.wrapping_mul(0x0000_0100_0000_01b3);
        index += 1;
    }
    hash
}

fn summarize(findings: &[ReconciliationFinding]) -> ReconciliationSummary {
    let mut result = ReconciliationSummary::default();
    for finding in findings {
        match finding.state {
            ReconciliationState::Satisfied => result.satisfied += 1,
            ReconciliationState::Violated => result.violated += 1,
            ReconciliationState::Missing => result.missing += 1,
            ReconciliationState::Unexpected => result.unexpected += 1,
            ReconciliationState::Indeterminate => result.indeterminate += 1,
        }
    }
    result
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{Record, validate_intent_records};

    fn observed() -> ArchitectureModel {
        let records = [
            r#"{"record_type":"element","id":"pkg:app","kind":"package","language":"rust","semantic_locator":{"kind":"package","language":"rust","package_path":"app"},"provenance":"extracted"}"#,
            r#"{"record_type":"element","id":"pkg:core","kind":"package","language":"rust","semantic_locator":{"kind":"package","language":"rust","package_path":"core"},"provenance":"extracted"}"#,
            r#"{"record_type":"element","id":"file:app","kind":"file","language":"rust","semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"app/main.rs"},"provenance":"extracted"}"#,
            r#"{"record_type":"element","id":"file:core","kind":"file","language":"rust","semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"core/lib.rs"},"provenance":"extracted"}"#,
            r#"{"record_type":"containment","id":"contains:app","parent":"pkg:app","child":"file:app","is_primary":true,"provenance":"derived"}"#,
            r#"{"record_type":"containment","id":"contains:core","parent":"pkg:core","child":"file:core","is_primary":true,"provenance":"derived"}"#,
            r#"{"record_type":"dependency","id":"dep:allowed","source":"file:app","target":"file:core","kind":"import","provenance":"extracted"}"#,
            r#"{"record_type":"dependency","id":"dep:forbidden","source":"file:core","target":"file:app","kind":"call","provenance":"inferred"}"#,
            r#"{"record_type":"dependency","id":"dep:unexpected","source":"file:app","target":"file:core","kind":"type_reference","provenance":"extracted"}"#,
        ]
        .into_iter()
        .map(|json| serde_json::from_str::<Record>(json).unwrap());
        ArchitectureModel::from_records(records).unwrap()
    }

    fn intents() -> Vec<IntentRecord> {
        [
            r#"{"schema_version":"1.0","record_type":"layer","id":"layer:app","provenance":"declared","name":"app","rank":10,"members":{"path_globs":["app/**"]}}"#,
            r#"{"schema_version":"1.0","record_type":"layer","id":"layer:core","provenance":"declared","name":"core","rank":20,"members":{"path_globs":["core/**"]}}"#,
            r#"{"schema_version":"1.0","record_type":"intended_boundary","id":"boundary:core","provenance":"declared","boundary":{"element_ids":["pkg:core"]},"members":{"layers":["core"]}}"#,
            r#"{"schema_version":"1.0","record_type":"relationship_rule","id":"rule:allowed","provenance":"declared","source":{"file":"intent.jsonl","line_start":4,"line_end":4},"disposition":"allowed","sources":{"layers":["app"]},"targets":{"layers":["core"]},"relationship_kinds":["import"],"enforcement":"error"}"#,
            r#"{"schema_version":"1.0","record_type":"relationship_rule","id":"rule:forbidden","provenance":"declared","disposition":"forbidden","sources":{"layers":["core"]},"targets":{"layers":["app"]},"relationship_kinds":["call"],"enforcement":"error"}"#,
            r#"{"schema_version":"1.0","record_type":"relationship_rule","id":"rule:missing","provenance":"declared","disposition":"allowed","sources":{"element_ids":["pkg:app"]},"targets":{"element_ids":["pkg:core"]},"relationship_kinds":["implements"],"enforcement":"warning"}"#,
            r#"{"schema_version":"1.0","record_type":"ownership","id":"owner:core","provenance":"imported","subject":{"layers":["core"]},"owners":["team:core"]}"#,
            r#"{"schema_version":"1.0","record_type":"ownership","id":"owner:inactive","provenance":"declared","subject":{"layers":["app"]},"owners":["team:app"]}"#,
            r#"{"schema_version":"1.0","record_type":"applicability","id":"applies:owner","provenance":"declared","intent_ids":["owner:inactive"],"branches":["release/*"]}"#,
        ]
        .into_iter()
        .map(|json| serde_json::from_str(json).unwrap())
        .collect()
    }

    #[test]
    fn reconciliation_is_deterministic_explainable_and_complete() {
        let context = IntentContext {
            branch: "main".into(),
            ..IntentContext::default()
        };
        let first = reconcile(&observed(), &intents(), &context, None);
        let second = reconcile(&observed(), &intents(), &context, None);
        assert_eq!(first, second);
        assert_eq!(first.summary.satisfied, 3);
        assert_eq!(first.summary.violated, 1);
        assert_eq!(first.summary.missing, 1);
        assert_eq!(first.summary.unexpected, 1);
        assert_eq!(first.not_applicable_intent_ids, ["owner:inactive"]);
        assert!(
            first
                .findings
                .iter()
                .all(|finding| finding.id.starts_with("recon:"))
        );

        let forbidden = first
            .findings
            .iter()
            .find(|finding| finding.intent_id == "rule:forbidden")
            .unwrap();
        assert_eq!(forbidden.state, ReconciliationState::Violated);
        assert!(forbidden.evidence.iter().any(|evidence| {
            evidence.id == "dep:forbidden" && evidence.provenance == "inferred"
        }));
        let allowed = first
            .findings
            .iter()
            .find(|finding| finding.intent_id == "rule:allowed")
            .unwrap();
        assert!(allowed.evidence.iter().any(|evidence| {
            evidence.id == "rule:allowed"
                && evidence
                    .source
                    .as_ref()
                    .is_some_and(|source| source.line_start == 4)
        }));
    }

    #[test]
    fn changed_ids_return_only_affected_stable_findings() {
        let all = reconcile(&observed(), &intents(), &IntentContext::default(), None);
        let changed = BTreeSet::from(["dep:forbidden".to_owned()]);
        let incremental = reconcile(
            &observed(),
            &intents(),
            &IntentContext::default(),
            Some(&changed),
        );
        assert_eq!(incremental.findings.len(), 1);
        let full = all
            .findings
            .iter()
            .find(|finding| finding.intent_id == "rule:forbidden")
            .unwrap();
        assert_eq!(incremental.findings[0].id, full.id);
    }

    #[test]
    fn intent_finding_id_survives_state_and_evidence_changes() {
        let satisfied = finding(
            ReconciliationState::Satisfied,
            ReconciliationCategory::Relationship,
            "rule:stable",
            "satisfied",
            Some(PolicyEnforcement::Error),
            vec![],
        );
        let violated = finding(
            ReconciliationState::Violated,
            ReconciliationCategory::Relationship,
            "rule:stable",
            "violated",
            Some(PolicyEnforcement::Error),
            vec![ReconciliationEvidence {
                kind: "dependency".into(),
                id: "dep:new".into(),
                source_id: "a".into(),
                target_id: "b".into(),
                provenance: "extracted".into(),
                source: None,
            }],
        );
        assert_eq!(satisfied.id, violated.id);
    }

    #[test]
    fn applicability_patterns_activate_controlled_intent() {
        let context = IntentContext {
            branch: "release/1.0".into(),
            ..IntentContext::default()
        };
        let result = reconcile(&observed(), &intents(), &context, None);
        assert!(result.not_applicable_intent_ids.is_empty());
        assert!(
            result
                .evaluated_intent_ids
                .contains(&"owner:inactive".into())
        );
    }

    fn planned(json: &str) -> IntentRecord {
        serde_json::from_str(json).unwrap()
    }

    #[test]
    fn planned_resolution_distinguishes_unmapped_missing_matched_ambiguous_and_conflict() {
        let model = observed();
        let layers = BTreeMap::new();
        let cases = [
            (
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:concept","provenance":"declared","name":"Concept","specificity":"conceptual","lifecycle":"accepted"}"#,
                PlannedResolutionState::Unmapped,
            ),
            (
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:missing","provenance":"declared","name":"Future","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"file","element_ids":["file:future"]}]}"#,
                PlannedResolutionState::Missing,
            ),
            (
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:matched","provenance":"declared","name":"Core","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"file","semantic_locators":[{"kind":"file","language":"rust","repo_relative_path":"core/lib.rs"}]}]}"#,
                PlannedResolutionState::Matched,
            ),
            (
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:ambiguous","provenance":"declared","name":"Files","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"files","selector":{"kinds":["file"]},"cardinality":"one"}]}"#,
                PlannedResolutionState::Ambiguous,
            ),
            (
                r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:conflict","provenance":"declared","name":"Conflict","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"app","element_ids":["file:app"]},{"id":"core","element_ids":["file:core"]}]}"#,
                PlannedResolutionState::Conflict,
            ),
        ];
        for (json, expected) in cases {
            let IntentRecord::PlannedElement(plan) = planned(json) else {
                unreachable!()
            };
            let first = resolve_planned_element(&model, &plan, &layers);
            let second = resolve_planned_element(&model, &plan, &layers);
            assert_eq!(first, second);
            assert_eq!(first.state, expected, "{}", plan.common.id);
        }
    }

    #[test]
    fn duplicate_exact_locator_candidates_are_reported_as_ambiguous() {
        let model = ArchitectureModel::from_records(["z", "a"].map(|id| {
            serde_json::from_str::<Record>(&format!(
                r#"{{"record_type":"element","id":"{id}","kind":"file","language":"rust","semantic_locator":{{"kind":"file","language":"rust","repo_relative_path":"src/lib.rs"}}}}"#
            ))
            .unwrap()
        }))
        .unwrap();
        let IntentRecord::PlannedElement(plan) = planned(
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:lib","provenance":"declared","name":"Library","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"locator","semantic_locators":[{"kind":"file","language":"rust","repo_relative_path":"src/lib.rs"}],"cardinality":"one"}]}"#,
        ) else {
            unreachable!()
        };

        let resolution = resolve_planned_element(&model, &plan, &BTreeMap::new());
        assert_eq!(resolution.state, PlannedResolutionState::Ambiguous);
        assert_eq!(resolution.observed_ids, ["a", "z"]);
    }

    #[test]
    fn composed_resolution_rolls_up_required_children_without_rewriting_concepts() {
        let records = [
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:satisfied","provenance":"declared","name":"Satisfied composition","specificity":"capability","lifecycle":"accepted","realization":"composed"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:satisfied-child","provenance":"declared","name":"Satisfied child","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:satisfied","mappings":[{"id":"file","element_ids":["file:core"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:missing-parent","provenance":"declared","name":"Missing composition","specificity":"capability","lifecycle":"accepted","realization":"composed"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:missing-child","provenance":"declared","name":"Missing child","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:missing-parent","mappings":[{"id":"file","element_ids":["file:missing"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:indeterminate-parent","provenance":"declared","name":"Indeterminate composition","specificity":"capability","lifecycle":"accepted","realization":"composed"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:indeterminate-child","provenance":"declared","name":"Indeterminate child","specificity":"file","lifecycle":"accepted","parent_id":"plan:indeterminate-parent"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:concept","provenance":"declared","name":"Concept remains open","specificity":"conceptual","lifecycle":"accepted","realization":"unspecified"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:concept-child","provenance":"declared","name":"Concept child","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:concept","mappings":[{"id":"file","element_ids":["file:core"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:nested","provenance":"declared","name":"Nested composition","specificity":"conceptual","lifecycle":"accepted","realization":"composed"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:nested-child","provenance":"declared","name":"Nested child","specificity":"capability","lifecycle":"accepted","realization":"composed","parent_id":"plan:nested"}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:nested-leaf","provenance":"declared","name":"Nested leaf","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:nested-child","mappings":[{"id":"file","element_ids":["file:core"]}]}"#,
        ]
        .into_iter()
        .map(planned)
        .collect::<Vec<_>>();
        assert!(!validate_intent_records(&records).has_errors());

        let resolutions =
            resolve_planned_elements(&observed(), &records, &IntentContext::default());
        assert_eq!(
            resolutions["plan:satisfied"].state,
            PlannedResolutionState::Composed
        );
        assert_eq!(resolutions["plan:satisfied"].observed_ids, ["file:core"]);
        assert_eq!(
            resolutions["plan:satisfied"]
                .composition
                .as_ref()
                .unwrap()
                .satisfied_child_ids,
            ["plan:satisfied-child"]
        );
        assert_eq!(
            resolutions["plan:missing-parent"].state,
            PlannedResolutionState::Missing
        );
        assert_eq!(
            resolutions["plan:missing-parent"]
                .composition
                .as_ref()
                .unwrap()
                .missing_child_ids,
            ["plan:missing-child"]
        );
        assert_eq!(
            resolutions["plan:indeterminate-parent"].state,
            PlannedResolutionState::Indeterminate
        );
        assert_eq!(
            resolutions["plan:indeterminate-parent"]
                .composition
                .as_ref()
                .unwrap()
                .indeterminate_child_ids,
            ["plan:indeterminate-child"]
        );
        assert_eq!(
            resolutions["plan:concept"].state,
            PlannedResolutionState::Unmapped
        );
        assert_eq!(
            resolutions["plan:nested"].state,
            PlannedResolutionState::Composed
        );

        let reconciled = reconcile(&observed(), &records, &IntentContext::default(), None);
        let finding = |id: &str| {
            reconciled
                .findings
                .iter()
                .find(|finding| finding.intent_id == id)
                .unwrap()
        };
        assert_eq!(
            finding("plan:satisfied").state,
            ReconciliationState::Satisfied
        );
        assert!(finding("plan:satisfied").message.contains("required child"));
        assert_eq!(
            finding("plan:missing-parent").state,
            ReconciliationState::Missing
        );
        assert!(
            finding("plan:missing-parent")
                .message
                .contains("plan:missing-child")
        );
        assert_eq!(
            finding("plan:indeterminate-parent").state,
            ReconciliationState::Indeterminate
        );
        assert!(
            finding("plan:indeterminate-parent")
                .message
                .contains("plan:indeterminate-child")
        );
        assert_eq!(
            finding("plan:concept").state,
            ReconciliationState::Indeterminate
        );
    }

    #[test]
    fn bulk_planned_resolution_shares_reconciliation_layers_and_applicability() {
        let records = [
            r#"{"schema_version":"1.0","record_type":"layer","id":"layer:core","provenance":"declared","name":"core","rank":1,"members":{"path_globs":["core/**"]}}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:core","provenance":"declared","name":"Core","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"layer","selector":{"layers":["core"]},"cardinality":"one"}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:release","provenance":"declared","name":"Release only","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"file","element_ids":["file:app"]}]}"#,
            r#"{"schema_version":"1.0","record_type":"applicability","id":"apply:release","provenance":"declared","intent_ids":["plan:release"],"branches":["release/*"]}"#,
        ]
        .into_iter()
        .map(planned)
        .collect::<Vec<_>>();
        let context = IntentContext {
            branch: "main".into(),
            ..IntentContext::default()
        };
        let resolutions = resolve_planned_elements(&observed(), &records, &context);
        assert_eq!(resolutions.keys().collect::<Vec<_>>(), ["plan:core"]);
        assert_eq!(resolutions["plan:core"].observed_ids, ["file:core"]);
        let reconciled = reconcile(&observed(), &records, &context, None);
        let finding = reconciled
            .findings
            .iter()
            .find(|finding| finding.intent_id == "plan:core")
            .unwrap();
        assert_eq!(finding.observed_ids, resolutions["plan:core"].observed_ids);
    }

    #[test]
    fn v5_resolution_uses_current_revisions_and_enforces_singular_primary_claims() {
        let records = [
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:0000000000000000000000000000000000000000000000000000000000000000","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Old API","specificity":"file","lifecycle":"proposed","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:app"},"realization_binding_revision_id":"binding:api:1"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:2","planned_element_id":"plan:api","revision":2,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T01:00:00Z","provenance":"declared","project_id":"project:test","name":"Current API","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:core"},"realization_binding_revision_id":"binding:api:2"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:root:1","planned_element_id":"plan:root","revision":1,"content_witness":"sha256:2222222222222222222222222222222222222222222222222222222222222222","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"System","specificity":"capability","lifecycle":"accepted","plan_kind":"composed","realization":"composed"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:other:1","planned_element_id":"plan:other","revision":1,"content_witness":"sha256:3333333333333333333333333333333333333333333333333333333333333333","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Other","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","parent_id":"plan:root","primary_realization":{"mechanism":"element_id","element_id":"file:core"},"realization_binding_revision_id":"binding:other:1"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:ambiguous:1","planned_element_id":"plan:ambiguous","revision":1,"content_witness":"sha256:4444444444444444444444444444444444444444444444444444444444444444","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Any file","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"selector","selector":{"kinds":["file"]}},"realization_binding_revision_id":"binding:ambiguous:1"}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:support:1","planned_element_id":"plan:support","revision":1,"content_witness":"sha256:5555555555555555555555555555555555555555555555555555555555555555","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Supporting evidence","specificity":"package","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"pkg:app"},"realization_binding_revision_id":"binding:support:1","supporting_observed_evidence":[{"id":"verification","element_ids":["file:core"],"rationale":"test support"}]}"#,
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:retired:1","planned_element_id":"plan:retired","revision":1,"content_witness":"sha256:6666666666666666666666666666666666666666666666666666666666666666","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Retired","specificity":"file","lifecycle":"withdrawn","plan_kind":"concrete","realization":"expected","lifecycle_decision":{"kind":"withdrawal","rationale":"no longer required","provenance":"declared","recorded_at":"2026-07-23T00:00:00Z"}}"#,
        ]
        .into_iter()
        .map(planned)
        .collect::<Vec<_>>();
        let validation = validate_intent_records(&records);
        assert!(!validation.has_errors(), "{:?}", validation.issues);

        let current = current_planned_elements(&records);
        assert_eq!(current.len(), 6);
        assert_eq!(current["plan:api"].common.id, "plan-revision:api:2");
        assert_eq!(planned_revision_counts(&records)["plan:api"], 2);

        let resolutions =
            resolve_planned_elements(&observed(), &records, &IntentContext::default());
        assert_eq!(
            resolutions["plan:api"].state,
            PlannedResolutionState::Overlap
        );
        assert_eq!(resolutions["plan:api"].overlap_plan_ids, ["plan:other"]);
        assert_eq!(resolutions["plan:other"].overlap_plan_ids, ["plan:api"]);
        assert_eq!(
            resolutions["plan:ambiguous"].state,
            PlannedResolutionState::Ambiguous
        );
        assert_eq!(
            resolutions["plan:support"].state,
            PlannedResolutionState::Matched
        );
        assert_eq!(
            resolutions["plan:support"].supporting_observed_ids,
            ["file:core"]
        );
        assert!(resolutions["plan:support"].overlap_plan_ids.is_empty());
        assert_eq!(
            resolutions["plan:root"].state,
            PlannedResolutionState::Indeterminate
        );
        assert!(!resolutions.contains_key("plan:retired"));

        let reconciled = reconcile(&observed(), &records, &IntentContext::default(), None);
        assert!(reconciled.evaluated_intent_ids.contains(&"plan:api".into()));
        assert!(
            !reconciled
                .evaluated_intent_ids
                .contains(&"plan-revision:api:1".into())
        );
        let overlap = reconciled
            .findings
            .iter()
            .find(|finding| finding.intent_id == "plan:api")
            .unwrap();
        assert_eq!(overlap.state, ReconciliationState::Indeterminate);
        assert!(overlap.message.contains("plan:other"));
    }

    #[test]
    fn v5_stale_scaffold_never_reports_a_confident_realization() {
        let records = [planned(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:core:1","planned_element_id":"plan:core","revision":1,"content_witness":"sha256:7777777777777777777777777777777777777777777777777777777777777777","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"Core","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:core"},"realization_binding_revision_id":"binding:core:1"}"#,
        )];
        let context = IntentContext {
            scaffold_freshness: RealizationFreshness::Stale,
            ..IntentContext::default()
        };
        let resolutions = resolve_planned_elements(&observed(), &records, &context);
        assert_eq!(
            resolutions["plan:core"].state,
            PlannedResolutionState::Stale
        );
        assert_eq!(resolutions["plan:core"].observed_ids, ["file:core"]);
        let reconciled = reconcile(&observed(), &records, &context, None);
        let finding = reconciled
            .findings
            .iter()
            .find(|finding| finding.intent_id == "plan:core")
            .unwrap();
        assert_eq!(finding.state, ReconciliationState::Indeterminate);
        assert!(finding.message.contains("freshness is stale"));
    }

    #[test]
    fn planned_reconciliation_compares_hierarchy_relationships_and_brownfield_safely() {
        let records = [
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:parent","provenance":"declared","name":"App","specificity":"package","lifecycle":"accepted","realization":"expected","mappings":[{"id":"package","element_ids":["pkg:app"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:child","provenance":"declared","name":"Core file","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:parent","mappings":[{"id":"file","element_ids":["file:core"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:target","provenance":"declared","name":"Core","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"file","element_ids":["file:core"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:import","provenance":"declared","source_id":"plan:child","target_id":"plan:target","kind":"depends_on","lifecycle":"accepted","realization":"expected","observed_kinds":["import"]}"#,
        ]
        .into_iter()
        .map(planned)
        .collect::<Vec<_>>();
        let first = reconcile(&observed(), &records, &IntentContext::default(), None);
        let second = reconcile(&observed(), &records, &IntentContext::default(), None);
        assert_eq!(first, second);
        assert_eq!(first.summary.violated, 1);
        assert_eq!(first.summary.missing, 1);
        assert_eq!(first.summary.unexpected, 0);
        assert!(first.findings.iter().any(|finding| {
            finding.category == ReconciliationCategory::PlannedHierarchy
                && finding.state == ReconciliationState::Violated
        }));
        assert!(first.findings.iter().any(|finding| {
            finding.category == ReconciliationCategory::PlannedRelationship
                && finding.state == ReconciliationState::Missing
        }));
    }

    #[test]
    fn planned_package_relationship_rolls_up_dependencies_between_contained_files() {
        let records = [
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:app","provenance":"declared","name":"App","specificity":"package","lifecycle":"accepted","realization":"expected","mappings":[{"id":"package","element_ids":["pkg:app"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_element","id":"plan:core","provenance":"declared","name":"Core","specificity":"package","lifecycle":"accepted","realization":"expected","mappings":[{"id":"package","element_ids":["pkg:core"]}]}"#,
            r#"{"schema_version":"1.1","record_type":"planned_relationship","id":"plan-rel:app-core","provenance":"declared","source_id":"plan:app","target_id":"plan:core","kind":"depends_on","lifecycle":"accepted","realization":"expected","observed_kinds":["import"]}"#,
        ]
        .into_iter()
        .map(planned)
        .collect::<Vec<_>>();

        let result = reconcile(&observed(), &records, &IntentContext::default(), None);
        let relationship = result
            .findings
            .iter()
            .find(|finding| finding.intent_id == "plan-rel:app-core")
            .unwrap();

        assert_eq!(relationship.state, ReconciliationState::Satisfied);
        assert!(relationship.evidence.iter().any(|evidence| {
            evidence.id == "dep:allowed"
                && evidence.source_id == "file:app"
                && evidence.target_id == "file:core"
        }));
        assert!(
            !relationship.evidence.iter().any(|evidence| {
                evidence.id == "dep:forbidden" || evidence.id == "dep:unexpected"
            })
        );
    }
}
