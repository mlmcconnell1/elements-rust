//! Deterministic observed-versus-intended architecture reconciliation.

use std::collections::{BTreeMap, BTreeSet};

use arch_schema::{
    Dependency, Element, IntentRecord, IntentSelector, LayerIntent, PolicyEnforcement, Provenance,
    RelationshipDisposition, RelationshipRule, SourceTrace,
};
use serde::Serialize;

use crate::ArchitectureModel;

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct IntentContext {
    pub repository: String,
    pub branch: String,
    pub profile: String,
    pub environment: String,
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

/// Reconcile observed elements and dependency edges against applicable intent.
///
/// `changed_ids` provides an incremental result view. Evaluation remains global
/// so aggregate rules cannot change meaning; only findings whose evidence or
/// intent ID intersects the supplied set are returned.
#[must_use]
pub fn reconcile(
    model: &ArchitectureModel,
    records: &[IntentRecord],
    context: &IntentContext,
    changed_ids: Option<&BTreeSet<String>>,
) -> ReconciliationResult {
    let applicability = applicability(records, context);
    let layer_intents = records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::Layer(value) if applicability.applies(&value.common.id) => Some(value),
            _ => None,
        })
        .collect::<Vec<_>>();
    let layers = element_layers(model, &layer_intents);
    let mut findings = Vec::new();
    let mut relationship_rules = Vec::new();

    for record in records {
        let id = &record.common().id;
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
            IntentRecord::Layer(_) | IntentRecord::Applicability(_) => {}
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

fn applicability(records: &[IntentRecord], context: &IntentContext) -> Applicability {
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
        let id = record.common().id.clone();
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
    intent: &arch_schema::IntendedBoundary,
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
    ReconciliationFinding {
        id: format!("recon:{:016x}", fnv1a(identity.as_bytes())),
        state,
        category,
        intent_id: intent_id.into(),
        message: message.into(),
        enforcement,
        evidence,
    }
}

fn intent_evidence(common: &arch_schema::IntentCommon) -> ReconciliationEvidence {
    ReconciliationEvidence {
        kind: "intent".into(),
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

fn kind_name(value: arch_schema::ElementKind) -> String {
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
    use arch_schema::Record;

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
}
