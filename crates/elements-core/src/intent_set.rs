//! Specification 7.1 rooted intent-set analysis.
//!
//! This is deliberately a read-only projection over the current heads of the
//! v6 assertion authority.  Terminal and historical revisions remain in the
//! authority and are not treated as active members of the set.

use std::collections::{BTreeMap, BTreeSet};

use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, AssertionLifecycle, PlannedArchitectureAssertion,
    PlannedAssertionTarget, V6ProvenanceKind,
};
use serde::Serialize;

use crate::planned_assertions::{ApplicabilityMatch, RetainedAssertions, match_applicability};

pub const SEMANTIC_CODEBASE_KIND: &str = "semantic/codebase";
pub const SEMANTIC_MEMBER_OF: &str = "elements.core/semantic_member_of";

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSetApplicability {
    Applicable,
    Indeterminate,
    Incompatible,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentSetLifecycle {
    Concrete,
    Empty,
    Rootless,
    MultipleRoots,
    Invalid,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentSetIssue {
    pub code: &'static str,
    pub assertion_id: Option<String>,
    pub detail: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct OwnedIntentConstraint {
    pub assertion_id: String,
    pub owners: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct RootedIntentSetReport {
    pub applicability: IntentSetApplicability,
    pub lifecycle: IntentSetLifecycle,
    pub roots: Vec<String>,
    pub top_level_constituents: Vec<String>,
    pub node_closure: Vec<String>,
    pub owned_constraints: Vec<OwnedIntentConstraint>,
    pub external_or_dangling_references: Vec<String>,
    pub cycles: Vec<Vec<String>>,
    pub multiple_parents: BTreeMap<String, Vec<String>>,
    pub cross_root_reachability: BTreeMap<String, Vec<String>>,
    pub active_assertions: Vec<String>,
    pub issues: Vec<IntentSetIssue>,
    pub valid: bool,
}

impl RootedIntentSetReport {
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.valid
    }
}

/// Analyze one applicable rooted intent set from current retained assertion heads.
///
/// Accepted deterministic (`derived`) assertions are included because an
/// accepted as-built baseline is a structural intent-set authority. This does
/// not make derived assertions normative for reconciliation; that separate
/// policy remains enforced by [`crate::planned_assertions::eligibility`].
#[must_use]
#[allow(clippy::too_many_lines)]
pub fn analyze_rooted_intent_set(
    assertions: &RetainedAssertions,
    context: &ApplicabilityContext,
) -> RootedIntentSetReport {
    analyze_rooted_intent_set_with_matcher(assertions.current_revisions(), |assertion| {
        match_applicability(&assertion.applicability, context)
    })
}

/// Analyze caller-selected current heads without replaying unrelated retained
/// predecessors. This is used by derived reconciliation over compatibility
/// bundles whose historical records remain readable even when they predate the
/// current lifecycle-transition rules.
#[must_use]
pub fn analyze_rooted_intent_set_heads(
    assertions: &[&PlannedArchitectureAssertion],
    context: &ApplicabilityContext,
) -> RootedIntentSetReport {
    analyze_rooted_intent_set_with_matcher(assertions.iter().copied(), |assertion| {
        match_applicability(&assertion.applicability, context)
    })
}

/// Analyze a rooted intent set without selecting one narrower applicability
/// profile. This is the inspection mode used by hierarchy/query projections:
/// the authority remains visible as authored, while an explicit applicability
/// request can still narrow it through [`analyze_rooted_intent_set`].
#[must_use]
pub fn analyze_rooted_intent_set_unscoped(
    assertions: &RetainedAssertions,
) -> RootedIntentSetReport {
    analyze_rooted_intent_set_with_matcher(assertions.current_revisions(), |_| {
        ApplicabilityMatch::Applicable
    })
}

#[allow(clippy::too_many_lines)]
fn analyze_rooted_intent_set_with_matcher<'a>(
    assertions: impl IntoIterator<Item = &'a PlannedArchitectureAssertion>,
    mut applicability_matcher: impl FnMut(&PlannedArchitectureAssertion) -> ApplicabilityMatch,
) -> RootedIntentSetReport {
    let mut report = RootedIntentSetReport {
        applicability: IntentSetApplicability::Applicable,
        lifecycle: IntentSetLifecycle::Empty,
        roots: Vec::new(),
        top_level_constituents: Vec::new(),
        node_closure: Vec::new(),
        owned_constraints: Vec::new(),
        external_or_dangling_references: Vec::new(),
        cycles: Vec::new(),
        multiple_parents: BTreeMap::new(),
        cross_root_reachability: BTreeMap::new(),
        active_assertions: Vec::new(),
        issues: Vec::new(),
        valid: false,
    };

    let mut active = Vec::new();
    let mut saw_incompatible = false;
    for assertion in assertions {
        match applicability_matcher(assertion) {
            ApplicabilityMatch::Applicable => {}
            ApplicabilityMatch::Indeterminate => {
                report.applicability = IntentSetApplicability::Indeterminate;
                continue;
            }
            ApplicabilityMatch::Incompatible => {
                saw_incompatible = true;
                continue;
            }
        }
        if assertion.lifecycle != AssertionLifecycle::Accepted
            || !matches!(
                assertion.provenance.kind,
                V6ProvenanceKind::Declared | V6ProvenanceKind::Derived | V6ProvenanceKind::Imported
            )
            || assertion.lifecycle_decision.as_ref().is_none_or(|d| {
                !matches!(
                    d.kind,
                    elements_schema::AssertionLifecycleDecisionKind::Acceptance
                )
            })
        {
            continue;
        }
        report
            .active_assertions
            .push(assertion.assertion_id.to_string());
        active.push(assertion);
    }
    if active.is_empty()
        && report.applicability == IntentSetApplicability::Applicable
        && saw_incompatible
    {
        report.applicability = IntentSetApplicability::Incompatible;
    }
    report.active_assertions.sort();
    let nodes: BTreeMap<String, &PlannedArchitectureAssertion> = active
        .iter()
        .filter_map(|a| match &a.target {
            PlannedAssertionTarget::Node { .. } => Some((a.assertion_id.to_string(), *a)),
            _ => None,
        })
        .collect();
    report.roots = nodes
        .iter()
        .filter_map(|(id, assertion)| match assertion.target {
            PlannedAssertionTarget::Node {
                ref element_kind, ..
            } if element_kind.as_str() == SEMANTIC_CODEBASE_KIND => Some(id.clone()),
            _ => None,
        })
        .collect();
    if nodes.is_empty() {
        report.lifecycle = IntentSetLifecycle::Empty;
    } else if report.roots.is_empty() {
        report.lifecycle = IntentSetLifecycle::Rootless;
        report.issues.push(issue(
            "missing_root",
            None,
            "no accepted semantic/codebase node root",
        ));
    } else if report.roots.len() != 1 {
        report.lifecycle = IntentSetLifecycle::MultipleRoots;
        report.issues.push(issue(
            "multiple_roots",
            None,
            "the repository MVP requires exactly one active root",
        ));
    } else {
        report.lifecycle = IntentSetLifecycle::Concrete;
    }

    let node_ids = nodes.keys().cloned().collect::<BTreeSet<_>>();
    let mut parents: BTreeMap<String, BTreeSet<String>> = BTreeMap::new();
    for assertion in &active {
        let PlannedAssertionTarget::Placement {
            ancestor,
            descendant,
            match_semantics,
            composition_type_ids,
            ..
        } = &assertion.target
        else {
            continue;
        };
        if *match_semantics != elements_schema::PlacementMatch::Direct
            || (!composition_type_ids.is_empty()
                && !composition_type_ids
                    .iter()
                    .any(|id| id.as_str() == SEMANTIC_MEMBER_OF))
        {
            continue;
        }
        let (Some(parent), Some(child)) = (endpoint_id(ancestor), endpoint_id(descendant)) else {
            report
                .external_or_dangling_references
                .push(assertion.assertion_id.to_string());
            continue;
        };
        if !node_ids.contains(parent) || !node_ids.contains(child) {
            report
                .external_or_dangling_references
                .push(format!("{}:{parent}->{child}", assertion.assertion_id));
            continue;
        }
        parents
            .entry(child.to_owned())
            .or_default()
            .insert(parent.to_owned());
    }
    for (child, parent_set) in &parents {
        if parent_set.len() > 1 {
            report
                .multiple_parents
                .insert(child.clone(), parent_set.iter().cloned().collect());
        }
    }
    for root in &report.roots {
        if parents.contains_key(root) {
            report.issues.push(issue(
                "root_has_parent",
                Some(root),
                "root codebase intent must not have a containment parent",
            ));
        }
    }
    report.cycles = containment_cycles(&parents, nodes.keys().map(String::as_str));
    for node in nodes.keys() {
        let mut pending = vec![node.as_str()];
        let mut visited = BTreeSet::new();
        let mut reached = BTreeSet::new();
        while let Some(current) = pending.pop() {
            if !visited.insert(current) {
                continue;
            }
            if report.roots.iter().any(|root| root == current) {
                reached.insert(current.to_owned());
                continue;
            }
            if let Some(parent_set) = parents.get(current) {
                pending.extend(parent_set.iter().map(String::as_str));
            }
        }
        if reached.len() == 1 {
            report.node_closure.push(node.clone());
        }
        if reached.len() > 1 {
            report
                .cross_root_reachability
                .insert(node.clone(), reached.into_iter().collect());
        }
    }
    report.node_closure.sort();
    report.node_closure.dedup();
    if let Some(root) = report.roots.first() {
        report.top_level_constituents = report
            .node_closure
            .iter()
            .filter(|id| {
                parents
                    .get(*id)
                    .is_some_and(|p| p.len() == 1 && p.contains(root))
            })
            .cloned()
            .collect();
    }
    for assertion in &active {
        match &assertion.target {
            PlannedAssertionTarget::Placement {
                ancestor,
                descendant,
                ..
            } => {
                let owners = [endpoint_id(ancestor), endpoint_id(descendant)]
                    .into_iter()
                    .flatten()
                    .filter(|id| node_ids.contains(*id))
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if [endpoint_id(ancestor), endpoint_id(descendant)]
                    .into_iter()
                    .any(|endpoint| endpoint.is_none_or(|id| !node_ids.contains(id)))
                {
                    report
                        .external_or_dangling_references
                        .push(assertion.assertion_id.to_string());
                }
                report.owned_constraints.push(OwnedIntentConstraint {
                    assertion_id: assertion.assertion_id.to_string(),
                    owners,
                });
            }
            PlannedAssertionTarget::Relationship { source, target, .. } => {
                let owners = [endpoint_id(source), endpoint_id(target)]
                    .into_iter()
                    .flatten()
                    .filter(|id| node_ids.contains(*id))
                    .map(str::to_owned)
                    .collect::<Vec<_>>();
                if [endpoint_id(source), endpoint_id(target)]
                    .into_iter()
                    .any(|endpoint| endpoint.is_some_and(|id| !node_ids.contains(id)))
                {
                    report
                        .external_or_dangling_references
                        .push(assertion.assertion_id.to_string());
                }
                report.owned_constraints.push(OwnedIntentConstraint {
                    assertion_id: assertion.assertion_id.to_string(),
                    owners,
                });
            }
            PlannedAssertionTarget::Cardinality { subject, .. } => {
                let owners = endpoint_id(subject)
                    .into_iter()
                    .filter(|id| node_ids.contains(*id))
                    .map(str::to_owned)
                    .collect();
                if endpoint_id(subject).is_some_and(|id| !node_ids.contains(id)) {
                    report
                        .external_or_dangling_references
                        .push(assertion.assertion_id.to_string());
                }
                report.owned_constraints.push(OwnedIntentConstraint {
                    assertion_id: assertion.assertion_id.to_string(),
                    owners,
                });
            }
            PlannedAssertionTarget::Node { .. } => {}
        }
    }
    report.external_or_dangling_references.sort();
    report.external_or_dangling_references.dedup();
    if !report.external_or_dangling_references.is_empty() {
        report.issues.push(issue(
            "dangling_reference",
            None,
            "active containment endpoint is not an active node",
        ));
    }
    if !report.multiple_parents.is_empty() {
        report.issues.push(issue(
            "multiple_parents",
            None,
            "a constituent has ambiguous containment ownership",
        ));
    }
    if !report.cycles.is_empty() {
        report.issues.push(issue(
            "containment_cycle",
            None,
            "containment closure contains a cycle",
        ));
    }
    if !report.cross_root_reachability.is_empty() {
        report.issues.push(issue(
            "cross_root_reachability",
            None,
            "a constituent reaches more than one root",
        ));
    }
    report.valid = report.lifecycle == IntentSetLifecycle::Concrete
        && report.applicability == IntentSetApplicability::Applicable
        && report.issues.is_empty()
        && report.external_or_dangling_references.is_empty()
        && report.node_closure.len() == node_ids.len();
    report
}

fn containment_cycles<'a>(
    parents: &BTreeMap<String, BTreeSet<String>>,
    nodes: impl Iterator<Item = &'a str>,
) -> Vec<Vec<String>> {
    fn visit(
        node: &str,
        parents: &BTreeMap<String, BTreeSet<String>>,
        visiting: &mut Vec<String>,
        visited: &mut BTreeSet<String>,
        cycles: &mut BTreeSet<Vec<String>>,
    ) {
        if let Some(start) = visiting.iter().position(|item| item == node) {
            let mut cycle = visiting[start..].to_vec();
            cycle.sort();
            cycle.dedup();
            cycles.insert(cycle);
            return;
        }
        if !visited.insert(node.to_owned()) {
            return;
        }
        visiting.push(node.to_owned());
        if let Some(parent_set) = parents.get(node) {
            for parent in parent_set {
                visit(parent, parents, visiting, visited, cycles);
            }
        }
        visiting.pop();
    }

    let mut visited = BTreeSet::new();
    let mut cycles = BTreeSet::new();
    for node in nodes {
        visit(node, parents, &mut Vec::new(), &mut visited, &mut cycles);
    }
    cycles.into_iter().collect()
}

fn endpoint_id(endpoint: &AssertionEndpoint) -> Option<&str> {
    match endpoint {
        AssertionEndpoint::PlannedElement(value) => Some(value.planned_element_id.as_str()),
        AssertionEndpoint::Selector(_) => None,
    }
}

fn issue(code: &'static str, assertion_id: Option<&str>, detail: &str) -> IntentSetIssue {
    IntentSetIssue {
        code,
        assertion_id: assertion_id.map(str::to_owned),
        detail: detail.into(),
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::planned_assertions::{
        AssertionProposal, AssertionTransition, ReviewAttribution, RevisionAttribution,
    };
    use elements_schema::{ContentWitness, ProjectId, V6Identity, V6Provenance, V6ProvenanceKind};

    fn context(plane: Option<&str>) -> ApplicabilityContext {
        serde_json::from_value(
            serde_json::json!({"project_id":"project:test", "semantic_plane":plane}),
        )
        .unwrap()
    }

    fn accepted(id: &str, target: serde_json::Value) -> Vec<PlannedArchitectureAssertion> {
        let authority = RetainedAssertions::default();
        let first = authority
            .preview_proposal(
                RevisionAttribution {
                    revision_id: V6Identity::new(format!("revision:{id}:1")).unwrap(),
                    recorded_at: V6Identity::new("2026-08-12T00:00:00Z").unwrap(),
                    provenance: V6Provenance {
                        kind: V6ProvenanceKind::Declared,
                        actor: V6Identity::new("user:test").unwrap(),
                        authority_witness: None,
                    },
                },
                AssertionProposal {
                    assertion_id: V6Identity::new(id).unwrap(),
                    project_id: ProjectId::new("project:test").unwrap(),
                    applicability: context(Some("semantic")),
                    rationale: "test".into(),
                    target: serde_json::from_value(target).unwrap(),
                    realization_work_refs: Vec::new(),
                },
            )
            .unwrap();
        let proposed = RetainedAssertions::try_from_records([first.clone()]).unwrap();
        let second = proposed
            .preview_transition(
                id,
                RevisionAttribution {
                    revision_id: V6Identity::new(format!("revision:{id}:2")).unwrap(),
                    recorded_at: V6Identity::new("2026-08-12T00:00:01Z").unwrap(),
                    provenance: V6Provenance {
                        kind: V6ProvenanceKind::Declared,
                        actor: V6Identity::new("user:reviewer").unwrap(),
                        authority_witness: None,
                    },
                },
                AssertionTransition::Accept(ReviewAttribution {
                    actor: V6Identity::new("user:reviewer").unwrap(),
                    authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64)))
                        .unwrap(),
                    rationale: V6Identity::new("accepted").unwrap(),
                }),
            )
            .unwrap();
        vec![first, second]
    }

    fn node(id: &str, kind: &str) -> Vec<PlannedArchitectureAssertion> {
        accepted(
            id,
            serde_json::json!({"kind":"node","name":id,"element_kind":kind,"direct_realization":"unasserted"}),
        )
    }

    fn placement(id: &str, parent: &str, child: &str) -> Vec<PlannedArchitectureAssertion> {
        accepted(
            id,
            serde_json::json!({"kind":"placement","ancestor":{"planned_element_id":parent},"descendant":{"planned_element_id":child},"match":"direct","composition_type_ids":[SEMANTIC_MEMBER_OF]}),
        )
    }

    fn report(records: Vec<PlannedArchitectureAssertion>) -> RootedIntentSetReport {
        analyze_rooted_intent_set(
            &RetainedAssertions::try_from_records(records).unwrap(),
            &context(Some("semantic")),
        )
    }

    #[test]
    fn rootless_and_one_root_sets_are_distinguished() {
        let mut rootless = node("plan:package", "semantic/package");
        let result = report(rootless.clone());
        assert_eq!(result.lifecycle, IntentSetLifecycle::Rootless);
        assert!(!result.is_valid());
        rootless.extend(node("plan:root", SEMANTIC_CODEBASE_KIND));
        rootless.extend(placement("place:package", "plan:root", "plan:package"));
        let result = report(rootless);
        assert_eq!(result.roots, vec!["plan:root"]);
        assert_eq!(result.top_level_constituents, vec!["plan:package"]);
        assert!(result.is_valid());
    }

    #[test]
    fn accepted_derived_as_built_nodes_form_a_rooted_set() {
        let mut records = node("plan:root", SEMANTIC_CODEBASE_KIND);
        records.extend(node("plan:package", "semantic/package"));
        records.extend(placement("place:package", "plan:root", "plan:package"));
        for assertion in &mut records {
            assertion.provenance.kind = V6ProvenanceKind::Derived;
            assertion.content_witness = elements_schema::compute_v6_content_witness(
                &elements_schema::V6Record::PlannedAssertion(assertion.clone()),
            )
            .unwrap();
        }

        let result = report(records);

        assert_eq!(result.lifecycle, IntentSetLifecycle::Concrete);
        assert_eq!(result.roots, vec!["plan:root"]);
        assert_eq!(result.node_closure, vec!["plan:package", "plan:root"]);
        assert!(result.is_valid());
    }

    #[test]
    fn multi_root_cycle_and_multiple_parent_failures_are_typed() {
        let mut records = node("plan:r1", SEMANTIC_CODEBASE_KIND);
        records.extend(node("plan:r2", SEMANTIC_CODEBASE_KIND));
        records.extend(node("plan:a", "semantic/package"));
        records.extend(node("plan:b", "semantic/package"));
        records.extend(placement("place:a1", "plan:r1", "plan:a"));
        records.extend(placement("place:a2", "plan:r2", "plan:a"));
        records.extend(placement("place:ab", "plan:a", "plan:b"));
        records.extend(placement("place:ba", "plan:b", "plan:a"));
        let result = report(records);
        assert_eq!(result.lifecycle, IntentSetLifecycle::MultipleRoots);
        assert!(result.multiple_parents.contains_key("plan:a"));
        assert!(!result.cycles.is_empty());
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.code == "cross_root_reachability")
        );
        assert!(!result.is_valid());
    }

    #[test]
    fn selectors_constraints_and_applicability_do_not_become_constituent_nodes() {
        let mut records = node("plan:root", SEMANTIC_CODEBASE_KIND);
        records.extend(accepted("constraint:selector", serde_json::json!({"kind":"cardinality","subject":{"selector":{"element_kinds":["semantic/package"]}},"relationship_type_id":"elements.core/semantic_member_of","direction":"outgoing","minimum":0,"maximum":"unbounded","membership":"exhaustive"})));
        let result = report(records);
        assert_eq!(result.node_closure, vec!["plan:root"]);
        assert_eq!(result.owned_constraints.len(), 1);
        assert!(result.is_valid());
        let mismatched =
            RetainedAssertions::try_from_records(node("plan:root", SEMANTIC_CODEBASE_KIND))
                .unwrap();
        let result = analyze_rooted_intent_set(&mismatched, &context(None));
        assert_eq!(result.applicability, IntentSetApplicability::Indeterminate);
        assert!(!result.is_valid());
    }

    #[test]
    fn dangling_non_containment_placement_endpoint_is_invalid() {
        let mut records = node("plan:root", SEMANTIC_CODEBASE_KIND);
        records.extend(accepted(
            "place:missing",
            serde_json::json!({
                "kind":"placement",
                "ancestor":{"planned_element_id":"plan:root"},
                "descendant":{"planned_element_id":"plan:missing"},
                "match":"descendant_path",
                "composition_type_ids":[SEMANTIC_MEMBER_OF],
                "allowed_intermediate_kinds":["semantic/package"]
            }),
        ));
        let result = report(records);
        assert_eq!(result.lifecycle, IntentSetLifecycle::Concrete);
        assert_eq!(
            result.external_or_dangling_references,
            vec!["place:missing"]
        );
        assert!(!result.is_valid());
    }

    #[test]
    fn layered_multiple_parent_graph_is_bounded_and_deterministic() {
        let mut records = node("plan:root", SEMANTIC_CODEBASE_KIND);
        let mut previous = vec!["plan:root".to_owned()];
        for level in 0..12 {
            let current = [format!("plan:{level}:a"), format!("plan:{level}:b")];
            for child in &current {
                records.extend(node(child, "semantic/package"));
                for parent in &previous {
                    records.extend(placement(&format!("place:{parent}:{child}"), parent, child));
                }
            }
            previous = current.into_iter().collect();
        }
        let first = report(records.clone());
        let second = report(records);
        assert_eq!(first, second);
        assert_eq!(first.node_closure.len(), 25);
        assert_eq!(first.multiple_parents.len(), 22);
        assert!(!first.is_valid());
    }
}
