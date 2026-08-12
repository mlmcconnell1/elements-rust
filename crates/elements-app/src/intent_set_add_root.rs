//! Reviewed migration of a rootless v6 intent set to one semantic root.
//!
//! Planning is read-only. The resulting plan is deliberately handed to the
//! shared intent-set transaction gate for retention, review, and one atomic
//! compare-and-set application.

use std::{collections::BTreeSet, fs, io, path::Path};

use elements_core::intent_set::{
    SEMANTIC_CODEBASE_KIND, SEMANTIC_MEMBER_OF, analyze_rooted_intent_set,
};
use elements_core::planned_assertions::RetainedAssertions;
use elements_schema::{
    ApplicabilityContext, AssertionEndpoint, AssertionLifecycle, AssertionLifecycleDecision,
    AssertionLifecycleDecisionKind, ContentWitness, DirectRealization, IntentSetAssertionEffect,
    IntentSetEffectOperation, IntentSetTransactionOperation, IntentSetTransactionPlan,
    PlannedArchitectureAssertion, PlannedAssertionTarget, PlannedElementEndpoint,
    RelationshipTypeId, V6_PLANNED_ASSERTION_SCHEMA_VERSION, V6Identity, V6Provenance,
    V6ProvenanceKind, V6Record, compute_v6_content_witness, decode_v6_record, validate_v6_records,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::intent_set_transaction_gate::{
    DEFAULT_V6_AUTHORITY, INTENT_SET_TRANSACTION_SCHEMA_VERSION, finalize_plan,
};
use crate::{ErrorKind, MachineError};

pub const INTENT_SET_ADD_ROOT_SCHEMA_VERSION: &str = "elements.intent_set_add_root/1.0";

/// User-supplied, deterministic inputs for one add-root migration preview.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentSetAddRootRequest {
    pub schema_version: String,
    pub root_assertion_id: V6Identity,
    pub root_revision_id: V6Identity,
    pub root_name: V6Identity,
    pub applicability: ApplicabilityContext,
    pub actor: V6Identity,
    pub recorded_at: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: String,
}

/// Build an add-root transaction without changing repository state.
///
/// The planner preserves every existing record and appends one accepted
/// `semantic/codebase` node plus one accepted direct membership assertion for
/// each currently parentless active node.
///
/// # Errors
/// Returns an error when the authority, request, rooted-set state, or
/// prospective transaction is invalid.
///
/// # Panics
/// This function only uses infallible identities for compile-time constants;
/// a panic would indicate that one of those constants was changed to an
/// invalid v6 identity.
#[allow(clippy::too_many_lines)]
pub fn plan_add_root(
    repository_root: &Path,
    request: &IntentSetAddRootRequest,
) -> Result<IntentSetTransactionPlan, MachineError> {
    validate_request(request)?;
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let source = read_optional(&authority_path)?;
    let records = decode_records(&source, &authority_path)?;
    if let Some(issue) = validate_v6_records(&records).issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    let assertions = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(value) => Some(value.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    let retained = RetainedAssertions::try_from_records(assertions.clone())
        .map_err(|error| invalid(error.to_string()))?;
    let report = analyze_rooted_intent_set(&retained, &request.applicability);
    if report.applicability != elements_core::intent_set::IntentSetApplicability::Applicable {
        return Err(invalid("intent-set applicability is not exact"));
    }
    if report.lifecycle != elements_core::intent_set::IntentSetLifecycle::Rootless {
        return Err(invalid(match report.lifecycle {
            elements_core::intent_set::IntentSetLifecycle::Empty => {
                "cannot add a root to an empty intent set"
            }
            elements_core::intent_set::IntentSetLifecycle::Concrete => {
                "cannot add a root to an already-rooted intent set"
            }
            elements_core::intent_set::IntentSetLifecycle::MultipleRoots => {
                "cannot add a root to an intent set with multiple roots"
            }
            elements_core::intent_set::IntentSetLifecycle::Invalid => {
                "cannot add a root to an invalid intent set"
            }
            elements_core::intent_set::IntentSetLifecycle::Rootless => unreachable!(),
        }));
    }
    if report
        .issues
        .iter()
        .any(|issue| issue.code != "missing_root")
        || !report.external_or_dangling_references.is_empty()
        || !report.multiple_parents.is_empty()
        || !report.cycles.is_empty()
        || !report.cross_root_reachability.is_empty()
    {
        return Err(invalid(
            "rootless intent set has ambiguous, cyclic, or dangling containment",
        ));
    }

    let nodes = retained
        .normative(&request.applicability)
        .filter(|assertion| matches!(&assertion.target, PlannedAssertionTarget::Node { .. }))
        .map(|assertion| assertion.assertion_id.to_string())
        .collect::<BTreeSet<_>>();
    let children_with_parents = retained
        .normative(&request.applicability)
        .filter_map(|assertion| match &assertion.target {
            PlannedAssertionTarget::Placement {
                ancestor,
                descendant,
                match_semantics: elements_schema::PlacementMatch::Direct,
                composition_type_ids,
                ..
            } if (composition_type_ids.is_empty()
                || composition_type_ids
                    .iter()
                    .any(|id| id.as_str() == SEMANTIC_MEMBER_OF)) =>
            {
                let AssertionEndpoint::PlannedElement(parent) = ancestor else {
                    return None;
                };
                let AssertionEndpoint::PlannedElement(child) = descendant else {
                    return None;
                };
                Some((
                    parent.planned_element_id.as_str(),
                    child.planned_element_id.as_str(),
                ))
            }
            _ => None,
        })
        .filter(|(parent, child)| nodes.contains(*parent) && nodes.contains(*child))
        .map(|(_, child)| child.to_owned())
        .collect::<BTreeSet<_>>();
    let top_level = nodes
        .difference(&children_with_parents)
        .cloned()
        .collect::<Vec<_>>();
    if top_level.is_empty() {
        return Err(invalid("rootless intent set has no parentless constituent"));
    }
    if top_level.len() + 1 > elements_schema::INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS {
        return Err(invalid("root migration exceeds the assertion-effect bound"));
    }

    if assertions
        .iter()
        .any(|assertion| assertion.assertion_id == request.root_assertion_id)
        || assertions
            .iter()
            .any(|assertion| assertion.id == request.root_revision_id)
    {
        return Err(invalid("requested root identity is already retained"));
    }

    let mut append_records = Vec::with_capacity(top_level.len() + 1);
    let root = accepted_assertion(
        request.root_assertion_id.clone(),
        request.root_revision_id.clone(),
        request,
        PlannedAssertionTarget::Node {
            name: request.root_name.clone(),
            description: Some("semantic/codebase root for the intent set".into()),
            element_kind: V6Identity::new(SEMANTIC_CODEBASE_KIND).expect("static kind"),
            direct_realization: DirectRealization::Required,
        },
    )?;
    append_records.push(root);
    for child in top_level {
        let membership_id = V6Identity::new(format!(
            "{}:membership:{}",
            request.root_assertion_id, child
        ))
        .map_err(|error| invalid(format!("membership assertion identity: {error}")))?;
        let membership_revision_id = V6Identity::new(format!("{membership_id}:revision:1"))
            .map_err(|error| invalid(format!("membership revision identity: {error}")))?;
        if assertions
            .iter()
            .any(|assertion| assertion.assertion_id == membership_id)
            || assertions
                .iter()
                .any(|assertion| assertion.id == membership_revision_id)
        {
            return Err(invalid("derived membership identity is already retained"));
        }
        append_records.push(accepted_assertion(
            membership_id,
            membership_revision_id,
            request,
            PlannedAssertionTarget::Placement {
                ancestor: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                    planned_element_id: request.root_assertion_id.clone(),
                }),
                descendant: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                    planned_element_id: V6Identity::new(child)
                        .map_err(|error| invalid(format!("child identity: {error}")))?,
                }),
                match_semantics: elements_schema::PlacementMatch::Direct,
                composition_type_ids: vec![
                    RelationshipTypeId::new(SEMANTIC_MEMBER_OF).expect("static relationship"),
                ],
                composition_family_id: None,
                allowed_intermediate_kinds: Vec::new(),
                prohibited_intermediate_kinds: Vec::new(),
            },
        )?);
    }

    let append_jsonl = append_records
        .iter()
        .map(|record| {
            serde_json::to_string(&V6Record::PlannedAssertion(record.clone()))
                .map_err(|error| invalid(format!("encode root migration record: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?
        .join("\n")
        + "\n";
    let assertion_effects = append_records
        .iter()
        .map(|record| IntentSetAssertionEffect {
            operation: IntentSetEffectOperation::Append,
            assertion_id: record.assertion_id.clone(),
            previous_revision_id: None,
            previous_content_witness: None,
            revision_id: record.id.clone(),
            revision_content_witness: record.content_witness.clone(),
        })
        .collect::<Vec<_>>();
    let affected_revision_ids = assertion_effects
        .iter()
        .map(|effect| effect.revision_id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    finalize_plan(IntentSetTransactionPlan {
        schema_version: INTENT_SET_TRANSACTION_SCHEMA_VERSION.into(),
        operation: IntentSetTransactionOperation::AddRoot,
        source_content_witness: bytes_witness(&source),
        plan_digest: zero_witness(),
        assertion_effects,
        correspondence_effects: Vec::new(),
        affected_revision_ids,
        append_jsonl,
    })
}

fn validate_request(request: &IntentSetAddRootRequest) -> Result<(), MachineError> {
    if request.schema_version != INTENT_SET_ADD_ROOT_SCHEMA_VERSION {
        return Err(invalid("unsupported intent-set add-root request schema"));
    }
    if request.rationale.trim().is_empty() || request.rationale.len() > 4096 {
        return Err(invalid("add-root rationale is blank or oversized"));
    }
    V6Identity::new(request.rationale.clone())
        .map_err(|error| invalid(format!("add-root rationale identity: {error}")))?;
    Ok(())
}

fn accepted_assertion(
    assertion_id: V6Identity,
    revision_id: V6Identity,
    request: &IntentSetAddRootRequest,
    target: PlannedAssertionTarget,
) -> Result<PlannedArchitectureAssertion, MachineError> {
    let mut record = PlannedArchitectureAssertion {
        schema_version: V6_PLANNED_ASSERTION_SCHEMA_VERSION.into(),
        record_type: "planned_architecture_assertion".into(),
        id: revision_id,
        assertion_id,
        revision: 1,
        content_witness: zero_witness(),
        recorded_at: request.recorded_at.clone(),
        project_id: request.applicability.project_id.clone(),
        lifecycle: AssertionLifecycle::Accepted,
        applicability: request.applicability.clone(),
        provenance: V6Provenance {
            kind: V6ProvenanceKind::Imported,
            actor: request.actor.clone(),
            authority_witness: Some(request.authority_witness.clone()),
        },
        rationale: request.rationale.clone(),
        target,
        realization_work_refs: Vec::new(),
        lifecycle_decision: Some(AssertionLifecycleDecision {
            kind: AssertionLifecycleDecisionKind::Acceptance,
            actor: request.actor.clone(),
            authority_witness: request.authority_witness.clone(),
            decided_at: request.recorded_at.clone(),
            rationale: V6Identity::new(request.rationale.clone())
                .map_err(|error| invalid(format!("acceptance rationale: {error}")))?,
            replacement_assertion_id: None,
        }),
    };
    let wrapped = V6Record::PlannedAssertion(record.clone());
    record.content_witness = compute_v6_content_witness(&wrapped)
        .map_err(|error| invalid(format!("compute assertion witness: {error}")))?;
    if let Some(issue) = V6Record::PlannedAssertion(record.clone())
        .validate()
        .issues
        .first()
    {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    Ok(record)
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(crate::io_machine_error(
            "read intent-set authority",
            path,
            &error,
        )),
    }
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

fn bytes_witness(bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize())).expect("sha256 witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    use elements_core::intent_set::{IntentSetLifecycle, analyze_rooted_intent_set};
    use elements_core::planned_assertions::{
        AssertionProposal, AssertionTransition, ReviewAttribution, RevisionAttribution,
    };
    use elements_schema::{ContentWitness, ProjectId, V6Provenance, V6ProvenanceKind};
    use tempfile::TempDir;

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:hhp-lab",
            "semantic_plane": "semantic:rust"
        }))
        .unwrap()
    }

    fn accepted(id: &str, target: PlannedAssertionTarget) -> Vec<PlannedArchitectureAssertion> {
        let store = RetainedAssertions::default();
        let first = store
            .preview_proposal(
                RevisionAttribution {
                    revision_id: V6Identity::new(format!("revision:{id}:1")).unwrap(),
                    recorded_at: V6Identity::new("2026-08-12T00:00:00Z").unwrap(),
                    provenance: V6Provenance {
                        kind: V6ProvenanceKind::Declared,
                        actor: V6Identity::new("actor:legacy").unwrap(),
                        authority_witness: None,
                    },
                },
                AssertionProposal {
                    assertion_id: V6Identity::new(id).unwrap(),
                    project_id: ProjectId::new("project:hhp-lab").unwrap(),
                    applicability: context(),
                    rationale: "legacy assertion".into(),
                    target,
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
                        actor: V6Identity::new("actor:legacy-reviewer").unwrap(),
                        authority_witness: None,
                    },
                },
                AssertionTransition::Accept(ReviewAttribution {
                    actor: V6Identity::new("actor:legacy-reviewer").unwrap(),
                    authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64)))
                        .unwrap(),
                    rationale: V6Identity::new("accepted legacy assertion").unwrap(),
                }),
            )
            .unwrap();
        vec![first, second]
    }

    fn node(id: &str) -> Vec<PlannedArchitectureAssertion> {
        accepted(
            id,
            PlannedAssertionTarget::Node {
                name: V6Identity::new(id).unwrap(),
                description: None,
                element_kind: V6Identity::new("semantic/package").unwrap(),
                direct_realization: DirectRealization::Unasserted,
            },
        )
    }

    fn placement(id: &str, parent: &str, child: &str) -> Vec<PlannedArchitectureAssertion> {
        accepted(
            id,
            PlannedAssertionTarget::Placement {
                ancestor: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                    planned_element_id: V6Identity::new(parent).unwrap(),
                }),
                descendant: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                    planned_element_id: V6Identity::new(child).unwrap(),
                }),
                match_semantics: elements_schema::PlacementMatch::Direct,
                composition_type_ids: vec![RelationshipTypeId::new(SEMANTIC_MEMBER_OF).unwrap()],
                composition_family_id: None,
                allowed_intermediate_kinds: Vec::new(),
                prohibited_intermediate_kinds: Vec::new(),
            },
        )
    }

    fn authority_root() -> TempDir {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(DEFAULT_V6_AUTHORITY);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut records = node("plan:package");
        records.extend(node("plan:module"));
        let bytes = records
            .iter()
            .map(|record| {
                serde_json::to_string(&V6Record::PlannedAssertion(record.clone())).unwrap()
            })
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(path, format!("{bytes}\n")).unwrap();
        root
    }

    fn request() -> IntentSetAddRootRequest {
        IntentSetAddRootRequest {
            schema_version: INTENT_SET_ADD_ROOT_SCHEMA_VERSION.into(),
            root_assertion_id: V6Identity::new("plan:hhp-lab").unwrap(),
            root_revision_id: V6Identity::new("revision:plan:hhp-lab:1").unwrap(),
            root_name: V6Identity::new("HHP-Lab").unwrap(),
            applicability: context(),
            actor: V6Identity::new("actor:migration").unwrap(),
            recorded_at: V6Identity::new("2026-08-12T01:00:00Z").unwrap(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
            rationale: "reviewed migration of the rootless HHP-Lab intent set".into(),
        }
    }

    fn all_records(root: &Path) -> Vec<V6Record> {
        decode_records(
            &fs::read(root.join(DEFAULT_V6_AUTHORITY)).unwrap(),
            &root.join(DEFAULT_V6_AUTHORITY),
        )
        .unwrap()
    }

    #[test]
    fn plans_and_applies_one_root_with_deterministic_memberships() {
        let root = authority_root();
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        let plan = plan_add_root(root.path(), &request()).unwrap();
        assert_eq!(plan.operation, IntentSetTransactionOperation::AddRoot);
        assert_eq!(plan.assertion_effects.len(), 3);
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );

        crate::intent_set_transaction_gate::retain_plan(root.path(), &plan).unwrap();
        crate::intent_set_transaction_gate::record_decision(
            root.path(),
            &plan,
            crate::intent_set_transaction_gate::IntentSetDecisionInput {
                decision: elements_schema::IntentSetDecisionDisposition::Accept,
                actor: V6Identity::new("actor:reviewer").unwrap(),
                reason: "accept deterministic root migration".into(),
                decided_at: V6Identity::new("2026-08-12T01:01:00Z").unwrap(),
            },
        )
        .unwrap();
        crate::intent_set_transaction_gate::apply_approved(
            root.path(),
            &plan,
            &crate::intent_set_transaction_gate::IntentSetApplyInput {
                actor: V6Identity::new("actor:reviewer").unwrap(),
                applied_at: V6Identity::new("2026-08-12T01:02:00Z").unwrap(),
            },
        )
        .unwrap();

        let records = all_records(root.path());
        let assertions = records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let retained = RetainedAssertions::try_from_records(assertions).unwrap();
        let report = analyze_rooted_intent_set(&retained, &context());
        assert_eq!(report.lifecycle, IntentSetLifecycle::Concrete);
        assert_eq!(report.roots, vec!["plan:hhp-lab"]);
        assert_eq!(
            report.top_level_constituents,
            vec!["plan:module".to_owned(), "plan:package".to_owned()]
        );
        assert!(report.is_valid());
        assert!(report.node_closure.contains(&"plan:package".to_owned()));
        assert!(report.node_closure.contains(&"plan:module".to_owned()));
    }

    #[test]
    fn rejects_existing_root_without_writing() {
        let root = authority_root();
        let mut records = all_records(root.path());
        let existing = accepted(
            "plan:existing-root",
            PlannedAssertionTarget::Node {
                name: V6Identity::new("existing").unwrap(),
                description: None,
                element_kind: V6Identity::new(SEMANTIC_CODEBASE_KIND).unwrap(),
                direct_realization: DirectRealization::Required,
            },
        );
        records.extend(existing.into_iter().map(V6Record::PlannedAssertion));
        let bytes = records
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", bytes.join("\n")),
        )
        .unwrap();
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        assert!(plan_add_root(root.path(), &request()).is_err());
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );
    }

    #[test]
    fn rejects_cyclic_containment_without_writing() {
        let root = authority_root();
        let mut records = all_records(root.path());
        records.extend(
            placement("place:package-module", "plan:package", "plan:module")
                .into_iter()
                .map(V6Record::PlannedAssertion),
        );
        records.extend(
            placement("place:module-package", "plan:module", "plan:package")
                .into_iter()
                .map(V6Record::PlannedAssertion),
        );
        let bytes = records
            .iter()
            .map(|record| serde_json::to_string(record).unwrap())
            .collect::<Vec<_>>();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}\n", bytes.join("\n")),
        )
        .unwrap();
        let before = fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap();
        assert!(plan_add_root(root.path(), &request()).is_err());
        assert_eq!(
            fs::read(root.path().join(DEFAULT_V6_AUTHORITY)).unwrap(),
            before
        );
    }
}
