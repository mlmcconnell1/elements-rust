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
        basis_source_content_witness: None,
        plan_digest: zero_witness(),
        assertion_effects,
        correspondence_effects: Vec::new(),
        affected_revision_ids,
        append_jsonl,
        basis_append_jsonl: String::new(),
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
    use std::{collections::BTreeMap, io::Write, path::Path};

    use elements_core::intent_set::{IntentSetLifecycle, analyze_rooted_intent_set};
    use elements_core::planned_assertions::{
        AssertionProposal, AssertionTransition, ReviewAttribution, RevisionAttribution,
    };
    use elements_core::registry::Registry;
    use elements_schema::{
        ContentWitness, CorrespondenceCandidate, CorrespondenceCandidateDisposition,
        CorrespondenceMechanism, IntentSetApplicationOutcome, ProjectId, SnapshotWitness,
        V6Provenance, V6ProvenanceKind,
    };
    use tempfile::TempDir;

    use crate::{
        intent_set_replace::{
            INTENT_SET_REPLACE_SCHEMA_VERSION, IntentSetReplaceRequest, plan_replace,
        },
        intent_set_transaction_gate::{
            IntentSetApplyInput, IntentSetDecisionInput, apply_approved, audit, record_decision,
            retain_plan,
        },
        scaffold::{ScaffoldOptions, default_extractors, generate},
        workflow_v6::{
            V6ArchitectureEvaluator, WORKFLOW_SCHEMA_VERSION, WorkflowDataset, WorkflowDetail,
            WorkflowOperationRequest, WorkflowPageRequest, WorkflowRequest, WorkflowRole, execute,
        },
    };

    fn context() -> ApplicabilityContext {
        serde_json::from_value(serde_json::json!({
            "project_id": "project:hhp-lab",
            "semantic_plane": "elements.plane/source"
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

    fn padded(
        mut records: Vec<PlannedArchitectureAssertion>,
        label: &str,
    ) -> Vec<PlannedArchitectureAssertion> {
        for record in &mut records {
            record.rationale = format!("HHP-Lab-shaped {label} evidence {}", "x".repeat(2300));
            record.content_witness = zero_witness();
            record.content_witness =
                compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone())).unwrap();
        }
        records
    }

    fn cardinality(id: &str, subject: &str) -> Vec<PlannedArchitectureAssertion> {
        accepted(
            id,
            serde_json::from_value(serde_json::json!({
                "kind": "cardinality",
                "subject": {"planned_element_id": subject},
                "relationship_type_id": "elements.core/semantic_member_of",
                "direction": "outgoing",
                "minimum": 1,
                "maximum": "unbounded",
                "membership": "open"
            }))
            .unwrap(),
        )
    }

    fn realizable_node(id: &str) -> Vec<PlannedArchitectureAssertion> {
        let mut records = node(id);
        for record in &mut records {
            let PlannedAssertionTarget::Node {
                direct_realization, ..
            } = &mut record.target
            else {
                unreachable!()
            };
            *direct_realization = DirectRealization::Permitted;
            record.content_witness = zero_witness();
            record.content_witness =
                compute_v6_content_witness(&V6Record::PlannedAssertion(record.clone())).unwrap();
        }
        records
    }

    fn write_jsonl(path: &Path, records: &[V6Record]) {
        let mut bytes = Vec::new();
        for record in records {
            serde_json::to_writer(&mut bytes, record).unwrap();
            bytes.push(b'\n');
        }
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    #[allow(clippy::too_many_lines)]
    fn hhp_lab_scale_rootless_authority() -> (TempDir, SnapshotWitness) {
        const NODE_HEADS: usize = 91;
        const PLACEMENT_HEADS: usize = 12;
        const CARDINALITY_HEADS: usize = 93;
        const CORRESPONDENCE_HEADS: usize = 112;
        const SELECTED_CORRESPONDENCE_HEADS: usize = 87;

        let root = tempfile::tempdir().unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(".elements/elements.project.json"),
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:hhp-lab"}"#,
        )
        .unwrap();
        fs::create_dir_all(root.path().join("src")).unwrap();
        fs::write(
            root.path().join("Cargo.toml"),
            "[package]\nname = \"hhp-scale-fixture\"\nversion = \"0.1.0\"\nedition = \"2024\"\n",
        )
        .unwrap();
        fs::write(root.path().join("src/lib.rs"), "pub fn dogfood() {}\n").unwrap();
        let scaffold = generate(
            root.path(),
            &ScaffoldOptions::default(),
            &default_extractors(),
            &mut Registry::new(),
        )
        .unwrap();
        let observations = scaffold.semantic_records;
        let observed_root = observations
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.element_kind.as_str() == "codebase" => {
                    Some(value.clone())
                }
                _ => None,
            })
            .expect("scaffold codebase root");
        let observed_unit = observations
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value)
                    if value.id != observed_root.id
                        && matches!(
                            value.element_kind.as_str(),
                            "package" | "directory" | "file"
                        ) =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .expect("scaffold source unit");
        let snapshot = observed_root.snapshot.clone();
        write_jsonl(
            &root.path().join(".elements/elements.observations.jsonl"),
            &observations,
        );

        let mut assertions = Vec::new();
        for index in 0..NODE_HEADS {
            assertions.extend(padded(
                realizable_node(&format!("plan:hhp-node:{index:03}")),
                &format!("node {index:03}"),
            ));
        }
        for index in 1..=PLACEMENT_HEADS {
            assertions.extend(padded(
                placement(
                    &format!("placement:hhp:{index:03}"),
                    "plan:hhp-node:000",
                    &format!("plan:hhp-node:{index:03}"),
                ),
                &format!("placement {index:03}"),
            ));
        }
        for index in 0..CARDINALITY_HEADS {
            assertions.extend(padded(
                cardinality(
                    &format!("cardinality:hhp:{index:03}"),
                    &format!("plan:hhp-node:{:03}", index % NODE_HEADS),
                ),
                &format!("cardinality {index:03}"),
            ));
        }
        let current = assertions
            .iter()
            .filter(|assertion| assertion.revision == 2)
            .map(|assertion| (assertion.assertion_id.to_string(), assertion.clone()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(current.len(), 196);
        assert_eq!(
            current
                .values()
                .filter(|assertion| matches!(assertion.target, PlannedAssertionTarget::Node { .. }))
                .count(),
            NODE_HEADS
        );

        let template = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
            .lines()
            .filter_map(|line| decode_v6_record(line).ok())
            .find_map(|record| match record {
                V6Record::Correspondence(value) => Some(value),
                _ => None,
            })
            .unwrap();
        let mut authority = assertions
            .into_iter()
            .map(V6Record::PlannedAssertion)
            .collect::<Vec<_>>();
        let correspondence_assertions = current
            .values()
            .filter(|assertion| matches!(assertion.target, PlannedAssertionTarget::Node { .. }))
            .chain(current.values().filter(|assertion| {
                !matches!(assertion.target, PlannedAssertionTarget::Node { .. })
            }))
            .take(CORRESPONDENCE_HEADS);
        for (index, assertion) in correspondence_assertions.enumerate() {
            let mut correspondence = template.clone();
            correspondence.correspondence_id =
                V6Identity::new(format!("correspondence:hhp:{index:03}")).unwrap();
            correspondence.revision_id =
                V6Identity::new(format!("correspondence-revision:hhp:{index:03}:1")).unwrap();
            correspondence.planned_assertion_id = assertion.assertion_id.clone();
            correspondence.planned_assertion_revision_id = assertion.id.clone();
            correspondence.planned_assertion_witness = assertion.content_witness.clone();
            correspondence.semantic_plane = observed_unit
                .applicability
                .semantic_plane
                .clone()
                .expect("scaffold semantic plane");
            correspondence.mechanism = CorrespondenceMechanism::Migration;
            correspondence.mechanism_evidence = V6Identity::new("migration:hhp-scale").unwrap();
            correspondence.snapshot = snapshot.clone();
            correspondence.applicability = observed_unit.applicability.clone();
            correspondence.input_witnesses = vec![assertion.content_witness.clone()];
            correspondence.supersedes = None;
            if index < SELECTED_CORRESPONDENCE_HEADS {
                correspondence.candidates = vec![CorrespondenceCandidate {
                    observed_element_id: observed_unit.id.clone(),
                    observed_state_witness: observed_unit.content_witness.clone(),
                    disposition: CorrespondenceCandidateDisposition::Compatible,
                    confidence: 1.0,
                    rationale: V6Identity::new("reviewed HHP-scale counterpart").unwrap(),
                }];
                correspondence.selected_primary_element_id = Some(observed_unit.id.clone());
                correspondence.confidence = Some(1.0);
            } else {
                correspondence.candidates.clear();
                correspondence.selected_primary_element_id = None;
                correspondence.confidence = None;
            }
            correspondence.ambiguous = false;
            correspondence.content_witness = zero_witness();
            correspondence.content_witness =
                compute_v6_content_witness(&V6Record::Correspondence(correspondence.clone()))
                    .unwrap();
            authority.push(V6Record::Correspondence(correspondence));
        }
        write_jsonl(&root.path().join(DEFAULT_V6_AUTHORITY), &authority);
        assert!(
            fs::metadata(root.path().join(DEFAULT_V6_AUTHORITY))
                .unwrap()
                .len()
                >= 1_000_000
        );
        assert_eq!(
            authority
                .iter()
                .filter(|record| matches!(record, V6Record::Correspondence(_)))
                .count(),
            CORRESPONDENCE_HEADS
        );
        assert_eq!(
            authority
                .iter()
                .filter(|record| matches!(record, V6Record::Correspondence(value)
                    if value.selected_primary_element_id.is_some()))
                .count(),
            SELECTED_CORRESPONDENCE_HEADS
        );
        (root, snapshot)
    }

    fn accept_and_apply(
        root: &Path,
        plan: &IntentSetTransactionPlan,
        minute: u8,
    ) -> crate::intent_set_transaction_gate::IntentSetApplyResponse {
        retain_plan(root, plan).unwrap();
        record_decision(
            root,
            plan,
            IntentSetDecisionInput {
                decision: elements_schema::IntentSetDecisionDisposition::Accept,
                actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                reason: "review complete HHP-Lab-shaped transaction".into(),
                decided_at: V6Identity::new(format!("2026-08-13T15:{minute:02}:00Z")).unwrap(),
            },
        )
        .unwrap();
        apply_approved(
            root,
            plan,
            &IntentSetApplyInput {
                actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                applied_at: V6Identity::new(format!("2026-08-13T15:{:02}:30Z", minute + 1))
                    .unwrap(),
            },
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

    #[test]
    #[allow(clippy::too_many_lines)]
    fn hhp_lab_scale_migration_reconciliation_replacement_and_recovery_are_atomic() {
        let (root, snapshot) = hhp_lab_scale_rootless_authority();
        let authority_path = root.path().join(DEFAULT_V6_AUTHORITY);
        let legacy_bytes = fs::read(&authority_path).unwrap();
        let legacy_records = all_records(root.path());
        let legacy_assertions = legacy_records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let legacy = RetainedAssertions::try_from_records(legacy_assertions).unwrap();
        let legacy_report = analyze_rooted_intent_set(&legacy, &context());
        assert_eq!(legacy_report.lifecycle, IntentSetLifecycle::Rootless);
        assert!(!legacy_report.is_valid());

        let add_request = request();
        let add_plan = plan_add_root(root.path(), &add_request).unwrap();
        assert_eq!(add_plan, plan_add_root(root.path(), &add_request).unwrap());
        assert_eq!(add_plan.operation, IntentSetTransactionOperation::AddRoot);
        assert_eq!(add_plan.assertion_effects.len(), 80);
        assert_eq!(fs::read(&authority_path).unwrap(), legacy_bytes);

        let mut oversized = add_plan.clone();
        let sample = oversized.assertion_effects[0].clone();
        oversized.assertion_effects.resize(
            elements_schema::INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS + 1,
            sample,
        );
        assert!(crate::intent_set_transaction_gate::finalize_plan(oversized).is_err());
        assert_eq!(fs::read(&authority_path).unwrap(), legacy_bytes);

        let add_receipt = accept_and_apply(root.path(), &add_plan, 10);
        assert_eq!(add_receipt.status, "applied");
        let migrated_bytes = fs::read(&authority_path).unwrap();
        assert!(migrated_bytes.starts_with(&legacy_bytes));
        assert_eq!(
            &migrated_bytes[legacy_bytes.len()..],
            add_plan.append_jsonl.as_bytes()
        );
        let retry = apply_approved(
            root.path(),
            &add_plan,
            &IntentSetApplyInput {
                actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                applied_at: V6Identity::new("2026-08-13T15:11:30Z").unwrap(),
            },
        )
        .unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(retry.receipt, add_receipt.receipt);
        assert_eq!(fs::read(&authority_path).unwrap(), migrated_bytes);

        let migrated_records = all_records(root.path());
        let migrated_assertions = migrated_records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let migrated = RetainedAssertions::try_from_records(migrated_assertions).unwrap();
        let migrated_report = analyze_rooted_intent_set(&migrated, &context());
        assert!(migrated_report.is_valid());
        assert_eq!(migrated_report.roots, vec!["plan:hhp-lab"]);
        assert_eq!(migrated_report.node_closure.len(), 92);
        assert_eq!(migrated_report.active_assertions.len(), 276);

        let observations_path = root.path().join(".elements/elements.observations.jsonl");
        let observation_bytes = fs::read(&observations_path).unwrap();
        let mut reconciliation_records = migrated_records.clone();
        reconciliation_records
            .extend(decode_records(&observation_bytes, &observations_path).unwrap());
        let reconciliation_context = reconciliation_records
            .iter()
            .find_map(|record| match record {
                V6Record::ObservedElement(value) if value.element_kind.as_str() == "codebase" => {
                    Some(value.applicability.clone())
                }
                _ => None,
            })
            .unwrap();
        let evaluator =
            V6ArchitectureEvaluator::new(WorkflowDataset::records_only(&reconciliation_records))
                .unwrap();
        assert!(
            evaluator
                .node(&[], Some(&context()))
                .iter()
                .any(|item| matches!(item,
                crate::workflow_v6::WorkflowItem::ArchitectureProjection(row)
                    if row.assertion.as_ref().is_some_and(|assertion|
                        assertion.assertion_id.as_str() == "plan:hhp-lab")
                    && row.parent_id.is_none()))
        );
        let response = execute(
            &reconciliation_records,
            &WorkflowRequest {
                schema_version: WORKFLOW_SCHEMA_VERSION.into(),
                role: WorkflowRole::Reviewer,
                detail: WorkflowDetail::Concise,
                page: WorkflowPageRequest::default(),
                operation: WorkflowOperationRequest::Reconcile {
                    applicability: reconciliation_context,
                    snapshot: snapshot.clone(),
                    producer_version: V6Identity::new("elements.reconciliation/2.0").unwrap(),
                    evaluated_at: V6Identity::new("2026-08-13T15:12:00Z").unwrap(),
                },
            },
        )
        .unwrap();
        let shape = response
            .intent_scaffold_coverage
            .unwrap()
            .containment_shape
            .unwrap();
        assert_eq!(
            shape.root_binding_status,
            elements_schema::IntentScaffoldRootBindingStatus::Bound
        );
        assert!(shape.evaluated_count > 0);
        assert!(shape.findings.iter().all(|finding| {
            finding
                .intent_root_id
                .as_ref()
                .is_some_and(|id| id.as_str() == "plan:hhp-lab")
                && finding.observed_root_id.is_some()
                && finding.raw_intent_depth.is_some()
                && finding.raw_observed_depth.is_some()
        }));

        let copy_repository = |name: &str| {
            let copy = tempfile::tempdir().unwrap();
            fs::create_dir_all(copy.path().join(".elements")).unwrap();
            fs::write(copy.path().join(DEFAULT_V6_AUTHORITY), &migrated_bytes).unwrap();
            fs::write(
                copy.path().join(".elements/elements.observations.jsonl"),
                &observation_bytes,
            )
            .unwrap();
            fs::write(copy.path().join("fixture-name"), name).unwrap();
            copy
        };
        let replace_request = IntentSetReplaceRequest {
            schema_version: INTENT_SET_REPLACE_SCHEMA_VERSION.into(),
            root_assertion_id: V6Identity::new("plan:hhp-restart").unwrap(),
            root_revision_id: V6Identity::new("revision:plan:hhp-restart:1").unwrap(),
            root_name: V6Identity::new("HHP-Lab-Restart").unwrap(),
            replacement_assertions: Vec::new(),
            applicability: context(),
            actor: V6Identity::new("actor:hhp-replacement").unwrap(),
            recorded_at: V6Identity::new("2026-08-13T15:20:00Z").unwrap(),
            authority_witness: ContentWitness::new(format!("sha256:{}", "c".repeat(64))).unwrap(),
            rationale: "reviewed HHP-Lab-shaped deliberate design restart".into(),
        };

        let mut populated_request = replace_request.clone();
        populated_request.root_assertion_id = V6Identity::new("plan:hhp-populated").unwrap();
        populated_request.root_revision_id =
            V6Identity::new("revision:plan:hhp-populated:1").unwrap();
        populated_request.root_name = V6Identity::new("HHP-Lab-Populated").unwrap();
        let mut replacement_child = migrated_records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value.assertion_id.as_str() == "plan:hhp-lab" =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        replacement_child.id = V6Identity::new("revision:plan:replacement-child:1").unwrap();
        replacement_child.assertion_id = V6Identity::new("plan:replacement-child").unwrap();
        replacement_child.target = PlannedAssertionTarget::Node {
            name: V6Identity::new("Replacement-Child").unwrap(),
            description: Some("populated replacement constituent".into()),
            element_kind: V6Identity::new("semantic/package").unwrap(),
            direct_realization: DirectRealization::Permitted,
        };
        replacement_child.content_witness = zero_witness();
        replacement_child.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(replacement_child.clone()))
                .unwrap();
        let mut replacement_placement = migrated_records
            .iter()
            .find_map(|record| match record {
                V6Record::PlannedAssertion(value)
                    if value
                        .assertion_id
                        .as_str()
                        .starts_with("plan:hhp-lab:membership:") =>
                {
                    Some(value.clone())
                }
                _ => None,
            })
            .unwrap();
        replacement_placement.id =
            V6Identity::new("revision:placement:replacement-child:1").unwrap();
        replacement_placement.assertion_id =
            V6Identity::new("placement:replacement-child").unwrap();
        replacement_placement.target = PlannedAssertionTarget::Placement {
            ancestor: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                planned_element_id: populated_request.root_assertion_id.clone(),
            }),
            descendant: AssertionEndpoint::PlannedElement(PlannedElementEndpoint {
                planned_element_id: replacement_child.assertion_id.clone(),
            }),
            match_semantics: elements_schema::PlacementMatch::Direct,
            composition_type_ids: vec![RelationshipTypeId::new(SEMANTIC_MEMBER_OF).unwrap()],
            composition_family_id: None,
            allowed_intermediate_kinds: Vec::new(),
            prohibited_intermediate_kinds: Vec::new(),
        };
        replacement_placement.content_witness = zero_witness();
        replacement_placement.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(replacement_placement.clone()))
                .unwrap();
        populated_request.replacement_assertions = vec![replacement_child, replacement_placement];

        let populated_root = copy_repository("populated");
        let populated_plan = plan_replace(populated_root.path(), &populated_request).unwrap();
        assert_eq!(populated_plan.assertion_effects.len(), 279);
        accept_and_apply(populated_root.path(), &populated_plan, 30);
        let populated_records = all_records(populated_root.path());
        let populated_assertions = populated_records
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let populated = RetainedAssertions::try_from_records(populated_assertions).unwrap();
        let populated_report = analyze_rooted_intent_set(&populated, &context());
        assert!(populated_report.is_valid());
        assert_eq!(populated_report.roots, vec!["plan:hhp-populated"]);
        assert_eq!(populated_report.node_closure.len(), 2);

        let stale_root = copy_repository("stale");
        let stale_plan = plan_replace(stale_root.path(), &replace_request).unwrap();
        let stale_path = stale_root.path().join(DEFAULT_V6_AUTHORITY);
        fs::OpenOptions::new()
            .append(true)
            .open(&stale_path)
            .unwrap()
            .write_all(b"\n")
            .unwrap();
        let stale_bytes = fs::read(&stale_path).unwrap();
        assert_eq!(
            retain_plan(stale_root.path(), &stale_plan)
                .unwrap_err()
                .kind,
            ErrorKind::StaleState
        );
        assert_eq!(fs::read(stale_path).unwrap(), stale_bytes);

        let recovery_root = copy_repository("recovery");
        let recovery_plan = plan_replace(recovery_root.path(), &replace_request).unwrap();
        retain_plan(recovery_root.path(), &recovery_plan).unwrap();
        record_decision(
            recovery_root.path(),
            &recovery_plan,
            IntentSetDecisionInput {
                decision: elements_schema::IntentSetDecisionDisposition::Accept,
                actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                reason: "review recovery path".into(),
                decided_at: V6Identity::new("2026-08-13T15:21:00Z").unwrap(),
            },
        )
        .unwrap();
        fs::OpenOptions::new()
            .append(true)
            .open(recovery_root.path().join(DEFAULT_V6_AUTHORITY))
            .unwrap()
            .write_all(recovery_plan.append_jsonl.as_bytes())
            .unwrap();
        let recovered = apply_approved(
            recovery_root.path(),
            &recovery_plan,
            &IntentSetApplyInput {
                actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                applied_at: V6Identity::new("2026-08-13T15:22:00Z").unwrap(),
            },
        )
        .unwrap();
        assert_eq!(recovered.status, "recovered_receipt");
        assert_eq!(
            recovered.receipt.outcome,
            IntentSetApplicationOutcome::RecoveredReceipt
        );

        let concurrent_root = copy_repository("concurrent");
        let concurrent_plan = plan_replace(concurrent_root.path(), &replace_request).unwrap();
        assert_eq!(concurrent_plan.assertion_effects.len(), 277);
        assert_eq!(concurrent_plan.correspondence_effects.len(), 87);
        retain_plan(concurrent_root.path(), &concurrent_plan).unwrap();
        record_decision(
            concurrent_root.path(),
            &concurrent_plan,
            IntentSetDecisionInput {
                decision: elements_schema::IntentSetDecisionDisposition::Accept,
                actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                reason: "review concurrent replacement".into(),
                decided_at: V6Identity::new("2026-08-13T15:23:00Z").unwrap(),
            },
        )
        .unwrap();
        let results = std::thread::scope(|scope| {
            let first = scope.spawn(|| {
                apply_approved(
                    concurrent_root.path(),
                    &concurrent_plan,
                    &IntentSetApplyInput {
                        actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                        applied_at: V6Identity::new("2026-08-13T15:24:00Z").unwrap(),
                    },
                )
                .unwrap()
            });
            let second = scope.spawn(|| {
                apply_approved(
                    concurrent_root.path(),
                    &concurrent_plan,
                    &IntentSetApplyInput {
                        actor: V6Identity::new("actor:hhp-reviewer").unwrap(),
                        applied_at: V6Identity::new("2026-08-13T15:24:00Z").unwrap(),
                    },
                )
                .unwrap()
            });
            [first.join().unwrap(), second.join().unwrap()]
        });
        assert!(results.iter().any(|result| result.status == "applied"));
        assert!(
            results
                .iter()
                .any(|result| result.status == "already_applied")
        );
        assert_eq!(results[0].receipt, results[1].receipt);
        assert_eq!(audit(concurrent_root.path()).unwrap().receipt_count, 1);
        let replaced = all_records(concurrent_root.path());
        let replaced_assertions = replaced
            .iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(value) => Some(value.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let replaced = RetainedAssertions::try_from_records(replaced_assertions).unwrap();
        let replaced_report = analyze_rooted_intent_set(&replaced, &context());
        assert!(replaced_report.is_valid());
        assert_eq!(replaced_report.roots, vec!["plan:hhp-restart"]);
        assert_eq!(replaced_report.node_closure, vec!["plan:hhp-restart"]);
        assert_eq!(replaced.history("plan:hhp-node:000").len(), 3);
    }
}
