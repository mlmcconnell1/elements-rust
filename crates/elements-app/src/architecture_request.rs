//! Canonical wire contract for architecture mutation planning.
//!
//! The CLI and capability discovery share these types so that advertised
//! examples are accepted by the same deserializer as production requests.

use elements_core::planned_assertions::{
    AssertionProposal, AssertionRevision, AssertionTransition, ReviewAttribution,
    RevisionAttribution,
};
use elements_schema::{
    ApplicabilityContext, ContentWitness, PlannedAssertionTarget, ProjectId, V6Identity,
    V6Provenance, V6RealizationWorkReference,
};
use serde::{Deserialize, Serialize};
use serde_json::{Value, json};

pub const REQUEST_SCHEMA_VERSION: &str = "elements.architecture.mutation-plan.request/1.0";
pub const RESPONSE_SCHEMA_VERSION: &str = "elements.architecture.mutation-plan.response/1.0";
pub const MAX_EXAMPLES: usize = 12;

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "operation", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArchitectureMutationPlanRequest {
    Proposal {
        attribution: ArchitectureRevisionAttribution,
        proposal: Box<ArchitectureAssertionProposal>,
    },
    Transition {
        assertion_id: String,
        attribution: ArchitectureRevisionAttribution,
        transition: ArchitectureAssertionTransition,
    },
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureRevisionAttribution {
    pub revision_id: V6Identity,
    pub recorded_at: V6Identity,
    pub provenance: V6Provenance,
}

impl From<ArchitectureRevisionAttribution> for RevisionAttribution {
    fn from(value: ArchitectureRevisionAttribution) -> Self {
        Self {
            revision_id: value.revision_id,
            recorded_at: value.recorded_at,
            provenance: value.provenance,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssertionProposal {
    pub assertion_id: V6Identity,
    pub project_id: ProjectId,
    pub applicability: ApplicabilityContext,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    #[serde(default)]
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
}

impl From<ArchitectureAssertionProposal> for AssertionProposal {
    fn from(value: ArchitectureAssertionProposal) -> Self {
        Self {
            assertion_id: value.assertion_id,
            project_id: value.project_id,
            applicability: value.applicability,
            rationale: value.rationale,
            target: value.target,
            realization_work_refs: value.realization_work_refs,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureAssertionRevision {
    pub applicability: ApplicabilityContext,
    pub rationale: String,
    pub target: PlannedAssertionTarget,
    #[serde(default)]
    pub realization_work_refs: Vec<V6RealizationWorkReference>,
}

impl From<ArchitectureAssertionRevision> for AssertionRevision {
    fn from(value: ArchitectureAssertionRevision) -> Self {
        Self {
            applicability: value.applicability,
            rationale: value.rationale,
            target: value.target,
            realization_work_refs: value.realization_work_refs,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureReviewAttribution {
    pub actor: V6Identity,
    pub authority_witness: ContentWitness,
    pub rationale: V6Identity,
}

impl From<ArchitectureReviewAttribution> for ReviewAttribution {
    fn from(value: ArchitectureReviewAttribution) -> Self {
        Self {
            actor: value.actor,
            authority_witness: value.authority_witness,
            rationale: value.rationale,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
pub enum ArchitectureAssertionTransition {
    Revise {
        revision: Box<ArchitectureAssertionRevision>,
    },
    Accept {
        review: ArchitectureReviewAttribution,
    },
    Defer {
        rationale: String,
    },
    Reject {
        review: ArchitectureReviewAttribution,
    },
    Withdraw {
        review: ArchitectureReviewAttribution,
    },
    NotApplicable {
        review: ArchitectureReviewAttribution,
    },
    Replace {
        decision: ArchitectureReviewAttribution,
        replacement_assertion_id: V6Identity,
    },
    Supersede {
        decision: ArchitectureReviewAttribution,
        replacement_assertion_id: V6Identity,
    },
}

impl From<ArchitectureAssertionTransition> for AssertionTransition {
    fn from(value: ArchitectureAssertionTransition) -> Self {
        match value {
            ArchitectureAssertionTransition::Revise { revision } => {
                Self::Revise(Box::new((*revision).into()))
            }
            ArchitectureAssertionTransition::Accept { review } => Self::Accept(review.into()),
            ArchitectureAssertionTransition::Defer { rationale } => Self::Defer { rationale },
            ArchitectureAssertionTransition::Reject { review } => Self::Reject(review.into()),
            ArchitectureAssertionTransition::Withdraw { review } => Self::Withdraw(review.into()),
            ArchitectureAssertionTransition::NotApplicable { review } => {
                Self::NotApplicable(review.into())
            }
            ArchitectureAssertionTransition::Replace {
                decision,
                replacement_assertion_id,
            } => Self::Replace {
                decision: decision.into(),
                replacement_assertion_id,
            },
            ArchitectureAssertionTransition::Supersede {
                decision,
                replacement_assertion_id,
            } => Self::Supersede {
                decision: decision.into(),
                replacement_assertion_id,
            },
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MutationPlanExample {
    pub variant: &'static str,
    pub request: Value,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MutationPlanContract {
    pub schema_version: &'static str,
    pub response_schema_version: &'static str,
    pub description: &'static str,
    pub discovery_route: &'static str,
    pub bounds: MutationPlanContractBounds,
    pub request_schema: Value,
    pub examples: Vec<MutationPlanExample>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct MutationPlanContractBounds {
    pub maximum_examples: usize,
    pub maximum_input_bytes: usize,
    pub maximum_output_bytes: usize,
}

/// Build the registry detail for the canonical mutation request.
#[must_use]
pub fn contract(include_examples: bool) -> MutationPlanContract {
    let examples = include_examples
        .then(validated_examples)
        .unwrap_or_default();
    MutationPlanContract {
        schema_version: REQUEST_SCHEMA_VERSION,
        response_schema_version: RESPONSE_SCHEMA_VERSION,
        description: "Strict proposal or lifecycle-transition request for the digest-addressable architecture decision gate.",
        discovery_route: "elements-rust capabilities --detail expert --operation architecture.mutation.plan",
        bounds: MutationPlanContractBounds {
            maximum_examples: MAX_EXAMPLES,
            maximum_input_bytes: elements_schema::ARCHITECTURE_MUTATION_PLAN_MAX_BYTES,
            maximum_output_bytes: elements_app_output_bound(),
        },
        request_schema: request_schema(),
        examples,
    }
}

fn elements_app_output_bound() -> usize {
    crate::operation_registry::MAX_OPERATION_OUTPUT_BYTES
}

fn request_schema() -> Value {
    json!({
        "type": "object",
        "required": ["operation"],
        "additionalProperties": false,
        "oneOf": [
            {"$ref": "#/definitions/proposal_request"},
            {"$ref": "#/definitions/transition_request"}
        ],
        "definitions": {
            "proposal_request": {
                "type": "object",
                "required": ["operation", "attribution", "proposal"],
                "properties": {"operation": {"const": "proposal"}, "attribution": {"$ref": "#/definitions/revision_attribution"}, "proposal": {"$ref": "#/definitions/proposal"}}
            },
            "transition_request": {
                "type": "object",
                "required": ["operation", "assertion_id", "attribution", "transition"],
                "properties": {"operation": {"const": "transition"}, "assertion_id": {"type": "string", "minLength": 1}, "attribution": {"$ref": "#/definitions/revision_attribution"}, "transition": {"$ref": "#/definitions/transition"}}
            },
            "revision_attribution": {"type": "object", "required": ["revision_id", "recorded_at", "provenance"]},
            "proposal": {"type": "object", "required": ["assertion_id", "project_id", "applicability", "rationale", "target"]},
            "transition": {"type": "object", "required": ["kind"], "enum": ["revise", "accept", "defer", "reject", "withdraw", "not_applicable", "replace", "supersede"]}
        }
    })
}

fn validated_examples() -> Vec<MutationPlanExample> {
    let common = json!({
        "revision_id": "assertion-revision:example:1",
        "recorded_at": "2026-07-29T17:00:00Z",
        "provenance": {"kind": "declared", "actor": "user:local"}
    });
    let applicability = json!({"project_id": "project:example", "semantic_plane": "semantic"});
    let endpoint = |id: &str| json!({"planned_element_id": id});
    let proposals = vec![
        (
            "node",
            json!({"kind": "node", "name": "api", "element_kind": "semantic/package", "direct_realization": "required"}),
        ),
        (
            "relationship",
            json!({"kind": "relationship", "source": endpoint("assertion:source"), "target": endpoint("assertion:target"), "relationship_type_id": "elements.core/depends_on", "strength": "required", "match": {"kind": "direct"}}),
        ),
        (
            "placement",
            json!({"kind": "placement", "ancestor": endpoint("assertion:package"), "descendant": endpoint("assertion:api"), "match": "direct"}),
        ),
        (
            "cardinality",
            json!({"kind": "cardinality", "subject": endpoint("assertion:package"), "relationship_type_id": "elements.core/depends_on", "direction": "outgoing", "minimum": 1, "maximum": 1, "membership": "open"}),
        ),
    ];
    let mut examples = proposals
        .into_iter()
        .map(|(variant, target)| {
            let request = json!({
                "operation": "proposal",
                "attribution": common,
                "proposal": {
                    "assertion_id": format!("assertion:example:{variant}"),
                    "project_id": "project:example",
                    "applicability": applicability,
                    "rationale": format!("Example {variant} assertion"),
                    "target": target
                }
            });
            parse_request(&request).expect("mutation proposal example must use production parser");
            MutationPlanExample { variant, request }
        })
        .collect::<Vec<_>>();
    let review = json!({
        "actor": "user:local",
        "authority_witness": format!("sha256:{}", "1".repeat(64)),
        "rationale": "review:example"
    });
    let revision = json!({
        "applicability": applicability,
        "rationale": "Example revised assertion",
        "target": {"kind": "node", "name": "api-v2", "element_kind": "semantic/package", "direct_realization": "permitted"}
    });
    let transitions = vec![
        ("revise", json!({"kind": "revise", "revision": revision})),
        ("accept", json!({"kind": "accept", "review": review})),
        (
            "defer",
            json!({"kind": "defer", "rationale": "Needs review"}),
        ),
        ("reject", json!({"kind": "reject", "review": review})),
        ("withdraw", json!({"kind": "withdraw", "review": review})),
        (
            "not_applicable",
            json!({"kind": "not_applicable", "review": review}),
        ),
        (
            "replace",
            json!({"kind": "replace", "decision": review, "replacement_assertion_id": "assertion:example:replacement"}),
        ),
        (
            "supersede",
            json!({"kind": "supersede", "decision": review, "replacement_assertion_id": "assertion:example:superseding"}),
        ),
    ];
    examples.extend(transitions.into_iter().map(|(variant, transition)| {
        let request = json!({
            "operation": "transition",
            "assertion_id": "assertion:example:node",
            "attribution": common,
            "transition": transition
        });
        parse_request(&request).expect("mutation transition example must use production parser");
        MutationPlanExample { variant, request }
    }));
    examples
}

/// Parse one request through the production wire type used by `plan`.
///
/// # Errors
/// Returns the serde error produced by the strict canonical request parser.
pub fn parse_request(value: &Value) -> Result<ArchitectureMutationPlanRequest, serde_json::Error> {
    serde_json::from_value(value.clone())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn contract_examples_cover_all_supported_targets_and_transitions() {
        let contract = contract(true);
        assert_eq!(contract.examples.len(), MAX_EXAMPLES);
        for example in &contract.examples {
            parse_request(&example.request).expect("advertised example must parse");
        }
        assert_eq!(
            contract
                .examples
                .iter()
                .map(|example| example.variant)
                .collect::<Vec<_>>(),
            vec![
                "node",
                "relationship",
                "placement",
                "cardinality",
                "revise",
                "accept",
                "defer",
                "reject",
                "withdraw",
                "not_applicable",
                "replace",
                "supersede"
            ]
        );
    }

    #[test]
    fn concise_contract_is_bounded_and_omits_examples() {
        let contract = contract(false);
        assert!(contract.examples.is_empty());
        assert!(
            serde_json::to_vec(&contract).unwrap().len()
                < crate::operation_registry::MAX_CAPABILITY_DISCOVERY_BYTES
        );
    }
}
