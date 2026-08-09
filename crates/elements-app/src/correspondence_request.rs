//! Canonical discovery contract for native v6 correspondence authoring.

use elements_schema::{
    ContentWitness, V6_CORRESPONDENCE_SCHEMA_VERSION, V6Identity, V6Record,
    compute_v6_content_witness, decode_v6_record,
};
use serde::Serialize;
use serde_json::{Value, json};

pub const MAX_EXAMPLES: usize = 3;

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CorrespondenceContract {
    pub schema_version: &'static str,
    pub record_type: &'static str,
    pub description: &'static str,
    pub discovery_route: &'static str,
    pub semantics: CorrespondenceSemantics,
    pub bounds: CorrespondenceContractBounds,
    pub request_schema: Value,
    pub examples: Vec<CorrespondenceExample>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)] // Independent workflow decision boundaries.
pub struct CorrespondenceSemantics {
    pub evidence_only_until_intent_acceptance: bool,
    pub intent_acceptance_is_separate: bool,
    pub correspondence_application_is_separate: bool,
    pub later_intent_revision_stales_pinned_evidence: bool,
    pub supersession_requires_stable_element_identity: bool,
    pub supersession_binds_observation_witness_cas: bool,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
pub struct CorrespondenceContractBounds {
    pub maximum_examples: usize,
    pub maximum_input_bytes: usize,
    pub maximum_output_bytes: usize,
    pub maximum_candidates: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CorrespondenceExample {
    pub variant: &'static str,
    pub record: Value,
}

/// Build the strict native correspondence record contract used by capability discovery.
#[must_use]
pub fn contract(include_examples: bool) -> CorrespondenceContract {
    CorrespondenceContract {
        schema_version: V6_CORRESPONDENCE_SCHEMA_VERSION,
        record_type: "correspondence_revision",
        description: "Evidence-backed planned-to-observed correspondence. Candidate ranking never selects a primary counterpart.",
        discovery_route: "elements-rust capabilities --detail expert --operation architecture.correspondence.plan",
        semantics: CorrespondenceSemantics {
            evidence_only_until_intent_acceptance: true,
            intent_acceptance_is_separate: true,
            correspondence_application_is_separate: true,
            later_intent_revision_stales_pinned_evidence: true,
            supersession_requires_stable_element_identity: true,
            supersession_binds_observation_witness_cas: true,
        },
        bounds: CorrespondenceContractBounds {
            maximum_examples: MAX_EXAMPLES,
            maximum_input_bytes: crate::operation_registry::MAX_OPERATION_INPUT_BYTES,
            maximum_output_bytes: crate::operation_registry::MAX_OPERATION_OUTPUT_BYTES,
            maximum_candidates: 1000,
        },
        request_schema: request_schema(),
        examples: include_examples
            .then(validated_examples)
            .unwrap_or_default(),
    }
}

#[allow(clippy::too_many_lines)] // Kept together as one auditable production construction contract.
pub(crate) fn request_schema() -> Value {
    json!({
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "type": "object",
        "additionalProperties": false,
        "required": [
            "schema_version", "record_type", "correspondence_id", "revision_id",
            "revision", "content_witness", "planned_assertion_id",
            "planned_assertion_revision_id", "planned_assertion_witness", "semantic_plane",
            "mechanism", "mechanism_evidence", "candidates", "ambiguous",
            "analyzer_versions", "input_witnesses", "snapshot", "applicability",
            "provenance", "recorded_at"
        ],
        "properties": {
            "schema_version": {"const": V6_CORRESPONDENCE_SCHEMA_VERSION},
            "record_type": {"const": "correspondence_revision"},
            "correspondence_id": {"$ref": "#/$defs/identity"},
            "revision_id": {"$ref": "#/$defs/identity"},
            "revision": {"type": "integer", "minimum": 1},
            "content_witness": {"$ref": "#/$defs/content_witness"},
            "planned_assertion_id": {"$ref": "#/$defs/identity"},
            "planned_assertion_revision_id": {"$ref": "#/$defs/identity"},
            "planned_assertion_witness": {"$ref": "#/$defs/content_witness"},
            "semantic_plane": {"$ref": "#/$defs/identity"},
            "mechanism": {"enum": ["declared", "element_id", "semantic_locator", "selector", "migration", "analyzer"]},
            "mechanism_evidence": {"$ref": "#/$defs/identity"},
            "candidates": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/candidate"}},
            "supporting_evidence": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/supporting_evidence"}},
            "ambiguous": {"type": "boolean"},
            "selected_primary_element_id": {"anyOf": [{"$ref": "#/$defs/identity"}, {"type": "null"}]},
            "confidence": {"type": ["number", "null"], "minimum": 0.0, "maximum": 1.0},
            "analyzer_versions": {"type": "array", "minItems": 1, "maxItems": 1000, "items": {"$ref": "#/$defs/identity"}},
            "relationship_definition_revision_ids": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/identity"}},
            "relationship_definition_witnesses": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/content_witness"}},
            "input_witnesses": {"type": "array", "minItems": 1, "maxItems": 1000, "items": {"$ref": "#/$defs/content_witness"}},
            "snapshot": {"$ref": "#/$defs/snapshot"},
            "applicability": {"$ref": "#/$defs/applicability"},
            "supersedes": {"$ref": "#/$defs/supersession_anchor"},
            "provenance": {"$ref": "#/$defs/provenance"},
            "recorded_at": {"$ref": "#/$defs/identity"}
        },
        "$defs": {
            "identity": {"type": "string", "minLength": 1, "pattern": "^[^\\u0000-\\u001f\\u007f]+$"},
            "content_witness": {"type": "string", "pattern": "^sha256:[0-9a-f]{64}$"},
            "relationship_type_id": {"type": "string", "pattern": "^[a-z][a-z0-9._-]*/[a-z][a-z0-9._-]*$"},
            "candidate": {
                "type": "object", "additionalProperties": false,
                "required": ["observed_element_id", "observed_state_witness", "disposition", "confidence", "rationale"],
                "properties": {
                    "observed_element_id": {"$ref": "#/$defs/identity"},
                    "observed_state_witness": {"$ref": "#/$defs/content_witness"},
                    "disposition": {"enum": ["compatible", "stale", "incompatible", "conflicting"]},
                    "confidence": {"type": "number", "minimum": 0.0, "maximum": 1.0},
                    "rationale": {"$ref": "#/$defs/identity"}
                }
            },
            "supporting_evidence": {
                "type": "object", "additionalProperties": false,
                "required": ["observed_element_id", "observed_state_witness", "semantic_plane", "rationale"],
                "properties": {
                    "observed_element_id": {"$ref": "#/$defs/identity"},
                    "observed_state_witness": {"$ref": "#/$defs/content_witness"},
                    "semantic_plane": {"$ref": "#/$defs/identity"},
                    "relationship_type_id": {"$ref": "#/$defs/relationship_type_id"},
                    "rationale": {"$ref": "#/$defs/identity"}
                }
            },
            "snapshot": {
                "type": "object", "additionalProperties": false,
                "required": ["snapshot_id", "content_witness", "observed_at", "provider_id"],
                "properties": {
                    "snapshot_id": {"$ref": "#/$defs/identity"},
                    "content_witness": {"$ref": "#/$defs/content_witness"},
                    "observed_at": {"$ref": "#/$defs/identity"},
                    "provider_id": {"$ref": "#/$defs/identity"},
                    "input_witnesses": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/content_witness"}}
                }
            },
            "supersession_anchor": {
                "type": "object", "additionalProperties": false,
                "required": ["predecessor_correspondence_id", "predecessor_revision_id", "predecessor_content_witness", "predecessor_selected_primary_element_id", "predecessor_observed_state_witness", "predecessor_snapshot"],
                "properties": {
                    "predecessor_correspondence_id": {"$ref": "#/$defs/identity"},
                    "predecessor_revision_id": {"$ref": "#/$defs/identity"},
                    "predecessor_content_witness": {"$ref": "#/$defs/content_witness"},
                    "predecessor_selected_primary_element_id": {"$ref": "#/$defs/identity"},
                    "predecessor_observed_state_witness": {"$ref": "#/$defs/content_witness"},
                    "predecessor_snapshot": {"$ref": "#/$defs/snapshot"}
                }
            },
            "interval": {
                "type": "object", "additionalProperties": false, "required": ["start"],
                "properties": {"start": {"$ref": "#/$defs/identity"}, "end": {"$ref": "#/$defs/identity"}}
            },
            "applicability": {
                "type": "object", "additionalProperties": false, "required": ["project_id"],
                "properties": {
                    "project_id": {"$ref": "#/$defs/identity"},
                    "semantic_plane": {"$ref": "#/$defs/identity"}, "repository": {"$ref": "#/$defs/identity"},
                    "revision": {"$ref": "#/$defs/identity"}, "branch": {"$ref": "#/$defs/identity"},
                    "scope_element_ids": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/identity"}},
                    "scope_path_patterns": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/identity"}},
                    "language": {"$ref": "#/$defs/identity"}, "analyzer_id": {"$ref": "#/$defs/identity"},
                    "analyzer_version": {"$ref": "#/$defs/identity"}, "build_profile": {"$ref": "#/$defs/identity"},
                    "build_features": {"type": "array", "maxItems": 1000, "items": {"$ref": "#/$defs/identity"}},
                    "build_target": {"$ref": "#/$defs/identity"}, "dependency_resolution_witness": {"$ref": "#/$defs/content_witness"},
                    "environment": {"$ref": "#/$defs/identity"}, "configuration_witness": {"$ref": "#/$defs/content_witness"},
                    "deployment_target": {"$ref": "#/$defs/identity"}, "runtime_interval": {"$ref": "#/$defs/interval"},
                    "extensions": {"type": "object"}
                }
            },
            "provenance": {
                "type": "object", "additionalProperties": false, "required": ["kind", "actor"],
                "properties": {
                    "kind": {"enum": ["declared", "observed", "derived", "imported"]},
                    "actor": {"$ref": "#/$defs/identity"},
                    "authority_witness": {"$ref": "#/$defs/content_witness"}
                }
            }
        }
    })
}

fn validated_examples() -> Vec<CorrespondenceExample> {
    let base = fixture();
    let mut no_match = base.clone();
    no_match.correspondence_id = V6Identity::new("correspondence:example-no-match").unwrap();
    no_match.revision_id = V6Identity::new("correspondence-revision:example-no-match:1").unwrap();
    no_match.candidates.clear();
    no_match.selected_primary_element_id = None;
    no_match.ambiguous = false;
    no_match.confidence = None;
    refresh_content_witness(&mut no_match);

    let mut ambiguous = base.clone();
    ambiguous.correspondence_id = V6Identity::new("correspondence:example-ambiguous").unwrap();
    ambiguous.revision_id = V6Identity::new("correspondence-revision:example-ambiguous:1").unwrap();
    ambiguous.selected_primary_element_id = None;
    ambiguous.ambiguous = true;
    ambiguous.confidence = Some(0.5);
    let mut second = ambiguous.candidates[0].clone();
    second.observed_element_id = V6Identity::new("el:storage").unwrap();
    second.observed_state_witness = ContentWitness::new(
        "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
    )
    .unwrap();
    ambiguous.candidates.push(second);
    ambiguous.candidates.sort_by(|left, right| {
        (&left.observed_element_id, &left.observed_state_witness)
            .cmp(&(&right.observed_element_id, &right.observed_state_witness))
    });
    refresh_content_witness(&mut ambiguous);

    [
        ("resolved", base),
        ("ambiguous", ambiguous),
        ("no_match", no_match),
    ]
    .into_iter()
    .map(|(variant, record)| {
        let value = serde_json::to_value(V6Record::Correspondence(record))
            .expect("correspondence example must serialize");
        serde_json::from_value::<elements_schema::CorrespondenceRevision>(value.clone())
            .expect("correspondence example must use the production parser");
        CorrespondenceExample {
            variant,
            record: value,
        }
    })
    .collect()
}

fn refresh_content_witness(record: &mut elements_schema::CorrespondenceRevision) {
    record.content_witness = compute_v6_content_witness(&V6Record::Correspondence(record.clone()))
        .expect("built-in correspondence example must have a canonical witness");
}

fn fixture() -> elements_schema::CorrespondenceRevision {
    include_str!("../../../testdata/specification-v6/wire-contracts.jsonl")
        .lines()
        .find_map(
            |line| match decode_v6_record(line).expect("built-in fixture must decode") {
                V6Record::Correspondence(record) => Some(record),
                _ => None,
            },
        )
        .expect("built-in fixture must contain correspondence")
}

#[cfg(test)]
mod tests {
    use std::fs;

    use tempfile::tempdir;

    use super::*;

    #[test]
    fn expert_contract_has_bounded_production_parsed_examples() {
        let contract = contract(true);
        assert_eq!(contract.examples.len(), MAX_EXAMPLES);
        assert!(contract.examples.iter().all(|example| {
            serde_json::from_value::<elements_schema::CorrespondenceRevision>(
                example.record.clone(),
            )
            .is_ok()
        }));
        assert_eq!(
            contract
                .examples
                .iter()
                .map(|example| example.variant)
                .collect::<Vec<_>>(),
            vec!["resolved", "ambiguous", "no_match"]
        );
        assert!(
            contract
                .semantics
                .supersession_requires_stable_element_identity
        );
        assert!(
            contract
                .semantics
                .supersession_binds_observation_witness_cas
        );
        assert!(
            contract.request_schema["properties"]
                .get("supersedes")
                .is_some()
        );
    }

    #[test]
    fn concise_contract_omits_examples_and_exposes_separate_decisions() {
        let contract = contract(false);
        assert!(contract.examples.is_empty());
        assert!(contract.semantics.intent_acceptance_is_separate);
        assert!(contract.semantics.correspondence_application_is_separate);
    }

    #[test]
    fn advertised_examples_complete_the_production_ephemeral_plan() {
        let fixture = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
        let mut authority = String::new();
        let mut observations = String::new();
        for line in fixture.lines() {
            match decode_v6_record(line).unwrap() {
                V6Record::PlannedAssertion(_) => {
                    authority.push_str(line);
                    authority.push('\n');
                }
                V6Record::Correspondence(_) | V6Record::Reconciliation(_) => {}
                _ => {
                    observations.push_str(line);
                    observations.push('\n');
                }
            }
        }

        for example in contract(true).examples {
            let root = tempdir().unwrap();
            fs::create_dir_all(root.path().join(".elements")).unwrap();
            fs::write(root.path().join(".elements/elements.v6.jsonl"), &authority).unwrap();
            fs::write(
                root.path().join(".elements/elements.observations.jsonl"),
                &observations,
            )
            .unwrap();
            let record = serde_json::from_value(example.record).unwrap();
            let plan = crate::correspondence_workflow::plan_correspondence(root.path(), record)
                .unwrap_or_else(|error| panic!("{} example must plan: {error:?}", example.variant));
            assert_eq!(
                plan.schema_version,
                "elements.correspondence-mutation-plan/1.0"
            );
            assert!(
                !root
                    .path()
                    .join(".elements/elements.correspondence-decisions.jsonl")
                    .exists()
            );
        }
    }

    #[test]
    fn construction_schema_defines_every_required_field_and_nested_contract() {
        let schema = request_schema();
        for field in schema["required"].as_array().unwrap() {
            let field = field.as_str().unwrap();
            assert!(
                schema["properties"].get(field).is_some(),
                "missing schema for {field}"
            );
        }
        for definition in [
            "identity",
            "content_witness",
            "candidate",
            "supporting_evidence",
            "snapshot",
            "applicability",
            "provenance",
        ] {
            assert!(
                schema["$defs"].get(definition).is_some(),
                "missing $defs/{definition}"
            );
        }
    }
}
