//! Canonical discovery contract for native v6 correspondence authoring.

use elements_schema::{
    ContentWitness, V6_CORRESPONDENCE_SCHEMA_VERSION, V6Identity, V6Record, decode_v6_record,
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
pub struct CorrespondenceSemantics {
    pub evidence_only_until_intent_acceptance: bool,
    pub intent_acceptance_is_separate: bool,
    pub correspondence_application_is_separate: bool,
    pub later_intent_revision_stales_pinned_evidence: bool,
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
        discovery_route: "elements-rust capabilities --detail expert",
        semantics: CorrespondenceSemantics {
            evidence_only_until_intent_acceptance: true,
            intent_acceptance_is_separate: true,
            correspondence_application_is_separate: true,
            later_intent_revision_stales_pinned_evidence: true,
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

fn request_schema() -> Value {
    json!({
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
            "candidates": {"type": "array", "maxItems": 1000},
            "ambiguous": {"type": "boolean"},
            "selected_primary_element_id": {"type": ["string", "null"]}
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
    }

    #[test]
    fn concise_contract_omits_examples_and_exposes_separate_decisions() {
        let contract = contract(false);
        assert!(contract.examples.is_empty());
        assert!(contract.semantics.intent_acceptance_is_separate);
        assert!(contract.semantics.correspondence_application_is_separate);
    }
}
