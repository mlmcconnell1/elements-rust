use std::collections::BTreeSet;

use elements_app::governance_contracts::{
    decode_automation_governance_jsonl, encode_automation_governance_jsonl,
};
use elements_schema::{AutomationGovernanceRecord, validate_automation_governance_records};
use serde::Deserialize;
use serde_json::Value;

const GOVERNANCE_FIXTURE: &str =
    include_str!("../../../testdata/automation-governance/wire-contracts.jsonl");
const INVALID_FIXTURE: &str =
    include_str!("../../../testdata/automation-governance/invalid-contracts.json");

#[derive(Deserialize)]
#[serde(deny_unknown_fields)]
struct NegativeCase {
    id: String,
    base_record_index: usize,
    operation: String,
    pointer: String,
    value: Value,
    restamp: bool,
    scope: String,
    #[serde(default)]
    expected_decode_code: Option<String>,
    #[serde(default)]
    expected_validation_code: Option<String>,
    #[serde(default)]
    expected_field: Option<String>,
}

#[test]
fn automation_governance_fixture_round_trips_across_the_application_boundary() {
    let records = decode_automation_governance_jsonl(GOVERNANCE_FIXTURE)
        .expect("committed automation-governance fixture must decode");
    let validation = validate_automation_governance_records(&records);
    assert!(!validation.has_errors(), "{:#?}", validation.issues);

    let families = records
        .iter()
        .map(|record| match record {
            AutomationGovernanceRecord::ProfileSelection(_) => "profile_selection",
            AutomationGovernanceRecord::Policy(_) => "policy",
            AutomationGovernanceRecord::Delegation(_) => "delegation",
            AutomationGovernanceRecord::DecisionBundle(_) => "decision_bundle",
            AutomationGovernanceRecord::Exception(_) => "exception",
            AutomationGovernanceRecord::Receipt(_) => "receipt",
            AutomationGovernanceRecord::Reversal(_) => "reversal",
        })
        .collect::<BTreeSet<_>>();
    assert_eq!(
        families,
        BTreeSet::from([
            "decision_bundle",
            "delegation",
            "exception",
            "policy",
            "profile_selection",
            "receipt",
            "reversal",
        ])
    );

    let encoded = encode_automation_governance_jsonl(&records).expect("valid fixture must encode");
    assert_eq!(encoded.as_bytes(), GOVERNANCE_FIXTURE.as_bytes());
}

#[test]
fn delegation_keeps_external_authority_separate_from_elements_validation() {
    let records = decode_automation_governance_jsonl(GOVERNANCE_FIXTURE)
        .expect("committed automation-governance fixture must decode");
    let delegation = records
        .iter()
        .find_map(|record| match record {
            AutomationGovernanceRecord::Delegation(value) => Some(value),
            _ => None,
        })
        .expect("fixture must contain a delegation");
    let encoded = serde_json::to_value(delegation).expect("delegation must serialize");

    assert_eq!(
        encoded["authority"]["authority_kind"],
        "externally_asserted"
    );
    assert!(
        encoded.get("validation").is_some(),
        "Elements-derived validation must remain a separate field"
    );
    assert_ne!(
        encoded["authority"], encoded["validation"],
        "the external assertion and Elements-derived validation are distinct facts"
    );
}

#[test]
fn proposal_review_and_application_actors_remain_explicit() {
    let records = decode_automation_governance_jsonl(GOVERNANCE_FIXTURE)
        .expect("committed automation-governance fixture must decode");
    let mut saw_decision = false;
    let mut saw_receipt = false;
    let mut saw_reversal = false;

    for record in &records {
        match record {
            AutomationGovernanceRecord::DecisionBundle(value) => {
                saw_decision = true;
                assert!(!value.proposer.actor_id.as_str().is_empty());
                assert!(!value.reviews.is_empty());
                assert!(
                    value.reviews.iter().all(|review| !review
                        .reviewer
                        .actor_id
                        .as_str()
                        .is_empty())
                );
                assert!(
                    value
                        .applier
                        .as_ref()
                        .is_some_and(|actor| !actor.actor_id.as_str().is_empty())
                );
            }
            AutomationGovernanceRecord::Receipt(value) => {
                saw_receipt = true;
                assert!(!value.proposer.actor_id.as_str().is_empty());
                assert!(!value.reviewers.is_empty());
                assert!(
                    value
                        .reviewers
                        .iter()
                        .all(|reviewer| !reviewer.actor_id.as_str().is_empty())
                );
                assert!(!value.applier.actor_id.as_str().is_empty());
            }
            AutomationGovernanceRecord::Reversal(value) => {
                saw_reversal = true;
                assert!(!value.proposer.actor_id.as_str().is_empty());
                assert!(!value.reviews.is_empty());
                assert!(
                    value.reviews.iter().all(|review| !review
                        .reviewer
                        .actor_id
                        .as_str()
                        .is_empty())
                );
                assert!(
                    value
                        .applier
                        .as_ref()
                        .is_some_and(|actor| !actor.actor_id.as_str().is_empty())
                );
            }
            AutomationGovernanceRecord::ProfileSelection(_)
            | AutomationGovernanceRecord::Policy(_)
            | AutomationGovernanceRecord::Delegation(_)
            | AutomationGovernanceRecord::Exception(_) => {}
        }
    }

    assert!(saw_decision, "fixture must contain a decision bundle");
    assert!(saw_receipt, "fixture must contain an execution receipt");
    assert!(saw_reversal, "fixture must contain a reversal bundle");
}

#[test]
fn negative_fixture_has_application_error_parity() {
    let cases: Vec<NegativeCase> = serde_json::from_str(INVALID_FIXTURE).unwrap();
    let base = GOVERNANCE_FIXTURE
        .lines()
        .map(|line| serde_json::from_str::<Value>(line).unwrap())
        .collect::<Vec<_>>();

    for case in cases {
        let mut values = base.clone();
        let value = &mut values[case.base_record_index];
        apply_negative_mutation(value, &case);
        if case.restamp {
            restamp_value(value);
        }
        let input = match case.scope.as_str() {
            "record" | "single_record_history" => {
                format!("{}\n", serde_json::to_string(value).unwrap())
            }
            "full_history" => {
                values
                    .iter()
                    .map(|value| serde_json::to_string(value).unwrap())
                    .collect::<Vec<_>>()
                    .join("\n")
                    + "\n"
            }
            other => panic!("{} has unknown scope {other}", case.id),
        };
        let error = decode_automation_governance_jsonl(&input).unwrap_err();
        if let Some(expected) = &case.expected_decode_code {
            assert_eq!(
                error.details.get("decode_code"),
                Some(expected),
                "{}",
                case.id
            );
        }
        if let Some(expected) = &case.expected_validation_code {
            assert_eq!(
                error.details.get("validation_code"),
                Some(expected),
                "{}",
                case.id
            );
            assert_eq!(
                error.details.get("field"),
                case.expected_field.as_ref(),
                "{}",
                case.id
            );
        }
    }
}

fn apply_negative_mutation(value: &mut Value, case: &NegativeCase) {
    match case.operation.as_str() {
        "set" => set_json_pointer(value, &case.pointer, case.value.clone()),
        "repeat_first_array_item" => {
            let count = usize::try_from(case.value.as_u64().unwrap()).unwrap();
            let values = value
                .pointer_mut(&case.pointer)
                .and_then(Value::as_array_mut)
                .unwrap();
            let first = values.first().unwrap().clone();
            *values = vec![first; count];
        }
        "make_stale_revision" => {
            let revision = value.pointer_mut(&case.pointer).unwrap();
            revision["revision"] = Value::from(2);
            revision["revision_id"] = Value::String("policy-revision:solo:2".into());
            revision["previous_revision_id"] = case.value.clone();
            revision["previous_content_witness"] = revision["content_witness"].clone();
        }
        other => panic!("{} has unknown operation {other}", case.id),
    }
}

fn set_json_pointer(root: &mut Value, pointer: &str, replacement: Value) {
    let mut segments = pointer
        .strip_prefix('/')
        .expect("fixture pointer starts with slash")
        .split('/')
        .peekable();
    let mut current = root;
    while let Some(segment) = segments.next() {
        if segments.peek().is_none() {
            match current {
                Value::Object(object) => {
                    object.insert(segment.into(), replacement);
                }
                Value::Array(array) => {
                    array[segment.parse::<usize>().unwrap()] = replacement;
                }
                _ => panic!("fixture pointer traversed a scalar"),
            }
            return;
        }
        current = match current {
            Value::Object(object) => object.get_mut(segment).unwrap(),
            Value::Array(array) => &mut array[segment.parse::<usize>().unwrap()],
            _ => panic!("fixture pointer traversed a scalar"),
        };
    }
}

fn restamp_value(value: &mut Value) {
    let record: AutomationGovernanceRecord = serde_json::from_value(value.clone()).unwrap();
    value["revision"]["content_witness"] = Value::String(
        elements_schema::compute_automation_content_witness(&record)
            .unwrap()
            .to_string(),
    );
}
