use elements_schema::{AutomationDecodeErrorCode, AutomationValidationCode};
use serde::Deserialize;
use serde_json::Value;

const INVALID_CONTRACTS: &str =
    include_str!("../../../testdata/automation-governance/invalid-contracts.json");

#[derive(Debug, Deserialize)]
#[serde(deny_unknown_fields)]
struct InvalidContractCase {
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
fn invalid_contract_manifest_is_bounded_and_machine_readable() {
    let cases: Vec<InvalidContractCase> =
        serde_json::from_str(INVALID_CONTRACTS).expect("negative manifest must be valid JSON");
    assert_eq!(
        cases.len(),
        10,
        "the required negative matrix must stay complete"
    );

    for case in cases {
        assert!(case.base_record_index < 7, "{} has no base record", case.id);
        assert!(!case.operation.is_empty(), "{} needs an operation", case.id);
        assert!(
            case.pointer.starts_with('/'),
            "{} needs a JSON pointer",
            case.id
        );
        assert!(
            matches!(
                case.scope.as_str(),
                "record" | "single_record_history" | "full_history"
            ),
            "{} has an unsupported scope",
            case.id
        );
        assert!(
            case.expected_decode_code.is_some() || case.expected_validation_code.is_some(),
            "{} needs an expected stable code",
            case.id
        );
        if case.expected_validation_code.is_some() {
            assert!(
                case.expected_field.is_some(),
                "{} needs an expected issue field",
                case.id
            );
        }
        let _ = (case.value, case.restamp);
    }
}

fn serialized_name(value: impl serde::Serialize) -> String {
    serde_json::to_value(value)
        .expect("stable code must serialize")
        .as_str()
        .expect("stable code must serialize as a string")
        .to_owned()
}

#[test]
fn manifest_covers_the_required_negative_contract_matrix() {
    let cases: Vec<InvalidContractCase> =
        serde_json::from_str(INVALID_CONTRACTS).expect("negative manifest must be valid JSON");
    let ids = cases
        .iter()
        .map(|case| case.id.as_str())
        .collect::<std::collections::BTreeSet<_>>();

    for required in [
        "unknown_top_level_field",
        "unknown_nested_field",
        "invalid_handling_enum",
        "oversized_rule_collection",
        "stale_revision_predecessor",
        "canonical_witness_mismatch",
        "unsupported_schema_version",
        "unsupported_record_type",
        "elements_cannot_issue_delegation",
        "policy_reference_witness_mismatch",
    ] {
        assert!(ids.contains(required), "missing negative case {required}");
    }
}

#[test]
fn stable_code_names_used_by_the_manifest_are_wire_values() {
    assert_eq!(
        serialized_name(AutomationDecodeErrorCode::ValidationFailed),
        "validation_failed"
    );
    assert_eq!(
        serialized_name(AutomationValidationCode::WitnessMismatch),
        "witness_mismatch"
    );
}
