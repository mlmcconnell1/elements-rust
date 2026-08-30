use serde_json::Value;

const SCHEMA: &str = include_str!("../../../docs/architecture/chunked-snapshot.schema.json");
const DESIGN: &str = include_str!("../../../docs/architecture/chunked-snapshot-contract.md");

#[test]
fn language_neutral_contract_publishes_both_versioned_schemas_and_rules() {
    let document: Value = serde_json::from_str(SCHEMA).expect("chunked schema must be JSON");
    assert_eq!(document["schema_version"], "elements.chunked-snapshot/1.0");
    assert_eq!(
        document["schemas"]["snapshot_manifest"]["properties"]["record_type"]["const"],
        "snapshot_manifest"
    );
    assert_eq!(
        document["schemas"]["content_chunk"]["properties"]["record_type"]["const"],
        "content_chunk"
    );
    assert_eq!(document["canonical_encoding"]["name"], "json-array-utf8/1");
    assert_eq!(
        document["schemas"]["snapshot_retention_policy"]["properties"]["schema_version"]["const"],
        "elements.snapshot-retention/1.0"
    );
    assert_eq!(
        document["$defs"]["retention_state"]["enum"]
            .as_array()
            .unwrap()
            .len(),
        8
    );
    assert!(
        document["invariants"]
            .as_array()
            .is_some_and(|items| items.len() >= 8)
    );
}

#[test]
fn design_and_schema_state_authority_quota_and_non_goals() {
    for required in [
        "declared_intent",
        "observed_structure",
        "root_witness",
        "parent_snapshot",
        "MAX_V8_ELEMENTS",
        "max_chunk_items",
        "max_page_items",
        "Persistence, atomic manifest",
        "migration",
    ] {
        assert!(
            SCHEMA.contains(required) || DESIGN.contains(required),
            "missing {required}"
        );
    }
}
