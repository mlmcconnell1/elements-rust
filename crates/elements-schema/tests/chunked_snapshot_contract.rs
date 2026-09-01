use serde_json::Value;

const SCHEMA: &str = include_str!("../../../docs/architecture/chunked-snapshot.schema.json");
const DESIGN: &str = include_str!("../../../docs/architecture/chunked-snapshot-contract.md");

#[test]
fn serializer_contract_publishes_both_versioned_schemas_and_rules() {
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
        document["canonical_encoding"]["serializer"],
        "serde_json::to_vec after recursive Rust BTreeMap key sorting"
    );
    assert!(
        document["canonical_encoding"]["numbers"]
            .as_str()
            .is_some_and(|rules| rules.contains("-0.0"))
    );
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

#[test]
fn bulk_artifact_contract_is_versioned_and_content_addressed() {
    use elements_schema::{
        BulkArtifactChunkReference, BulkArtifactLimits, BulkArtifactManifest, V6Identity,
        compute_bulk_artifact_chunk_witness, compute_bulk_artifact_witness,
    };

    let bytes = br#"{"id":"one"}
"#;
    let chunk = BulkArtifactChunkReference {
        ordinal: 0,
        content_witness: compute_bulk_artifact_chunk_witness(bytes),
        byte_count: bytes.len() as u64,
        line_count: 1,
    };
    let manifest = BulkArtifactManifest {
        schema_version: elements_schema::BULK_ARTIFACT_MANIFEST_SCHEMA_VERSION.into(),
        record_type: elements_schema::BULK_ARTIFACT_MANIFEST_RECORD_TYPE.into(),
        manifest_id: V6Identity::new("manifest:bulk").unwrap(),
        artifact_id: V6Identity::new("artifact:bulk").unwrap(),
        scope_id: V6Identity::new("scope:request").unwrap(),
        encoding: elements_schema::BULK_ARTIFACT_NDJSON_ENCODING.into(),
        content_witness: compute_bulk_artifact_witness(bytes),
        byte_count: bytes.len() as u64,
        line_count: 1,
        chunks: vec![chunk],
        limits: BulkArtifactLimits::default(),
    };
    assert!(manifest.validate().is_valid());
    let handle = manifest.handle();
    assert_eq!(handle.content_witness, manifest.content_witness);
    assert!(serde_json::to_value(&handle).unwrap().get("path").is_none());
}
