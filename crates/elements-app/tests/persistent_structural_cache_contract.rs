use std::collections::BTreeSet;

use serde_json::Value;

const SCHEMA: &str =
    include_str!("../../../docs/architecture/persistent-structural-index-cache.schema.json");
const DESIGN: &str =
    include_str!("../../../docs/architecture/persistent-structural-index-cache.md");

#[test]
fn cache_contract_schema_is_valid_and_complete() {
    let document: Value = serde_json::from_str(SCHEMA).expect("cache contract must be JSON");
    assert_eq!(document["schema_version"], "elements.structural_cache/5.0");
    assert_eq!(document["artifact"]["authority"], "derived_disposable");
    assert_eq!(document["artifact"]["canonical_interchange"], false);
    assert_eq!(document["sqlite"]["application_id"], "0x454C5253");
    assert_eq!(document["sqlite"]["journal_mode"], "WAL");

    let tables = document["tables"].as_array().expect("tables array");
    let names = tables
        .iter()
        .map(|table| table["name"].as_str().expect("table name").to_owned())
        .collect::<BTreeSet<_>>();
    let expected = [
        "adjacency",
        "cache_meta",
        "elements",
        "extraction_cache",
        "global_projections",
        "locators",
        "paths",
        "relationships",
        "snapshot_tombstones",
        "selected_snapshot",
        "snapshots",
        "source_inputs",
    ]
    .into_iter()
    .map(str::to_owned)
    .collect::<BTreeSet<_>>();
    assert_eq!(names, expected);
    assert_eq!(tables.len(), names.len(), "table names must be unique");
    assert_eq!(
        document["derived_views"].as_array().unwrap().len(),
        7,
        "lineage and visible projection views are part of the contract"
    );

    for table in tables {
        assert!(table["purpose"].as_str().is_some());
        assert!(
            !table["primary_key"]
                .as_array()
                .expect("primary key")
                .is_empty()
        );
        let columns = table["columns"].as_array().expect("columns array");
        let column_names = columns
            .iter()
            .map(|column| {
                assert_eq!(column.as_array().map(Vec::len), Some(3));
                column[0].as_str().expect("column name").to_owned()
            })
            .collect::<BTreeSet<_>>();
        assert_eq!(
            columns.len(),
            column_names.len(),
            "column names must be unique"
        );
        for key in table["primary_key"].as_array().expect("primary key") {
            assert!(
                column_names.contains(key.as_str().expect("primary key column")),
                "primary key must name a column"
            );
        }
    }

    let limits = document["limits"].as_object().expect("limits object");
    for key in [
        "max_cache_bytes",
        "max_extraction_facts_bytes",
        "max_elements_per_snapshot",
        "max_relationships_per_snapshot",
        "max_query_page_rows",
        "max_query_page_bytes",
        "max_graph_frontier",
        "sqlite_page_cache_bytes",
    ] {
        assert!(
            limits[key].as_u64().is_some(),
            "missing numeric limit {key}"
        );
        assert!(
            limits[key].as_u64().unwrap() > 0,
            "limit {key} must be positive"
        );
    }
}

#[test]
fn design_mentions_each_contract_table_and_recovery_boundary() {
    let document: Value = serde_json::from_str(SCHEMA).expect("cache contract must be JSON");
    for table in document["tables"].as_array().unwrap() {
        let name = table["name"].as_str().unwrap();
        assert!(DESIGN.contains(name), "design omits table {name}");
    }
    for required_section in [
        "## Boundary and ownership",
        "## Identity, selection, and invalidation",
        "## SQLite choice and connection policy",
        "## Schema and indexes",
        "## Refresh, rebuild, export, and recovery",
        "## Resource bounds and observability",
        "cache_incompatible",
        "cache_corrupt",
        "cache_unavailable",
        "Do not route production queries",
    ] {
        assert!(
            DESIGN.contains(required_section),
            "design omits {required_section}"
        );
    }
}
