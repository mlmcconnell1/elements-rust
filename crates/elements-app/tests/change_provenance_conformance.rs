use std::{fs, io::Write as _};

use elements_app::{
    change_ledger::{append_change, correct, inspect, invalidate, parse_record, supersede},
    change_provider::{capabilities, resolution_document},
};
use elements_schema::{
    ChangeResolutionFreshness, ElementChangeId, ElementChangeLedgerRecord,
    ResolvedChangeApplicability, ResolvedChangeLifecycle,
};

fn record(json: &str) -> ElementChangeLedgerRecord {
    parse_record(json.as_bytes()).expect("valid change fixture")
}

fn change(id: &str, action_fields: &str) -> ElementChangeLedgerRecord {
    record(&format!(
        r#"{{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"{id}","revision":1,{action_fields},"reason":"conformance fixture","element_ids":["el:api"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{{}},"outcome":"completed"}}"#
    ))
}

fn amendment(id: &str, target: &str, action: &str) -> ElementChangeLedgerRecord {
    record(&format!(
        r#"{{"schema_version":"elements.change_amendment/1.0","record_type":"change_amendment","amendment_id":"{id}","target_change_id":"{target}","revision":1,"action":{action},"reason":"conformance amendment","producer":"test","recorded_at":"2026-07-20T01:00:00Z"}}"#
    ))
}

#[test]
fn v4_change_ledger_lifecycle_conformance_is_durable_and_addressable() {
    let root = tempfile::tempdir().unwrap();
    let ledger = root.path().join("nested/elements.changes.jsonl");
    let records = [
        change("change:create", r#""action":"create""#),
        change("change:extend", r#""action":"extend""#),
        change("change:modify", r#""action":"modify""#),
        change("change:delete", r#""action":"delete""#),
        change(
            "change:revert",
            r#""action":"revert","reverts_change_ids":["change:modify"]"#,
        ),
        record(
            r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:replacement","revision":1,"action":"create","reason":"replacement","element_ids":["el:new"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed"}"#,
        ),
        record(
            r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:supersede","revision":1,"action":"supersede","reason":"replace old API","element_ids":["el:api","el:new"],"provenance":"imported","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed","prior_element_ids":["el:api"],"replacement_element_ids":["el:new"]}"#,
        ),
    ];
    for (index, entry) in records.into_iter().enumerate() {
        let response = append_change(&ledger, entry, false).unwrap();
        assert_eq!(response.sequence, index + 1);
        assert!(!response.native_id.is_empty());
    }
    correct(
        &ledger,
        amendment(
            "amendment:correct",
            "change:modify",
            r#"{"kind":"correction","fields":{"outcome":"partial"}}"#,
        ),
        false,
    )
    .unwrap();
    invalidate(
        &ledger,
        amendment(
            "amendment:invalidate",
            "change:modify",
            r#"{"kind":"invalidation"}"#,
        ),
        false,
    )
    .unwrap();
    supersede(
        &ledger,
        amendment(
            "amendment:supersede",
            "change:modify",
            r#"{"kind":"supersession","replacement_change_ids":["change:replacement"]}"#,
        ),
        false,
    )
    .unwrap();

    let first = inspect(&ledger, None, None).unwrap();
    let second = inspect(&ledger, None, None).unwrap();
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap(),
        "unchanged inspection must be byte stable"
    );
    assert_eq!(first.total_records, 10);
    assert_eq!(first.total_changes, 7);
    assert!(
        first
            .tombstoned_element_ids
            .iter()
            .any(|id| id.as_str() == "el:api")
    );

    let selected = inspect(
        &ledger,
        Some(&ElementChangeId::new("change:modify").unwrap()),
        None,
    )
    .unwrap();
    assert_eq!(selected.records.len(), 4);
    assert!(selected.effective_changes[0].invalidated);
    assert_eq!(
        selected.effective_changes[0].superseded_by[0].as_str(),
        "change:replacement"
    );
    assert_eq!(
        fs::read_to_string(&ledger).unwrap().lines().count(),
        first.total_records
    );
}

#[test]
fn v4_reference_provenance_round_trips_offline_and_rejects_wrong_authority() {
    let root = tempfile::tempdir().unwrap();
    let ledger = root.path().join("elements.changes.jsonl");
    let original_json = r#"{"schema_version":"elements.change/1.0","record_type":"element_change","change_id":"change:offline-references","revision":1,"action":"modify","reason":"offline reference fixture","element_ids":["el:api"],"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"same/project?opaque=yes#v4"},{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"cross:project/opaque+id","project_id":"project:remote/v4"}],"provenance":"managed","producer":"test","recorded_at":"2026-07-20T00:00:00Z","applicability":{},"outcome":"completed"}"#;
    let original = record(original_json);
    append_change(&ledger, original.clone(), false).unwrap();
    correct(
        &ledger,
        amendment(
            "amendment:offline-references",
            "change:offline-references",
            r#"{"kind":"correction","fields":{"bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"same/project?opaque=updated#v4"},{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"cross:project/opaque+updated","project_id":"project:remote/v4"}]}}"#,
        ),
        false,
    )
    .unwrap();

    let first = inspect(&ledger, None, None).unwrap();
    let second = inspect(&ledger, None, None).unwrap();
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
    assert_eq!(first.records[0], original);
    let references = first.effective_changes[0].effective.bead_refs();
    assert_eq!(
        references[0].as_external().native_id().as_str(),
        "same/project?opaque=updated#v4"
    );
    assert_eq!(
        references[1]
            .as_external()
            .project_id()
            .map(elements_schema::ProjectId::as_str),
        Some("project:remote/v4")
    );
    assert_eq!(
        references[1].as_external().native_id().as_str(),
        "cross:project/opaque+updated"
    );

    let reloaded = inspect(&ledger, None, None).unwrap();
    assert_eq!(reloaded.effective_changes, first.effective_changes);
    assert!(
        parse_record(
            original_json
                .replace(
                    r#""provider":"beads","record_kind":"issue""#,
                    r#""provider":"goals","record_kind":"goal""#,
                )
                .as_bytes()
        )
        .is_err(),
        "Bead provenance must reject authority from the Goals provider"
    );
    assert!(
        parse_record(
            original_json
                .replace(
                    r#""element_ids":["el:api"]"#,
                    r#""element_ids":["el:api"],"goal_id":"goal:api""#,
                )
                .as_bytes()
        )
        .is_err(),
        "change records must reject cross-domain authoritative fields"
    );
    assert!(
        parse_record(
            original_json
                .replace(
                    r#","bead_refs":[{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"same/project?opaque=yes#v4"},{"reference_version":"4.0","provider":"beads","record_kind":"issue","native_id":"cross:project/opaque+id","project_id":"project:remote/v4"}]"#,
                    "",
                )
                .as_bytes()
        )
        .is_err(),
        "managed provenance requires causal Bead references"
    );
}

#[test]
fn v4_exact_change_resolution_is_deterministic_explicit_and_read_only() {
    let root = tempfile::tempdir().unwrap();
    let metadata = root.path().join("elements.project.json");
    let ledger = root.path().join("elements.changes.jsonl");
    fs::write(
        &metadata,
        r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:current"}"#,
    )
    .unwrap();
    fs::write(
        &ledger,
        concat!(
            "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:active\",\"revision\":1,\"action\":\"modify\",\"reason\":\"active fixture\",\"element_ids\":[\"el:active\"],\"provenance\":\"imported\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{},\"outcome\":\"completed\"}\n",
            "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:tombstone\",\"revision\":1,\"action\":\"modify\",\"reason\":\"old fixture\",\"element_ids\":[\"el:old\"],\"provenance\":\"imported\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{},\"outcome\":\"superseded\"}\n",
            "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:other\",\"revision\":1,\"action\":\"modify\",\"reason\":\"cross project fixture\",\"element_ids\":[\"el:other\"],\"provenance\":\"external\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{\"status\":\"inapplicable\",\"project_id\":\"project:other\"},\"outcome\":\"completed\"}\n",
            "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:uncertain\",\"revision\":1,\"action\":\"modify\",\"reason\":\"indeterminate fixture\",\"element_ids\":[\"el:uncertain\"],\"provenance\":\"external\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{\"status\":\"indeterminate\"},\"outcome\":\"contradicted\"}\n",
        ),
    )
    .unwrap();

    let first =
        resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).unwrap();
    let second =
        resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).unwrap();
    assert_eq!(
        serde_json::to_vec(&first).unwrap(),
        serde_json::to_vec(&second).unwrap()
    );
    assert_eq!(first.project_id().as_str(), "project:current");
    assert_eq!(
        first.changes()[0].native_id.as_str(),
        "element-change:active"
    );
    assert_eq!(
        first.changes()[1].lifecycle,
        ResolvedChangeLifecycle::Tombstoned
    );
    assert_eq!(
        first.changes()[2].applicability,
        Some(ResolvedChangeApplicability::Indeterminate)
    );
    assert_eq!(
        first.changes()[3].project_id.as_ref().unwrap().as_str(),
        "project:other"
    );
    assert_eq!(
        first.changes()[3].applicability,
        Some(ResolvedChangeApplicability::Inapplicable)
    );
    let encoded = serde_json::to_value(&first).unwrap();
    assert_eq!(
        encoded["contract_version"],
        "elements.change-resolution/1.0"
    );
    assert_eq!(encoded["capability"], "available");
    let content_version = encoded["content_version"].clone();
    let ledger_before = fs::read(&ledger).unwrap();
    assert_eq!(
        capabilities(&metadata, &ledger)
            .unwrap()
            .capabilities()
            .iter()
            .filter(|capability| capability.operation.as_str() == "change.resolve")
            .count(),
        1
    );
    assert_eq!(fs::read(&ledger).unwrap(), ledger_before);

    fs::OpenOptions::new()
        .append(true)
        .open(&ledger)
        .unwrap()
        .write_all(b"\n")
        .unwrap();
    let changed =
        resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Indeterminate).unwrap();
    assert_eq!(
        changed.freshness(),
        ChangeResolutionFreshness::Indeterminate
    );
    assert_ne!(
        serde_json::to_value(&changed).unwrap()["content_version"],
        content_version
    );

    fs::write(&ledger, "{broken\n").unwrap();
    assert!(resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Stale).is_err());
    assert!(capabilities(&metadata, &ledger).is_err());
    fs::write(
        &metadata,
        r#"{"schema_version":"elements.project/1.0","provider":"goals","project_id":"project:current"}"#,
    )
    .unwrap();
    assert!(resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).is_err());
}
