use std::{collections::BTreeSet, fs, path::PathBuf};

use elements_app::{
    DatasetContext, enrich_views, robot_analysis, robot_reconcile::IntentEvaluationOptions,
};

fn fixture() -> PathBuf {
    PathBuf::from(env!("CARGO_MANIFEST_DIR")).join("../../testdata/intent-policy")
}

fn normalized<T: serde::Serialize>(value: T) -> serde_json::Value {
    let mut value = serde_json::to_value(value).unwrap();
    value["intent_path"] = serde_json::Value::String("<fixture>/elements.intent.jsonl".into());
    value
}

fn expected(name: &str) -> serde_json::Value {
    serde_json::from_slice(&fs::read(fixture().join(name)).unwrap()).unwrap()
}

#[test]
fn reconciliation_and_policy_match_stable_goldens() {
    let root = fixture();
    let context = DatasetContext::load(Some(&root.join("scaffold.jsonl")), &root).unwrap();
    let options = enrich_views::intent_options(
        String::new(),
        String::new(),
        String::new(),
        String::new(),
        BTreeSet::default(),
    );
    let actual_reconciliation =
        normalized(enrich_views::reconciliation(&context, &options).unwrap());
    assert!(
        actual_reconciliation
            .get("intent_scaffold_coverage")
            .is_some_and(serde_json::Value::is_object)
    );
    let mut comparable_reconciliation = actual_reconciliation;
    comparable_reconciliation
        .as_object_mut()
        .unwrap()
        .remove("intent_scaffold_coverage");
    let mut expected_reconciliation = expected("expected-reconciliation.json");
    expected_reconciliation
        .as_object_mut()
        .unwrap()
        .remove("intent_scaffold_coverage");
    assert_eq!(comparable_reconciliation, expected_reconciliation);
    assert_eq!(
        normalized(enrich_views::policy(&context, &options).unwrap()),
        expected("expected-policy.json")
    );
}

#[test]
fn robot_and_enrichment_policy_are_the_same_projection() {
    let root = fixture();
    let context = DatasetContext::load(Some(&root.join("scaffold.jsonl")), &root).unwrap();
    assert_eq!(
        robot_analysis::violations_response(&context).unwrap(),
        enrich_views::policy(&context, &IntentEvaluationOptions::default()).unwrap()
    );
}
