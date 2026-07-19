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
    assert_eq!(
        normalized(enrich_views::reconciliation(&context, &options).unwrap()),
        expected("expected-reconciliation.json")
    );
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
