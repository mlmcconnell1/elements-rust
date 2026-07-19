//! Stable enrichment progress, reconciliation, and policy projections.

use std::collections::BTreeSet;

use serde::Serialize;

use crate::{
    DatasetContext, MachineError,
    enrich_selection::{self, EnrichmentScope, PendingEntry, PendingOptions, PendingSummary},
    robot_reconcile::{self, IntentEvaluationOptions, PolicyResponse, ReconciliationResponse},
};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RobotProgress {
    pub scope: &'static str,
    pub total: usize,
    pub complete: usize,
    pub partial: usize,
    pub missing: usize,
    pub pct_complete: f64,
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct FreshnessSummary {
    pub analyzed: usize,
    pub unstamped: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ProgressView {
    pub coverage: PendingSummary,
    pub actionable: Vec<PendingEntry>,
    pub freshness: FreshnessSummary,
    pub diagnostics: Vec<String>,
}

/// Produce coverage and bounded actionable records from the same scoped set.
#[must_use]
pub fn progress(context: &DatasetContext, options: &PendingOptions) -> ProgressView {
    let response = enrich_selection::pending(context, options);
    let scoped = enrich_selection::pending(
        context,
        &PendingOptions {
            status: enrich_selection::CoverageFilter::All,
            limit: None,
            summary_only: false,
            ..options.clone()
        },
    );
    let mut freshness = FreshnessSummary::default();
    for entry in scoped.entries {
        if let Some(annotation) = context.overlay.annotation_for(&entry.record.common.id) {
            if annotation.last_analyzed_at.is_empty() {
                freshness.unstamped += 1;
            } else {
                freshness.analyzed += 1;
            }
        }
    }
    ProgressView {
        coverage: response.summary,
        actionable: response.entries,
        freshness,
        diagnostics: context.overlay.warnings().to_vec(),
    }
}

/// Exact compact Go `--robot-progress` projection over production files.
#[must_use]
pub fn robot_progress(context: &DatasetContext) -> RobotProgress {
    let view = progress(
        context,
        &PendingOptions {
            scope: EnrichmentScope::Production,
            summary_only: true,
            ..PendingOptions::default()
        },
    );
    RobotProgress {
        scope: "production",
        total: view.coverage.total,
        complete: view.coverage.complete,
        partial: view.coverage.partial,
        missing: view.coverage.missing,
        pct_complete: view.coverage.pct_complete,
    }
}

/// Shared observed-versus-intended view with applicability IDs preserved.
///
/// # Errors
/// Returns typed intent loading and validation errors.
pub fn reconciliation(
    context: &DatasetContext,
    intent: &IntentEvaluationOptions,
) -> Result<ReconciliationResponse, MachineError> {
    robot_reconcile::reconciliation(context, intent)
}

/// Shared enforceable policy projection.
///
/// # Errors
/// Returns typed intent loading and validation errors.
pub fn policy(
    context: &DatasetContext,
    intent: &IntentEvaluationOptions,
) -> Result<PolicyResponse, MachineError> {
    robot_reconcile::policy(context, intent)
}

#[must_use]
pub fn intent_options(
    repository: String,
    branch: String,
    profile: String,
    environment: String,
    changed_ids: BTreeSet<String>,
) -> IntentEvaluationOptions {
    IntentEvaluationOptions {
        repository,
        branch,
        profile,
        environment,
        changed_ids,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        let scaffold = root.path().join("elements.scaffold.jsonl");
        fs::write(&scaffold, concat!("{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n", "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"b.rs\"}}\n", "{\"record_type\":\"dependency\",\"id\":\"d\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"import\"}\n")).unwrap();
        fs::write(root.path().join("elements.annotations.jsonl"), "{\"id\":\"b\",\"summary\":\"done\",\"last_analyzed_at\":\"2026-01-01T00:00:00Z\",\"ai\":{\"architectural_layer\":\"domain\",\"confidence\":0.9}}\n").unwrap();
        fs::write(root.path().join("elements.intent.jsonl"), "{\"schema_version\":\"1.0\",\"record_type\":\"relationship_rule\",\"id\":\"deny\",\"provenance\":\"declared\",\"disposition\":\"forbidden\",\"sources\":{\"element_ids\":[\"a\"]},\"targets\":{\"element_ids\":[\"b\"]},\"relationship_kinds\":[\"import\"],\"enforcement\":\"error\"}\n").unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, context)
    }
    #[test]
    fn progress_robot_and_rich_view_share_denominator() {
        let (_root, context) = fixture();
        let rich = progress(&context, &PendingOptions::default());
        let robot = robot_progress(&context);
        assert_eq!(
            (
                rich.coverage.total,
                rich.coverage.complete,
                rich.coverage.missing
            ),
            (2, 1, 1)
        );
        assert_eq!((robot.total, robot.complete, robot.missing), (2, 1, 1));
        assert_eq!(rich.actionable.len(), 1);
        assert_eq!(rich.freshness.analyzed, 1);
    }
    #[test]
    fn reconciliation_and_policy_share_findings_and_applicability() {
        let (_root, context) = fixture();
        let options = IntentEvaluationOptions::default();
        let reconciliation = reconciliation(&context, &options).unwrap();
        let policy = policy(&context, &options).unwrap();
        assert_eq!(reconciliation.result.summary.violated, 1);
        assert_eq!(policy.summary.errors, 1);
        assert_eq!(
            policy.violations[0].id,
            reconciliation
                .result
                .findings
                .iter()
                .find(|finding| finding.intent_id == "deny")
                .unwrap()
                .id
        );
        assert_eq!(reconciliation.result.evaluated_intent_ids, ["deny"]);
    }
}
