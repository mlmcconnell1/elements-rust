//! Shared architecture-intent reconciliation and policy projections.

use std::{collections::BTreeSet, path::PathBuf};

use elements_core::{
    IntentContext, RealizationFreshness, ReconciliationFinding, ReconciliationResult,
    ReconciliationState, current_planned_elements, intent, reconcile,
};
use elements_schema::{
    INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS, IntentLifecycle, IntentRecord,
    IntentScaffoldCoverageInput, IntentScaffoldObservationCoverage, IntentScaffoldObservationState,
};
use serde::Serialize;

use crate::{DatasetContext, ErrorKind, MachineError};

pub const DEFAULT_INTENT_FILE: &str = "elements.intent.jsonl";
pub const DEFAULT_V6_ARCHITECTURE_FILE: &str = "elements.v6.jsonl";

#[derive(Clone, Debug, Default)]
pub struct IntentEvaluationOptions {
    pub repository: String,
    pub branch: String,
    pub profile: String,
    pub environment: String,
    pub changed_ids: BTreeSet<String>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ReconciliationResponse {
    pub status: &'static str,
    pub intent_path: PathBuf,
    #[serde(skip_serializing_if = "is_zero")]
    pub awaiting_review_count: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub reasons: Vec<EvaluationReason>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub actions: Vec<EvaluationAction>,
    pub result: ReconciliationResult,
    /// Compatibility reconciliation cannot reinterpret legacy intent as native
    /// v6 scaffold evidence, so this remains explicitly indeterminate.
    pub intent_scaffold_coverage: elements_schema::IntentScaffoldCoverageReport,
}

fn compatibility_coverage_report() -> elements_schema::IntentScaffoldCoverageReport {
    elements_core::evaluate_intent_scaffold_coverage(&IntentScaffoldCoverageInput {
        accepted_intents: Vec::new(),
        correspondences: Vec::new(),
        scaffold_units: Vec::new(),
        exclusions: Vec::new(),
        observation_coverage: IntentScaffoldObservationCoverage {
            state: IntentScaffoldObservationState::NotObserved,
            coverage_revision_ids: Vec::new(),
            snapshot: None,
            evidence_witnesses: Vec::new(),
            limitations: Some(
                "legacy compatibility reconciliation does not reinterpret v5 intent or legacy model records as native scaffold coverage evidence".into(),
            ),
        },
        max_findings: INTENT_SCAFFOLD_COVERAGE_MAX_FINDINGS,
    })
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvaluationReason {
    pub code: &'static str,
    pub message: &'static str,
    pub count: usize,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EvaluationAction {
    pub code: &'static str,
    pub command: &'static str,
    pub requires_human_approval: bool,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip_serializing_if requires &T
const fn is_zero(value: &usize) -> bool {
    *value == 0
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct PolicySummary {
    pub violated: usize,
    pub missing: usize,
    pub unexpected: usize,
    pub errors: usize,
    pub warnings: usize,
    pub advisories: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PolicyResponse {
    pub status: &'static str,
    pub intent_path: PathBuf,
    pub violations: Vec<ReconciliationFinding>,
    pub summary: PolicySummary,
}

/// Resolve the canonical intent sidecar adjacent to the loaded scaffold.
#[must_use]
pub fn intent_path(context: &DatasetContext) -> PathBuf {
    context
        .dataset_path
        .parent()
        .unwrap_or(&context.artifact_root)
        .join(DEFAULT_INTENT_FILE)
}

/// Evaluate all applicable architecture intent through the shared core service.
///
/// A missing intent artifact is a valid, explicit `no_intent_loaded` result.
/// Malformed intent fails as typed invalid input; it is never treated as an
/// empty policy.
///
/// # Errors
/// Returns a typed error when the intent stream cannot be read or is invalid.
pub fn reconciliation(
    context: &DatasetContext,
    options: &IntentEvaluationOptions,
) -> Result<ReconciliationResponse, MachineError> {
    let path = intent_path(context);
    let report = match intent::read_file(&path) {
        Ok(report) => report,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
            let v6_path = path.with_file_name(DEFAULT_V6_ARCHITECTURE_FILE);
            if v6_path.is_file() {
                return Ok(ReconciliationResponse {
                    status: "native_v6_intent_loaded",
                    intent_path: v6_path,
                    awaiting_review_count: 0,
                    reasons: vec![EvaluationReason {
                        code: "native_v6_requires_primary_reconciliation",
                        message: "canonical native v6 architecture is loaded; enrichment reconciliation does not reinterpret it as compatibility intent",
                        count: 1,
                    }],
                    actions: vec![EvaluationAction {
                        code: "use_primary_v6_reconciliation",
                        command: "elements-rust reconcile --repo .",
                        requires_human_approval: false,
                    }],
                    result: ReconciliationResult::default(),
                    intent_scaffold_coverage: compatibility_coverage_report(),
                });
            }
            return Ok(ReconciliationResponse {
                status: "no_intent_loaded",
                intent_path: path,
                awaiting_review_count: 0,
                reasons: Vec::new(),
                actions: Vec::new(),
                result: ReconciliationResult::default(),
                intent_scaffold_coverage: compatibility_coverage_report(),
            });
        }
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!("read architecture intent {}: {error}", path.display()),
                true,
            )
            .with_detail("path", path.display().to_string()));
        }
    };
    if !report.diagnostics.is_empty() {
        let diagnostic = &report.diagnostics[0];
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid architecture intent {}:{}:{}: {}",
                path.display(),
                diagnostic.line,
                diagnostic.column,
                diagnostic.message
            ),
            false,
        )
        .with_detail("path", path.display().to_string())
        .with_detail("diagnostic_count", report.diagnostics.len().to_string()));
    }
    let changed = (!options.changed_ids.is_empty()).then_some(&options.changed_ids);
    let result = reconcile(
        &context.model,
        &report.records,
        &IntentContext {
            repository: options.repository.clone(),
            branch: options.branch.clone(),
            profile: options.profile.clone(),
            environment: options.environment.clone(),
            scaffold_freshness: realization_freshness(context),
        },
        changed,
    );
    let status = if result.evaluated_intent_ids.is_empty() {
        "not_evaluated"
    } else {
        "evaluated"
    };
    let (awaiting_review_count, reasons, actions) =
        evaluation_guidance(&report.records, status == "evaluated");
    Ok(ReconciliationResponse {
        status,
        intent_path: path,
        awaiting_review_count,
        reasons,
        actions,
        result,
        intent_scaffold_coverage: compatibility_coverage_report(),
    })
}

pub(crate) fn realization_freshness(context: &DatasetContext) -> RealizationFreshness {
    match crate::scaffold::artifact_freshness_status(
        context.repository_root.as_deref(),
        &context.dataset_path,
    ) {
        "fresh" => RealizationFreshness::Current,
        "stale" => RealizationFreshness::Stale,
        _ => RealizationFreshness::Indeterminate,
    }
}

pub(crate) fn evaluation_guidance(
    records: &[IntentRecord],
    evaluated: bool,
) -> (usize, Vec<EvaluationReason>, Vec<EvaluationAction>) {
    if evaluated {
        return (0, Vec::new(), Vec::new());
    }
    let awaiting_review_count = current_planned_elements(records)
        .values()
        .filter(|value| value.lifecycle == IntentLifecycle::Proposed)
        .count()
        + records
            .iter()
            .filter(|record| {
                matches!(
                    record,
                    IntentRecord::PlannedRelationship(value)
                        if value.lifecycle == IntentLifecycle::Proposed
                )
            })
            .count();
    if awaiting_review_count == 0 {
        return (0, Vec::new(), Vec::new());
    }
    (
        awaiting_review_count,
        vec![EvaluationReason {
            code: "proposed_intent_awaiting_review",
            message: "proposed planned intent is review-only and does not participate in conformance",
            count: awaiting_review_count,
        }],
        vec![EvaluationAction {
            code: "review_lifecycle_promotion",
            command: "elements-rust intent promotion --all-proposed",
            requires_human_approval: true,
        }],
    )
}

/// Return enforceable reconciliation failures for policy-oriented consumers.
///
/// # Errors
/// Returns the same typed loading and validation errors as [`reconciliation`].
pub fn policy(
    context: &DatasetContext,
    options: &IntentEvaluationOptions,
) -> Result<PolicyResponse, MachineError> {
    let response = reconciliation(context, options)?;
    let violations = response
        .result
        .findings
        .into_iter()
        .filter(|finding| {
            matches!(
                finding.state,
                ReconciliationState::Violated
                    | ReconciliationState::Missing
                    | ReconciliationState::Unexpected
            )
        })
        .collect::<Vec<_>>();
    let mut summary = PolicySummary::default();
    for finding in &violations {
        match finding.state {
            ReconciliationState::Violated => summary.violated += 1,
            ReconciliationState::Missing => summary.missing += 1,
            ReconciliationState::Unexpected => summary.unexpected += 1,
            ReconciliationState::Satisfied | ReconciliationState::Indeterminate => {}
        }
        match finding.enforcement {
            Some(elements_schema::PolicyEnforcement::Error) => summary.errors += 1,
            Some(elements_schema::PolicyEnforcement::Warning) | None => summary.warnings += 1,
            Some(elements_schema::PolicyEnforcement::Advisory) => summary.advisories += 1,
        }
    }
    Ok(PolicyResponse {
        status: response.status,
        intent_path: response.intent_path,
        violations,
        summary,
    })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use super::*;

    fn context(root: &std::path::Path) -> DatasetContext {
        let dataset = root.join("elements.scaffold.jsonl");
        fs::write(
            &dataset,
            concat!(
                "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"b.rs\"}}\n",
                "{\"record_type\":\"dependency\",\"id\":\"d\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"import\",\"provenance\":\"extracted\"}\n"
            ),
        )
        .unwrap();
        DatasetContext::load(Some(&dataset), root).unwrap()
    }

    #[test]
    fn missing_invalid_and_valid_intent_are_distinct() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        let empty = reconciliation(&context, &IntentEvaluationOptions::default()).unwrap();
        assert_eq!(empty.status, "no_intent_loaded");

        fs::write(
            root.path().join(DEFAULT_V6_ARCHITECTURE_FILE),
            "{\"schema_version\":\"elements.system/6.0\"}\n",
        )
        .unwrap();
        let native = reconciliation(&context, &IntentEvaluationOptions::default()).unwrap();
        assert_eq!(native.status, "native_v6_intent_loaded");
        assert_eq!(
            native.reasons[0].code,
            "native_v6_requires_primary_reconciliation"
        );
        assert_eq!(
            native.actions[0].command,
            "elements-rust reconcile --repo ."
        );
        fs::write(intent_path(&context), "{broken\n").unwrap();
        let error = reconciliation(&context, &IntentEvaluationOptions::default()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);

        fs::write(
            intent_path(&context),
            "{\"schema_version\":\"1.0\",\"record_type\":\"relationship_rule\",\"id\":\"forbid\",\"provenance\":\"declared\",\"disposition\":\"forbidden\",\"sources\":{\"element_ids\":[\"a\"]},\"targets\":{\"element_ids\":[\"b\"]},\"relationship_kinds\":[\"import\"],\"enforcement\":\"error\"}\n",
        )
        .unwrap();
        let result = policy(&context, &IntentEvaluationOptions::default()).unwrap();
        assert_eq!(result.status, "evaluated");
        assert_eq!(result.violations.len(), 1);
        assert_eq!(result.summary.errors, 1);
        assert_eq!(result.violations[0].evidence[0].kind, "dependency");
        assert_eq!(result.violations[0].evidence[1].kind, "intent");
    }

    #[test]
    fn inapplicable_intent_is_explicitly_not_evaluated() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        fs::write(
            intent_path(&context),
            concat!(
                "{\"schema_version\":\"1.0\",\"record_type\":\"ownership\",\"id\":\"owner\",\"provenance\":\"declared\",\"subject\":{\"element_ids\":[\"a\"]},\"owners\":[\"team\"]}\n",
                "{\"schema_version\":\"1.0\",\"record_type\":\"applicability\",\"id\":\"release\",\"provenance\":\"declared\",\"intent_ids\":[\"owner\"],\"branches\":[\"release/*\"]}\n",
                "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:later\",\"provenance\":\"declared\",\"name\":\"Later\",\"specificity\":\"capability\",\"lifecycle\":\"proposed\"}\n"
            ),
        )
        .unwrap();
        let result = reconciliation(
            &context,
            &IntentEvaluationOptions {
                branch: "main".into(),
                ..IntentEvaluationOptions::default()
            },
        )
        .unwrap();
        assert_eq!(result.status, "not_evaluated");
        assert_eq!(result.awaiting_review_count, 1);
        assert_eq!(result.reasons[0].code, "proposed_intent_awaiting_review");
        assert!(result.actions[0].requires_human_approval);
        assert!(result.result.evaluated_intent_ids.is_empty());
        assert_eq!(result.result.not_applicable_intent_ids, ["owner"]);
    }
}
