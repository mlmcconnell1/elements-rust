//! Structured freshness and applicability for canonical and derived artifacts.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

use elements_core::ArchitectureAssessmentRecord;
use serde::{Deserialize, Serialize};

use crate::{DatasetContext, enrich_views, robot_reconcile::IntentEvaluationOptions};

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ArtifactKind {
    Scaffold,
    Intent,
    Annotations,
    PolicyResult,
    Assessments,
    DerivedOutput,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessState {
    Current,
    Stale,
    Unknown,
    Missing,
    Invalid,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ApplicabilityState {
    Applicable,
    PartiallyApplicable,
    NotApplicable,
    Unknown,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum FreshnessReasonCode {
    ArtifactCurrent,
    ArtifactMissing,
    ArtifactInvalid,
    SourceNewer,
    UpstreamStale,
    NoFreshnessEvidence,
    AnnotationOrphan,
    IntentMatchedContext,
    IntentExcludedByContext,
    NoApplicableIntent,
    AssessmentElementMissing,
    DerivedOlderThanInput,
}

#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum RefreshActionCode {
    Scaffold,
    Enrich,
    ReviewIntent,
    ReconcilePolicy,
    RefreshAssessments,
    RegenerateOutput,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct FreshnessReason {
    pub code: FreshnessReasonCode,
    pub message: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_ids: Vec<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RefreshAction {
    pub code: RefreshActionCode,
    pub command: String,
    pub reason: FreshnessReasonCode,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ArtifactAssessment {
    pub id: String,
    pub kind: ArtifactKind,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub path: Option<PathBuf>,
    pub freshness: FreshnessState,
    pub applicability: ApplicabilityState,
    pub reasons: Vec<FreshnessReason>,
    pub refresh_actions: Vec<RefreshAction>,
}

#[derive(Clone, Debug, Default)]
pub struct FreshnessOptions {
    pub intent: IntentEvaluationOptions,
    pub assessment_path: Option<PathBuf>,
    pub derived_outputs: Vec<PathBuf>,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FreshnessReport {
    pub current: bool,
    /// Compatibility projection: true when at least part of the report applies.
    pub applicable: bool,
    pub applicability: ApplicabilityState,
    pub artifacts: Vec<ArtifactAssessment>,
}

/// Evaluate every artifact relative to the resident canonical model.
#[must_use]
pub fn assess(context: &DatasetContext, options: &FreshnessOptions) -> FreshnessReport {
    let scaffold = scaffold_assessment(context);
    let annotations = annotation_assessment(context, scaffold.freshness);
    let (intent, reconciliation) = intent_assessment(context, &options.intent);
    let policy = policy_assessment(&intent, reconciliation.as_ref());
    let assessment_path = options
        .assessment_path
        .clone()
        .unwrap_or_else(|| context.artifact_root.join("elements.assessments.jsonl"));
    let assessments = assessment_artifact(context, &assessment_path, scaffold.freshness);
    let mut artifacts = vec![scaffold, intent, annotations, policy, assessments];
    for (index, path) in options.derived_outputs.iter().enumerate() {
        artifacts.push(derived_assessment(index, path, &artifacts));
    }
    let current = artifacts.iter().all(|item| {
        matches!(
            item.freshness,
            FreshnessState::Current | FreshnessState::Missing
        )
    });
    let applicability = aggregate_applicability(&artifacts);
    let applicable = matches!(
        applicability,
        ApplicabilityState::Applicable | ApplicabilityState::PartiallyApplicable
    );
    FreshnessReport {
        current,
        applicable,
        applicability,
        artifacts,
    }
}

fn aggregate_applicability(artifacts: &[ArtifactAssessment]) -> ApplicabilityState {
    let states: Vec<_> = artifacts
        .iter()
        .filter(|item| item.kind != ArtifactKind::DerivedOutput)
        .map(|item| item.applicability)
        .collect();
    let has_applicable = states.iter().any(|state| {
        matches!(
            state,
            ApplicabilityState::Applicable | ApplicabilityState::PartiallyApplicable
        )
    });
    let all_applicable = states
        .iter()
        .all(|state| *state == ApplicabilityState::Applicable);
    if all_applicable {
        ApplicabilityState::Applicable
    } else if has_applicable {
        ApplicabilityState::PartiallyApplicable
    } else if states
        .iter()
        .all(|state| *state == ApplicabilityState::NotApplicable)
    {
        ApplicabilityState::NotApplicable
    } else {
        ApplicabilityState::Unknown
    }
}

fn scaffold_assessment(context: &DatasetContext) -> ArtifactAssessment {
    let state = match crate::scaffold::artifact_freshness_status(
        context.repository_root.as_deref(),
        &context.dataset_path,
    ) {
        "fresh" => FreshnessState::Current,
        "stale" => FreshnessState::Stale,
        _ => FreshnessState::Unknown,
    };
    let (reason, actions) = match state {
        FreshnessState::Current => (
            reason(
                FreshnessReasonCode::ArtifactCurrent,
                "scaffold matches repository inputs",
            ),
            vec![],
        ),
        FreshnessState::Stale => (
            reason(
                FreshnessReasonCode::SourceNewer,
                "repository inputs are newer than scaffold",
            ),
            vec![action(
                RefreshActionCode::Scaffold,
                "elements-rust scaffold --repo .",
                FreshnessReasonCode::SourceNewer,
            )],
        ),
        _ => (
            reason(
                FreshnessReasonCode::NoFreshnessEvidence,
                "repository freshness cannot be established",
            ),
            vec![action(
                RefreshActionCode::Scaffold,
                "elements-rust scaffold --repo .",
                FreshnessReasonCode::NoFreshnessEvidence,
            )],
        ),
    };
    assessment(
        "scaffold",
        ArtifactKind::Scaffold,
        Some(context.dataset_path.clone()),
        state,
        ApplicabilityState::Applicable,
        vec![reason],
        actions,
    )
}

fn annotation_assessment(context: &DatasetContext, scaffold: FreshnessState) -> ArtifactAssessment {
    if !context.annotation_path.exists() {
        return missing(
            "annotations",
            ArtifactKind::Annotations,
            &context.annotation_path,
            RefreshActionCode::Enrich,
            "elements-rust enrich request --pending",
        );
    }
    let orphans = context.overlay.orphan_ids().to_vec();
    let (freshness, applicability, reasons, actions) = if !orphans.is_empty() {
        (
            FreshnessState::Stale,
            ApplicabilityState::PartiallyApplicable,
            vec![FreshnessReason {
                code: FreshnessReasonCode::AnnotationOrphan,
                message: "annotations reference elements absent from the scaffold".into(),
                related_ids: orphans,
            }],
            vec![action(
                RefreshActionCode::Enrich,
                "elements-rust enrich request --pending",
                FreshnessReasonCode::AnnotationOrphan,
            )],
        )
    } else if scaffold == FreshnessState::Stale {
        (
            FreshnessState::Stale,
            ApplicabilityState::Applicable,
            vec![reason(
                FreshnessReasonCode::UpstreamStale,
                "annotation applicability depends on a stale scaffold",
            )],
            vec![action(
                RefreshActionCode::Scaffold,
                "elements-rust scaffold --repo .",
                FreshnessReasonCode::UpstreamStale,
            )],
        )
    } else if context.overlay.annotated_ids().iter().all(|id| {
        context
            .overlay
            .annotation_for(id)
            .is_some_and(|a| !a.last_analyzed_at.is_empty())
    }) {
        (
            FreshnessState::Current,
            ApplicabilityState::Applicable,
            vec![reason(
                FreshnessReasonCode::ArtifactCurrent,
                "all annotations carry analysis timestamps",
            )],
            vec![],
        )
    } else {
        (
            FreshnessState::Unknown,
            ApplicabilityState::Applicable,
            vec![reason(
                FreshnessReasonCode::NoFreshnessEvidence,
                "one or more annotations lack analysis timestamps",
            )],
            vec![action(
                RefreshActionCode::Enrich,
                "elements-rust enrich request --pending",
                FreshnessReasonCode::NoFreshnessEvidence,
            )],
        )
    };
    assessment(
        "annotations",
        ArtifactKind::Annotations,
        Some(context.annotation_path.clone()),
        freshness,
        applicability,
        reasons,
        actions,
    )
}

fn intent_assessment(
    context: &DatasetContext,
    options: &IntentEvaluationOptions,
) -> (
    ArtifactAssessment,
    Option<crate::robot_reconcile::ReconciliationResponse>,
) {
    let path = crate::robot_reconcile::intent_path(context);
    match enrich_views::reconciliation(context, options) {
        Ok(value) if value.status == "no_intent_loaded" => (
            missing(
                "intent",
                ArtifactKind::Intent,
                &path,
                RefreshActionCode::ReviewIntent,
                "create .elements/elements.intent.jsonl",
            ),
            None,
        ),
        Ok(value) => {
            let evaluated = value.result.evaluated_intent_ids.clone();
            let excluded = value.result.not_applicable_intent_ids.clone();
            let applicability = match (evaluated.is_empty(), excluded.is_empty()) {
                (false, true) => ApplicabilityState::Applicable,
                (false, false) => ApplicabilityState::PartiallyApplicable,
                (true, false) => ApplicabilityState::NotApplicable,
                (true, true) => ApplicabilityState::Unknown,
            };
            let mut reasons = Vec::new();
            if !evaluated.is_empty() {
                reasons.push(FreshnessReason {
                    code: FreshnessReasonCode::IntentMatchedContext,
                    message: "intent records match the active context".into(),
                    related_ids: evaluated,
                });
            }
            if !excluded.is_empty() {
                reasons.push(FreshnessReason {
                    code: FreshnessReasonCode::IntentExcludedByContext,
                    message: "intent records were excluded by applicability conditions".into(),
                    related_ids: excluded,
                });
            }
            (
                assessment(
                    "intent",
                    ArtifactKind::Intent,
                    Some(path),
                    FreshnessState::Current,
                    applicability,
                    reasons,
                    vec![],
                ),
                Some(value),
            )
        }
        Err(error) => (
            assessment(
                "intent",
                ArtifactKind::Intent,
                Some(path),
                FreshnessState::Invalid,
                ApplicabilityState::Unknown,
                vec![reason(FreshnessReasonCode::ArtifactInvalid, &error.message)],
                vec![action(
                    RefreshActionCode::ReviewIntent,
                    "review .elements/elements.intent.jsonl",
                    FreshnessReasonCode::ArtifactInvalid,
                )],
            ),
            None,
        ),
    }
}

fn policy_assessment(
    intent: &ArtifactAssessment,
    reconciliation: Option<&crate::robot_reconcile::ReconciliationResponse>,
) -> ArtifactAssessment {
    let Some(reconciliation) = reconciliation else {
        return assessment(
            "policy_result",
            ArtifactKind::PolicyResult,
            None,
            if intent.freshness == FreshnessState::Invalid {
                FreshnessState::Invalid
            } else {
                FreshnessState::Missing
            },
            ApplicabilityState::NotApplicable,
            vec![reason(
                FreshnessReasonCode::NoApplicableIntent,
                "policy cannot be evaluated without applicable valid intent",
            )],
            vec![action(
                RefreshActionCode::ReconcilePolicy,
                "elements-rust enrich policy",
                FreshnessReasonCode::NoApplicableIntent,
            )],
        );
    };
    let applicable = !reconciliation.result.evaluated_intent_ids.is_empty();
    assessment(
        "policy_result",
        ArtifactKind::PolicyResult,
        None,
        FreshnessState::Current,
        if applicable {
            ApplicabilityState::Applicable
        } else {
            ApplicabilityState::NotApplicable
        },
        vec![reason(
            if applicable {
                FreshnessReasonCode::ArtifactCurrent
            } else {
                FreshnessReasonCode::NoApplicableIntent
            },
            if applicable {
                "policy result was computed from current scaffold and intent"
            } else {
                "no intent applies to the active context"
            },
        )],
        vec![],
    )
}

fn assessment_artifact(
    context: &DatasetContext,
    path: &Path,
    scaffold: FreshnessState,
) -> ArtifactAssessment {
    if !path.exists() {
        return missing(
            "assessments",
            ArtifactKind::Assessments,
            path,
            RefreshActionCode::RefreshAssessments,
            "regenerate architecture assessments",
        );
    }
    let text = match fs::read_to_string(path) {
        Ok(value) => value,
        Err(error) => {
            return invalid_file(
                "assessments",
                ArtifactKind::Assessments,
                path,
                error.to_string(),
                RefreshActionCode::RefreshAssessments,
            );
        }
    };
    let mut unknown = BTreeSet::new();
    for (index, line) in text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .enumerate()
    {
        match serde_json::from_str::<ArchitectureAssessmentRecord>(line) {
            Ok(record) => {
                for id in record.element_ids {
                    if context.model.element(&id).is_none() {
                        unknown.insert(id);
                    }
                }
            }
            Err(error) => {
                return invalid_file(
                    "assessments",
                    ArtifactKind::Assessments,
                    path,
                    format!("line {}: {error}", index + 1),
                    RefreshActionCode::RefreshAssessments,
                );
            }
        }
    }
    if !unknown.is_empty() {
        return assessment(
            "assessments",
            ArtifactKind::Assessments,
            Some(path.into()),
            FreshnessState::Stale,
            ApplicabilityState::PartiallyApplicable,
            vec![FreshnessReason {
                code: FreshnessReasonCode::AssessmentElementMissing,
                message: "assessments reference Elements absent from scaffold".into(),
                related_ids: unknown.into_iter().collect(),
            }],
            vec![action(
                RefreshActionCode::RefreshAssessments,
                "regenerate architecture assessments",
                FreshnessReasonCode::AssessmentElementMissing,
            )],
        );
    }
    let state = if scaffold == FreshnessState::Stale {
        FreshnessState::Stale
    } else {
        FreshnessState::Current
    };
    assessment(
        "assessments",
        ArtifactKind::Assessments,
        Some(path.into()),
        state,
        ApplicabilityState::Applicable,
        vec![reason(
            if state == FreshnessState::Current {
                FreshnessReasonCode::ArtifactCurrent
            } else {
                FreshnessReasonCode::UpstreamStale
            },
            "assessment Elements resolve against the scaffold",
        )],
        if state == FreshnessState::Stale {
            vec![action(
                RefreshActionCode::RefreshAssessments,
                "regenerate architecture assessments",
                FreshnessReasonCode::UpstreamStale,
            )]
        } else {
            vec![]
        },
    )
}

fn derived_assessment(
    index: usize,
    path: &Path,
    upstream: &[ArtifactAssessment],
) -> ArtifactAssessment {
    if !path.exists() {
        return missing(
            &format!("derived:{index}"),
            ArtifactKind::DerivedOutput,
            path,
            RefreshActionCode::RegenerateOutput,
            "regenerate derived output",
        );
    }
    let modified = fs::metadata(path)
        .and_then(|m| m.modified())
        .unwrap_or(SystemTime::UNIX_EPOCH);
    let newer_input = upstream
        .iter()
        .filter_map(|item| item.path.as_deref())
        .filter_map(|value| fs::metadata(value).and_then(|m| m.modified()).ok())
        .any(|time| time > modified);
    let upstream_stale = upstream.iter().any(|item| {
        matches!(
            item.freshness,
            FreshnessState::Stale | FreshnessState::Invalid
        )
    });
    let stale = newer_input || upstream_stale;
    let code = if newer_input {
        FreshnessReasonCode::DerivedOlderThanInput
    } else if upstream_stale {
        FreshnessReasonCode::UpstreamStale
    } else {
        FreshnessReasonCode::ArtifactCurrent
    };
    assessment(
        &format!("derived:{index}"),
        ArtifactKind::DerivedOutput,
        Some(path.into()),
        if stale {
            FreshnessState::Stale
        } else {
            FreshnessState::Current
        },
        ApplicabilityState::Applicable,
        vec![reason(
            code,
            if stale {
                "derived output must be regenerated from current inputs"
            } else {
                "derived output is newer than its inputs"
            },
        )],
        if stale {
            vec![action(
                RefreshActionCode::RegenerateOutput,
                "regenerate derived output",
                code,
            )]
        } else {
            vec![]
        },
    )
}

fn assessment(
    id: &str,
    kind: ArtifactKind,
    path: Option<PathBuf>,
    freshness: FreshnessState,
    applicability: ApplicabilityState,
    mut reasons: Vec<FreshnessReason>,
    mut actions: Vec<RefreshAction>,
) -> ArtifactAssessment {
    const MAX_RELATED_IDS: usize = 200;
    for reason in &mut reasons {
        reason.related_ids.truncate(MAX_RELATED_IDS);
    }
    reasons.sort_by(|a, b| a.code.cmp(&b.code).then(a.related_ids.cmp(&b.related_ids)));
    actions.sort_by_key(|a| a.code);
    ArtifactAssessment {
        id: id.into(),
        kind,
        path,
        freshness,
        applicability,
        reasons,
        refresh_actions: actions,
    }
}
fn missing(
    id: &str,
    kind: ArtifactKind,
    path: &Path,
    action_code: RefreshActionCode,
    command: &str,
) -> ArtifactAssessment {
    assessment(
        id,
        kind,
        Some(path.into()),
        FreshnessState::Missing,
        ApplicabilityState::Unknown,
        vec![reason(
            FreshnessReasonCode::ArtifactMissing,
            "artifact does not exist",
        )],
        vec![action(
            action_code,
            command,
            FreshnessReasonCode::ArtifactMissing,
        )],
    )
}
#[allow(clippy::needless_pass_by_value)] // callers construct contextual parse errors
fn invalid_file(
    id: &str,
    kind: ArtifactKind,
    path: &Path,
    message: String,
    action_code: RefreshActionCode,
) -> ArtifactAssessment {
    assessment(
        id,
        kind,
        Some(path.into()),
        FreshnessState::Invalid,
        ApplicabilityState::Unknown,
        vec![reason(FreshnessReasonCode::ArtifactInvalid, &message)],
        vec![action(
            action_code,
            "regenerate invalid artifact",
            FreshnessReasonCode::ArtifactInvalid,
        )],
    )
}
fn reason(code: FreshnessReasonCode, message: &str) -> FreshnessReason {
    FreshnessReason {
        code,
        message: message.into(),
        related_ids: vec![],
    }
}
fn action(code: RefreshActionCode, command: &str, reason: FreshnessReasonCode) -> RefreshAction {
    RefreshAction {
        code,
        command: command.into(),
        reason,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;
    fn context(root: &Path) -> DatasetContext {
        fs::create_dir_all(root.join(".elements")).unwrap();
        let scaffold = root.join(".elements/elements.scaffold.jsonl");
        fs::write(&scaffold, "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n").unwrap();
        DatasetContext::load(Some(&scaffold), root).unwrap()
    }
    #[test]
    fn missing_artifacts_have_stable_actions() {
        let root = tempfile::tempdir().unwrap();
        let context = context(root.path());
        let report = assess(&context, &FreshnessOptions::default());
        assert_eq!(
            report.artifacts.iter().map(|a| a.kind).collect::<Vec<_>>(),
            [
                ArtifactKind::Scaffold,
                ArtifactKind::Intent,
                ArtifactKind::Annotations,
                ArtifactKind::PolicyResult,
                ArtifactKind::Assessments
            ]
        );
        let intent = &report.artifacts[1];
        assert!(report.applicable);
        assert_eq!(
            report.applicability,
            ApplicabilityState::PartiallyApplicable
        );
        assert_eq!(intent.freshness, FreshnessState::Missing);
        assert_eq!(
            intent.refresh_actions[0].code,
            RefreshActionCode::ReviewIntent
        );
        assert_eq!(
            serde_json::to_value(&report).unwrap(),
            serde_json::to_value(assess(&context, &FreshnessOptions::default())).unwrap()
        );
    }
    #[test]
    fn context_applicability_orphans_assessments_and_derived_staleness_are_explained() {
        let root = tempfile::tempdir().unwrap();
        let _ = context(root.path());
        fs::write(
            root.path().join(".elements/elements.annotations.jsonl"),
            "{\"id\":\"gone\",\"summary\":\"x\"}\n",
        )
        .unwrap();
        fs::write(root.path().join(".elements/elements.intent.jsonl"), concat!("{\"schema_version\":\"1.0\",\"record_type\":\"ownership\",\"id\":\"own\",\"provenance\":\"declared\",\"subject\":{\"element_ids\":[\"a\"]},\"owners\":[\"team\"]}\n", "{\"schema_version\":\"1.0\",\"record_type\":\"applicability\",\"id\":\"apply\",\"provenance\":\"declared\",\"intent_ids\":[\"own\"],\"branches\":[\"release/*\"]}\n")).unwrap();
        let assessments = root.path().join(".elements/elements.assessments.jsonl");
        fs::write(&assessments, "{\"contract_version\":\"elements.architecture-assessment/1.0\",\"assessment_id\":\"assessment:e\",\"sequence\":1,\"kind\":\"freshness\",\"status\":\"indeterminate\",\"element_ids\":[\"gone\"],\"summary\":\"fixture\",\"provenance\":{\"kind\":\"deterministic\",\"producer\":\"test\"}}\n").unwrap();
        let derived = root.path().join("out.json");
        fs::write(&derived, "{}\n").unwrap();
        let context = DatasetContext::load(
            Some(&root.path().join(".elements/elements.scaffold.jsonl")),
            root.path(),
        )
        .unwrap();
        let report = assess(
            &context,
            &FreshnessOptions {
                intent: IntentEvaluationOptions {
                    branch: "main".into(),
                    ..IntentEvaluationOptions::default()
                },
                assessment_path: Some(assessments),
                derived_outputs: vec![derived],
            },
        );
        assert_eq!(
            report.artifacts[1].applicability,
            ApplicabilityState::NotApplicable
        );
        assert_eq!(
            report.artifacts[2].reasons[0].code,
            FreshnessReasonCode::AnnotationOrphan
        );
        assert_eq!(
            report.artifacts[4].reasons[0].code,
            FreshnessReasonCode::AssessmentElementMissing
        );
        assert_eq!(report.artifacts[5].freshness, FreshnessState::Stale);
    }
}
