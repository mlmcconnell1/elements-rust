//! Structured freshness and applicability for canonical and derived artifacts.

use std::{
    collections::BTreeSet,
    fs,
    path::{Path, PathBuf},
    time::SystemTime,
};

use elements_core::{ArchitectureAssessmentRecord, ArchitectureModel};
use serde::{Deserialize, Serialize};

use crate::{
    DatasetContext, enrich_views,
    robot_reconcile::IntentEvaluationOptions,
    scaffold::{SOURCE_SNAPSHOT_EXTENSION, ScaffoldError},
};

pub const STRUCTURAL_FRESHNESS_SCHEMA_VERSION: &str = "elements.structural-freshness/1.0";

/// Stable state shared by structural CLI, session, and provider responses.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralFreshnessState {
    Current,
    Stale,
    Unknown,
    Invalid,
}

/// Stable reason identity for a structural freshness state.
#[derive(Clone, Copy, Debug, Eq, Ord, PartialEq, PartialOrd, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralFreshnessCode {
    SourceSnapshotCurrent,
    SourceSnapshotChanged,
    ScaffoldMissing,
    SourceSnapshotMissing,
    SourceSnapshotInvalid,
    RepositoryUnavailable,
    SourceInspectionFailed,
}

/// Content-derived freshness of a loaded structural scaffold.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct StructuralFreshness {
    pub schema_version: String,
    pub state: StructuralFreshnessState,
    pub code: StructuralFreshnessCode,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub recorded_witness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub current_witness: Option<String>,
}

impl StructuralFreshness {
    /// Compatibility label for callers that have not yet adopted the typed envelope.
    #[must_use]
    pub const fn legacy_status(&self) -> &'static str {
        match self.state {
            StructuralFreshnessState::Current => "fresh",
            StructuralFreshnessState::Stale => "stale",
            StructuralFreshnessState::Unknown | StructuralFreshnessState::Invalid => "unknown",
        }
    }
}

/// Compare an embedded source snapshot with the current repository contents.
///
/// The comparison reads source inputs but never writes repository or provider state.
#[must_use]
pub fn structural_freshness(
    repository_root: Option<&Path>,
    model: Option<&ArchitectureModel>,
) -> StructuralFreshness {
    let Some(model) = model else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::ScaffoldMissing,
            None,
            None,
        );
    };
    let raw_witness = model
        .model()
        .and_then(|record| record.extensions.get(SOURCE_SNAPSHOT_EXTENSION))
        .and_then(|value| value.get("content_witness"))
        .and_then(serde_json::Value::as_str)
        .map(str::to_owned);
    let recorded = match crate::scaffold::source_snapshot_from_model(model) {
        Ok(Some(recorded)) => recorded,
        Ok(None) => {
            return structural_result(
                StructuralFreshnessState::Unknown,
                StructuralFreshnessCode::SourceSnapshotMissing,
                None,
                None,
            );
        }
        Err(_) => {
            return structural_result(
                StructuralFreshnessState::Invalid,
                StructuralFreshnessCode::SourceSnapshotInvalid,
                raw_witness,
                None,
            );
        }
    };
    let recorded_witness = Some(recorded.content_witness.to_string());
    let Some(repository_root) = repository_root else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::RepositoryUnavailable,
            recorded_witness,
            None,
        );
    };
    let languages = recorded.languages.iter().cloned().collect::<BTreeSet<_>>();
    let current = match crate::scaffold::source_snapshot_for_repository(repository_root, &languages)
    {
        Ok(current) => current,
        Err(ScaffoldError::UnsupportedLanguages(_)) => {
            return structural_result(
                StructuralFreshnessState::Invalid,
                StructuralFreshnessCode::SourceSnapshotInvalid,
                recorded_witness,
                None,
            );
        }
        Err(_) => {
            return structural_result(
                StructuralFreshnessState::Unknown,
                StructuralFreshnessCode::SourceInspectionFailed,
                recorded_witness,
                None,
            );
        }
    };
    let current_witness = Some(current.content_witness.to_string());
    if current.content_witness == recorded.content_witness
        && current.input_count == recorded.input_count
    {
        structural_result(
            StructuralFreshnessState::Current,
            StructuralFreshnessCode::SourceSnapshotCurrent,
            recorded_witness,
            current_witness,
        )
    } else {
        structural_result(
            StructuralFreshnessState::Stale,
            StructuralFreshnessCode::SourceSnapshotChanged,
            recorded_witness,
            current_witness,
        )
    }
}

/// Compute structural freshness from the selected persistent index.
///
/// The cache already retains the source snapshot witness and the source
/// language set. Reading those metadata rows avoids parsing the canonical
/// scaffold merely to populate the response envelope.
pub fn indexed_structural_freshness(
    repository_root: Option<&Path>,
    cache: &crate::structural_cache::StructuralCache,
) -> StructuralFreshness {
    let Ok(Some(snapshot)) = cache.selected_snapshot() else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::ScaffoldMissing,
            None,
            None,
        );
    };
    let recorded_witness = Some(snapshot.source_content_witness.clone());
    let Some(_repository_root) = repository_root else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::RepositoryUnavailable,
            recorded_witness,
            None,
        );
    };
    // Exact comparison requires walking and hashing the selected repository
    // inputs. Doing that during every indexed read would make query startup
    // proportional to the complete codebase. Report the recorded snapshot
    // honestly as uninspected; commands that require currentness explicitly
    // load the canonical context and perform the full comparison.
    structural_result(
        StructuralFreshnessState::Unknown,
        StructuralFreshnessCode::SourceInspectionFailed,
        recorded_witness,
        None,
    )
}

/// Compare the selected indexed snapshot with the current repository source
/// set. This is intentionally opt-in because it walks source inputs; callers
/// use it only before global cache-first projections that require exact
/// freshness parity.
pub fn exact_indexed_structural_freshness(
    repository_root: Option<&Path>,
    cache: &crate::structural_cache::StructuralCache,
) -> StructuralFreshness {
    let Ok(Some(snapshot)) = cache.selected_snapshot() else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::ScaffoldMissing,
            None,
            None,
        );
    };
    let recorded_witness = Some(snapshot.source_content_witness.clone());
    let Some(repository_root) = repository_root else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::RepositoryUnavailable,
            recorded_witness,
            None,
        );
    };
    let Ok(languages) = cache.source_languages() else {
        return structural_result(
            StructuralFreshnessState::Unknown,
            StructuralFreshnessCode::SourceInspectionFailed,
            recorded_witness,
            None,
        );
    };
    let current = match crate::scaffold::source_snapshot_for_repository(repository_root, &languages)
    {
        Ok(current) => current,
        Err(ScaffoldError::UnsupportedLanguages(_)) => {
            return structural_result(
                StructuralFreshnessState::Invalid,
                StructuralFreshnessCode::SourceSnapshotInvalid,
                recorded_witness,
                None,
            );
        }
        Err(_) => {
            return structural_result(
                StructuralFreshnessState::Unknown,
                StructuralFreshnessCode::SourceInspectionFailed,
                recorded_witness,
                None,
            );
        }
    };
    let current_witness = Some(current.content_witness.to_string());
    if current.content_witness.as_str() == snapshot.source_content_witness
        && usize::try_from(snapshot.source_input_count).ok() == Some(current.input_count)
    {
        structural_result(
            StructuralFreshnessState::Current,
            StructuralFreshnessCode::SourceSnapshotCurrent,
            recorded_witness,
            current_witness,
        )
    } else {
        structural_result(
            StructuralFreshnessState::Stale,
            StructuralFreshnessCode::SourceSnapshotChanged,
            recorded_witness,
            current_witness,
        )
    }
}

fn structural_result(
    state: StructuralFreshnessState,
    code: StructuralFreshnessCode,
    recorded_witness: Option<String>,
    current_witness: Option<String>,
) -> StructuralFreshness {
    StructuralFreshness {
        schema_version: STRUCTURAL_FRESHNESS_SCHEMA_VERSION.into(),
        state,
        code,
        recorded_witness,
        current_witness,
    }
}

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
    SourceSnapshotChanged,
    SourceSnapshotInvalid,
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
        ) && !(item.kind == ArtifactKind::Scaffold && item.freshness == FreshnessState::Missing)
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
    let state = if context.dataset_path.is_file() {
        match context.structural_freshness.state {
            StructuralFreshnessState::Current => FreshnessState::Current,
            StructuralFreshnessState::Stale => FreshnessState::Stale,
            StructuralFreshnessState::Unknown => FreshnessState::Unknown,
            StructuralFreshnessState::Invalid => FreshnessState::Invalid,
        }
    } else {
        FreshnessState::Missing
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
                FreshnessReasonCode::SourceSnapshotChanged,
                "repository source contents differ from the scaffold witness",
            ),
            vec![action(
                RefreshActionCode::Scaffold,
                "elr scaffold --repo .",
                FreshnessReasonCode::SourceSnapshotChanged,
            )],
        ),
        FreshnessState::Invalid => (
            reason(
                FreshnessReasonCode::SourceSnapshotInvalid,
                "scaffold source witness is malformed or unsupported",
            ),
            vec![action(
                RefreshActionCode::Scaffold,
                "elr scaffold --repo .",
                FreshnessReasonCode::SourceSnapshotInvalid,
            )],
        ),
        FreshnessState::Missing => (
            reason(
                FreshnessReasonCode::ArtifactMissing,
                "conventional repository scaffold is absent",
            ),
            vec![action(
                RefreshActionCode::Scaffold,
                "elr scaffold --repo .",
                FreshnessReasonCode::ArtifactMissing,
            )],
        ),
        FreshnessState::Unknown => (
            reason(
                FreshnessReasonCode::NoFreshnessEvidence,
                "repository freshness cannot be established",
            ),
            vec![action(
                RefreshActionCode::Scaffold,
                "elr scaffold --repo .",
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
                "elr scaffold --repo .",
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
                "elements-rust enrich reconciliation",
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
    use std::{collections::BTreeMap, fs, process::Command};

    use elements_core::ArchitectureModel;
    use elements_schema::Record;

    use crate::{
        DEFAULT_SCAFFOLD,
        scaffold::{self, DEFAULT_REGISTRY, SOURCE_SNAPSHOT_EXTENSION, ScaffoldOptions},
    };

    fn generated_model(root: &Path) -> ArchitectureModel {
        fs::write(root.join("x.go"), "package x\n").unwrap();
        let output = scaffold::generate_with_registry(
            root,
            &ScaffoldOptions::default(),
            &root.join(DEFAULT_REGISTRY),
        )
        .unwrap();
        ArchitectureModel::from_records(output.records).unwrap()
    }

    fn initialize_git_repository(root: &Path) {
        let status = Command::new("git")
            .args(["init", "--quiet", "--initial-branch=main"])
            .arg(root)
            .status()
            .unwrap();
        assert!(status.success());
    }

    fn write_default_scaffold(root: &Path) -> std::path::PathBuf {
        let output = scaffold::generate_with_registry(
            root,
            &ScaffoldOptions::default(),
            &root.join(DEFAULT_REGISTRY),
        )
        .unwrap();
        let path = root.join(DEFAULT_SCAFFOLD);
        scaffold::write_artifact(&output, &path).unwrap();
        path
    }

    #[test]
    fn structural_freshness_detects_changed_added_and_removed_sources() {
        let recorded = tempfile::tempdir().unwrap();
        fs::write(recorded.path().join("x.go"), "package x\n").unwrap();
        fs::write(recorded.path().join("y.go"), "package y\n").unwrap();
        let output = scaffold::generate_with_registry(
            recorded.path(),
            &ScaffoldOptions::default(),
            &recorded.path().join(DEFAULT_REGISTRY),
        )
        .unwrap();
        let model = ArchitectureModel::from_records(output.records).unwrap();

        let unchanged = tempfile::tempdir().unwrap();
        fs::write(unchanged.path().join("x.go"), "package x\n").unwrap();
        fs::write(unchanged.path().join("y.go"), "package y\n").unwrap();
        let current = structural_freshness(Some(unchanged.path()), Some(&model));
        assert_eq!(current.state, StructuralFreshnessState::Current);
        assert_eq!(current.code, StructuralFreshnessCode::SourceSnapshotCurrent);
        assert_eq!(current.recorded_witness, current.current_witness);

        let changed = tempfile::tempdir().unwrap();
        fs::write(changed.path().join("x.go"), "package x\n// changed\n").unwrap();
        fs::write(changed.path().join("y.go"), "package y\n").unwrap();
        let changed = structural_freshness(Some(changed.path()), Some(&model));
        assert_eq!(changed.state, StructuralFreshnessState::Stale);
        assert_eq!(changed.code, StructuralFreshnessCode::SourceSnapshotChanged);

        let added = tempfile::tempdir().unwrap();
        fs::write(added.path().join("x.go"), "package x\n").unwrap();
        fs::write(added.path().join("y.go"), "package y\n").unwrap();
        fs::write(added.path().join("z.go"), "package z\n").unwrap();
        let added = structural_freshness(Some(added.path()), Some(&model));
        assert_eq!(added.state, StructuralFreshnessState::Stale);
        assert_eq!(added.code, StructuralFreshnessCode::SourceSnapshotChanged);

        let removed = tempfile::tempdir().unwrap();
        fs::write(removed.path().join("x.go"), "package x\n").unwrap();
        let removed = structural_freshness(Some(removed.path()), Some(&model));
        assert_eq!(removed.state, StructuralFreshnessState::Stale);
        assert_eq!(removed.code, StructuralFreshnessCode::SourceSnapshotChanged);
    }

    #[test]
    fn missing_and_invalid_witnesses_have_stable_typed_results() {
        let missing = structural_freshness(None, None);
        assert_eq!(missing.state, StructuralFreshnessState::Unknown);
        assert_eq!(missing.code, StructuralFreshnessCode::ScaffoldMissing);
        assert_eq!(missing.recorded_witness, None);
        assert_eq!(missing.current_witness, None);

        let root = tempfile::tempdir().unwrap();
        let mut records = generated_model(root.path())
            .records()
            .cloned()
            .collect::<Vec<_>>();
        let model_record = records
            .iter_mut()
            .find_map(|record| match record {
                Record::Model(model) => Some(model),
                _ => None,
            })
            .unwrap();
        let witness = model_record
            .extensions
            .get_mut(SOURCE_SNAPSHOT_EXTENSION)
            .unwrap();
        witness["content_witness"] = serde_json::json!("not-a-content-witness");
        let invalid_model = ArchitectureModel::from_records(records).unwrap();
        let invalid = structural_freshness(Some(root.path()), Some(&invalid_model));
        assert_eq!(invalid.state, StructuralFreshnessState::Invalid);
        assert_eq!(invalid.code, StructuralFreshnessCode::SourceSnapshotInvalid);
        assert_eq!(
            invalid.recorded_witness.as_deref(),
            Some("not-a-content-witness")
        );
        assert_eq!(invalid.current_witness, None);
    }

    #[test]
    fn nested_context_loads_are_current_read_only_and_idempotent() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        fs::write(root.path().join("x.go"), "package x\n").unwrap();
        let scaffold_path = write_default_scaffold(root.path());
        let artifact_root = root.path().join(".elements");
        let protected_paths = [
            scaffold_path,
            root.path().join(DEFAULT_REGISTRY),
            artifact_root.join("elements.annotations.jsonl"),
            artifact_root.join("elements.intent.jsonl"),
            artifact_root.join("elements.changes.jsonl"),
        ];
        fs::write(&protected_paths[2], b"").unwrap();
        fs::write(&protected_paths[3], b"intent-sentinel\n").unwrap();
        fs::write(&protected_paths[4], b"history-sentinel\n").unwrap();
        let before = protected_paths
            .iter()
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect::<BTreeMap<_, _>>();
        let nested = root.path().join("nested/deeper");
        fs::create_dir_all(&nested).unwrap();

        let first = crate::DatasetContext::load(None, &nested).unwrap();
        let second = crate::DatasetContext::load(None, &nested).unwrap();
        assert_eq!(
            first.structural_freshness.state,
            StructuralFreshnessState::Current
        );
        assert_eq!(first.structural_freshness, second.structural_freshness);
        assert_eq!(first.repository_root.as_deref(), Some(root.path()));

        let after = protected_paths
            .iter()
            .map(|path| (path.clone(), fs::read(path).unwrap()))
            .collect::<BTreeMap<_, _>>();
        assert_eq!(
            before, after,
            "read contexts must not mutate provider state"
        );
    }

    #[test]
    fn invalid_embedded_witness_is_reported_by_a_loaded_context() {
        let root = tempfile::tempdir().unwrap();
        initialize_git_repository(root.path());
        fs::write(root.path().join("x.go"), "package x\n").unwrap();
        let mut output = scaffold::generate_with_registry(
            root.path(),
            &ScaffoldOptions::default(),
            &root.path().join(DEFAULT_REGISTRY),
        )
        .unwrap();
        let model_record = output
            .records
            .iter_mut()
            .find_map(|record| match record {
                Record::Model(model) => Some(model),
                _ => None,
            })
            .unwrap();
        model_record.extensions.insert(
            SOURCE_SNAPSHOT_EXTENSION.into(),
            serde_json::json!({
                "schema_version": scaffold::SOURCE_SNAPSHOT_SCHEMA_VERSION,
                "content_witness": "invalid",
                "languages": [],
                "input_count": 1
            }),
        );
        let scaffold_path = root.path().join(DEFAULT_SCAFFOLD);
        scaffold::write_artifact(&output, &scaffold_path).unwrap();

        let context = crate::DatasetContext::load_with_repository(
            Some(&scaffold_path),
            root.path(),
            Some(root.path()),
        )
        .unwrap();
        assert_eq!(
            context.structural_freshness.state,
            StructuralFreshnessState::Invalid
        );
        assert_eq!(
            context.structural_freshness.code,
            StructuralFreshnessCode::SourceSnapshotInvalid
        );
    }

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
        let policy = &report.artifacts[3];
        assert_eq!(
            policy.refresh_actions[0].code,
            RefreshActionCode::ReconcilePolicy
        );
        assert_eq!(
            policy.refresh_actions[0].command,
            "elements-rust enrich reconciliation"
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
