//! Additive Specification 7 correspondence contracts.

use crate::{
    ApplicabilityContext, ArchitectureApplicationOutcome, ContentWitness, MappingCardinality,
    ProjectId, SnapshotWitness, V6ElementSelector, V6Identity,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

pub const V7_SYSTEM_SPEC_VERSION: &str = "7.0";
pub const PLANNED_CORRESPONDENCE_SCHEMA_VERSION: &str = "elements.planned-correspondence/1.0";
pub const RESOLVED_CORRESPONDENCE_SCHEMA_VERSION: &str = "elements.resolved-correspondence/1.0";
pub const PLANNED_CORRESPONDENCE_PLAN_SCHEMA_VERSION: &str =
    "elements.planned-correspondence-plan/1.0";
pub const PLANNED_CORRESPONDENCE_DECISION_SCHEMA_VERSION: &str =
    "elements.planned-correspondence-decision/1.0";
pub const PLANNED_CORRESPONDENCE_RECEIPT_SCHEMA_VERSION: &str =
    "elements.planned-correspondence-receipt/1.0";
pub const PLANNED_CORRESPONDENCE_BATCH_RESOLUTION_SCHEMA_VERSION: &str =
    "elements.planned-correspondence-batch-resolution/1.0";
pub const MAX_PLANNED_CORRESPONDENCE_BATCH_RESOLUTIONS: usize = 128;
pub const MAX_PLANNED_CORRESPONDENCE_CANDIDATES: usize = 128;
pub const MAX_PLANNED_CORRESPONDENCE_SELECTOR_VALUES: usize = 128;
pub const MAX_PLANNED_CORRESPONDENCE_ADDITIONAL_SOURCES: usize = 32;
pub const MAX_PLANNED_CORRESPONDENCE_OUTPUT_PATHS: usize = 32;

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedSourceMatch {
    pub element_kind: V6Identity,
    pub repo_relative_path: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub language: Option<V6Identity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceTransitionKind {
    Move,
    Split,
    Merge,
}

/// Whether a transition may temporarily retain its legacy source paths.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceLegacySourcePolicy {
    MustDisappear,
    MayCoexist,
}

/// Whether a transition requires a witnessed stable observed identity.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceIdentityPolicy {
    Preserve,
    Recreate,
}

/// Lifecycle of a retained planned-correspondence revision.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceLifecycle {
    Active,
    Deferred,
    Withdrawn,
    Superseded,
}

/// Structured identity and anchors for one brownfield source transition.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceTransition {
    pub kind: PlannedCorrespondenceTransitionKind,
    pub group_id: V6Identity,
    pub source: PlannedSourceMatch,
    /// Additional source anchors used by a merge transition.
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub additional_sources: Vec<PlannedSourceMatch>,
    pub expected_output_paths: Vec<V6Identity>,
    /// Defaults to `must_disappear` for moves and merges, and
    /// `may_coexist` for splits to preserve the incremental split workflow.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub legacy_source_policy: Option<PlannedCorrespondenceLegacySourcePolicy>,
    /// Optional identity-continuity declaration for the transition.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub identity_policy: Option<PlannedCorrespondenceIdentityPolicy>,
}

/// Optional broad candidate selection for a planned correspondence.
///
/// The legacy exact `match` remains required for byte-compatible 1.0 records
/// and serves as the human-facing anchor; when this field is present, the
/// selector determines the observed candidate set and cardinality evaluates
/// that set. Transitions remain exact-path contracts and cannot use a broad
/// selector.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceSelection {
    pub selector: V6ElementSelector,
    #[serde(default)]
    pub cardinality: MappingCardinality,
}

/// Reviewed intent whose observed counterpart may not exist yet.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondence {
    pub schema_version: String,
    pub record_type: String,
    pub planned_correspondence_id: V6Identity,
    pub planned_assertion_id: V6Identity,
    /// `None` is the legacy/active form; terminal states remain explicit.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub lifecycle: Option<PlannedCorrespondenceLifecycle>,
    /// Optional exact v6 assertion revision anchor. When supplied, resolution
    /// requires the matching accepted assertion witness to remain available.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_assertion_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_assertion_witness: Option<ContentWitness>,
    pub applicability: ApplicabilityContext,
    #[serde(rename = "match")]
    pub match_expectation: PlannedSourceMatch,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<PlannedCorrespondenceSelection>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<PlannedCorrespondenceTransition>,
    /// Human/agent guidance which resolution never interprets.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedCorrespondenceCandidate {
    pub observed_element_id: V6Identity,
    pub observed_revision_id: V6Identity,
    pub observed_state_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_repo_relative_path: Option<V6Identity>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum ResolvedCorrespondenceState {
    Satisfied,
    Missing,
    Ambiguous,
    Indeterminate,
    Misplaced,
    PartiallyRealized,
    Deferred,
    Withdrawn,
    Superseded,
}

/// Read-only, snapshot-aware evaluation of one planned correspondence.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct ResolvedCorrespondence {
    pub schema_version: String,
    pub record_type: String,
    pub planned_correspondence_id: V6Identity,
    pub planned_assertion_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_assertion_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub planned_assertion_witness: Option<ContentWitness>,
    pub planned_correspondence_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub selection: Option<PlannedCorrespondenceSelection>,
    pub state: ResolvedCorrespondenceState,
    pub reason: V6Identity,
    pub candidates: Vec<ResolvedCorrespondenceCandidate>,
    #[serde(default, skip_serializing_if = "is_false")]
    pub candidates_truncated: bool,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub related_candidates: Vec<ResolvedCorrespondenceCandidate>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub transition: Option<PlannedCorrespondenceTransition>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub snapshot: Option<SnapshotWitness>,
    /// Echoed for agent orientation only; it cannot affect state or candidates.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub advisory: Option<String>,
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip_serializing_if requires a reference predicate.
fn is_false(value: &bool) -> bool {
    !*value
}

/// Why a retained v7 correspondence cannot be treated as an unqualified
/// answer by the unified reconciliation surface.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceConflictKind {
    V6Correspondence,
    PhysicalPlacement,
}

/// Typed conflict between v7 planned correspondence and another architecture
/// evidence family. The message is explanatory only; consumers branch on kind.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceConflict {
    pub kind: PlannedCorrespondenceConflictKind,
    pub planned_correspondence_id: V6Identity,
    pub planned_assertion_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub v6_correspondence_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub observed_element_id: Option<V6Identity>,
    pub reason: V6Identity,
}

/// Unified ordinary-reconcile evidence for one accepted retained v7 revision.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceResolution {
    pub planned_correspondence_revision_id: V6Identity,
    pub planned_correspondence_witness: ContentWitness,
    pub resolved: ResolvedCorrespondence,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub conflicts: Vec<PlannedCorrespondenceConflict>,
}

/// Bounded aggregate output for resolving every current retained v7 revision
/// for one project and observation snapshot.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceBatchResolution {
    pub schema_version: String,
    pub record_type: String,
    pub project_id: ProjectId,
    pub snapshot: SnapshotWitness,
    pub total: usize,
    pub returned: usize,
    pub limit: usize,
    pub has_more: bool,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
    pub counts: PlannedCorrespondenceBatchCounts,
    pub resolutions: Vec<PlannedCorrespondenceResolution>,
}

/// Stable state counts accompanying a bounded planned-correspondence batch.
#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceBatchCounts {
    pub satisfied: usize,
    pub missing: usize,
    pub ambiguous: usize,
    pub indeterminate: usize,
    pub misplaced: usize,
    pub partially_realized: usize,
    pub deferred: usize,
    pub withdrawn: usize,
    pub superseded: usize,
}

impl PlannedCorrespondenceBatchResolution {
    /// Builds a deterministic bounded batch from complete resolution results.
    ///
    /// # Errors
    ///
    /// Returns an error when the requested output bound is outside the
    /// advertised range.
    pub fn from_resolutions(
        project_id: ProjectId,
        snapshot: SnapshotWitness,
        resolutions: Vec<PlannedCorrespondenceResolution>,
        limit: usize,
    ) -> Result<Self, String> {
        Self::from_resolutions_page(project_id, snapshot, resolutions, limit, 0, None)
    }

    /// Builds one deterministic page from complete resolution results.
    ///
    /// `offset` must be produced from the same retained authority and request
    /// inputs as the page's continuation. The caller owns validating that
    /// opaque continuation before invoking this constructor.
    ///
    /// # Errors
    ///
    /// Returns an error when the limit is outside the advertised bound or the
    /// offset is beyond the complete resolution collection.
    pub fn from_resolutions_page(
        project_id: ProjectId,
        snapshot: SnapshotWitness,
        mut resolutions: Vec<PlannedCorrespondenceResolution>,
        limit: usize,
        offset: usize,
        continuation: Option<String>,
    ) -> Result<Self, String> {
        if !(1..=MAX_PLANNED_CORRESPONDENCE_BATCH_RESOLUTIONS).contains(&limit) {
            return Err(format!(
                "planned correspondence batch limit must be in 1..={MAX_PLANNED_CORRESPONDENCE_BATCH_RESOLUTIONS}"
            ));
        }
        resolutions.sort_by(|left, right| {
            (
                left.resolved.planned_correspondence_id.as_str(),
                left.planned_correspondence_revision_id.as_str(),
            )
                .cmp(&(
                    right.resolved.planned_correspondence_id.as_str(),
                    right.planned_correspondence_revision_id.as_str(),
                ))
        });
        let total = resolutions.len();
        if offset > total {
            return Err("planned correspondence batch offset exceeds total".into());
        }
        let counts = resolutions.iter().fold(
            PlannedCorrespondenceBatchCounts::default(),
            |mut counts, resolution| {
                match resolution.resolved.state {
                    ResolvedCorrespondenceState::Satisfied => counts.satisfied += 1,
                    ResolvedCorrespondenceState::Missing => counts.missing += 1,
                    ResolvedCorrespondenceState::Ambiguous => counts.ambiguous += 1,
                    ResolvedCorrespondenceState::Indeterminate => counts.indeterminate += 1,
                    ResolvedCorrespondenceState::Misplaced => counts.misplaced += 1,
                    ResolvedCorrespondenceState::PartiallyRealized => {
                        counts.partially_realized += 1;
                    }
                    ResolvedCorrespondenceState::Deferred => counts.deferred += 1,
                    ResolvedCorrespondenceState::Withdrawn => counts.withdrawn += 1,
                    ResolvedCorrespondenceState::Superseded => counts.superseded += 1,
                }
                counts
            },
        );
        let page = resolutions
            .into_iter()
            .skip(offset)
            .take(limit)
            .collect::<Vec<_>>();
        let returned = page.len();
        Ok(Self {
            schema_version: PLANNED_CORRESPONDENCE_BATCH_RESOLUTION_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence_batch_resolution".into(),
            project_id,
            snapshot,
            total,
            returned,
            limit,
            has_more: offset + returned < total,
            continuation,
            counts,
            resolutions: page,
        })
    }
}

/// Explicitly retained v7 inputs and derived results carried by a selected
/// ephemeral bundle. This is evidence, never a second v6 authority.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceEvidence {
    pub revisions: Vec<PlannedCorrespondenceRevision>,
    pub resolutions: Vec<PlannedCorrespondenceResolution>,
}

/// One immutable reviewed revision in the canonical v7 planned-correspondence store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceRevision {
    pub record_type: String,
    pub schema_version: String,
    pub planned_correspondence_id: V6Identity,
    pub revision_id: V6Identity,
    pub revision: u64,
    pub content_witness: ContentWitness,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_revision_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_content_witness: Option<ContentWitness>,
    pub record: PlannedCorrespondence,
}

/// Exact write-free append proposal for the separate v7 reviewed store.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceMutationPlan {
    pub record_type: String,
    pub schema_version: String,
    pub source_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
    pub record: PlannedCorrespondenceRevision,
    pub append_jsonl: String,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(rename_all = "snake_case")]
pub enum PlannedCorrespondenceDecisionDisposition {
    Accept,
    Reject,
    Defer,
}

/// Attributable review decision for one exact v7 plan.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceDecision {
    pub record_type: String,
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub source_content_witness: ContentWitness,
    pub decision: PlannedCorrespondenceDecisionDisposition,
    pub actor: V6Identity,
    pub reason: String,
    pub decided_at: V6Identity,
    pub record_witness: ContentWitness,
}

/// Immutable evidence that one accepted v7 plan was applied.
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
#[serde(deny_unknown_fields)]
pub struct PlannedCorrespondenceApplicationReceipt {
    pub record_type: String,
    pub schema_version: String,
    pub decision_witness: ContentWitness,
    pub actor: V6Identity,
    pub applied_at: V6Identity,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub planned_correspondence_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
    pub outcome: ArchitectureApplicationOutcome,
    pub record_witness: ContentWitness,
}

/// Separate v7 review history; it is never decoded as a v6 authority record.
#[derive(Clone, Debug, Eq, PartialEq)]
pub enum PlannedCorrespondenceReviewLedgerRecord {
    PlannedCorrespondenceMutationPlan(Box<PlannedCorrespondenceMutationPlan>),
    PlannedCorrespondenceDecision(PlannedCorrespondenceDecision),
    PlannedCorrespondenceApplicationReceipt(PlannedCorrespondenceApplicationReceipt),
}

impl Serialize for PlannedCorrespondenceReviewLedgerRecord {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::PlannedCorrespondenceMutationPlan(value) => value.serialize(serializer),
            Self::PlannedCorrespondenceDecision(value) => value.serialize(serializer),
            Self::PlannedCorrespondenceApplicationReceipt(value) => value.serialize(serializer),
        }
    }
}

impl<'de> Deserialize<'de> for PlannedCorrespondenceReviewLedgerRecord {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;
        let value = serde_json::Value::deserialize(deserializer)?;
        match value.get("record_type").and_then(serde_json::Value::as_str) {
            Some("planned_correspondence_mutation_plan") => serde_json::from_value(value)
                .map(|value| Self::PlannedCorrespondenceMutationPlan(Box::new(value)))
                .map_err(D::Error::custom),
            Some("planned_correspondence_decision") => serde_json::from_value(value)
                .map(Self::PlannedCorrespondenceDecision)
                .map_err(D::Error::custom),
            Some("planned_correspondence_application_receipt") => serde_json::from_value(value)
                .map(Self::PlannedCorrespondenceApplicationReceipt)
                .map_err(D::Error::custom),
            Some(record_type) => Err(D::Error::custom(format!(
                "unsupported planned correspondence review record type {record_type:?}"
            ))),
            None => Err(D::Error::custom(
                "planned correspondence review record lacks record_type",
            )),
        }
    }
}

impl PlannedCorrespondenceRevision {
    /// Validates identity, contiguous revision metadata, and the exact record witness.
    ///
    /// # Errors
    ///
    /// Returns a stable validation message when the revision envelope,
    /// predecessor metadata, planned record, or content witness is invalid.
    pub fn validate(&self) -> Result<(), String> {
        if self.record_type != "planned_correspondence_revision"
            || self.schema_version != PLANNED_CORRESPONDENCE_SCHEMA_VERSION
            || self.revision == 0
            || self.planned_correspondence_id != self.record.planned_correspondence_id
        {
            return Err("invalid planned correspondence revision envelope".into());
        }
        if self.revision == 1
            && (self.previous_revision_id.is_some() || self.previous_content_witness.is_some())
        {
            return Err("first planned correspondence revision cannot have a predecessor".into());
        }
        if self.revision > 1
            && (self.previous_revision_id.is_none() || self.previous_content_witness.is_none())
        {
            return Err("later planned correspondence revisions require a predecessor".into());
        }
        self.record.validate()?;
        let expected = compute_planned_correspondence_witness(&self.record)?;
        if expected != self.content_witness {
            return Err("planned correspondence content witness does not match record".into());
        }
        Ok(())
    }
}

impl PlannedCorrespondence {
    /// Validates the strict MVP contract without consulting repository state.
    ///
    /// # Errors
    ///
    /// Returns a stable validation message for an unsupported schema, wrong
    /// record type, invalid path, or invalid advisory.
    #[allow(clippy::too_many_lines)]
    pub fn validate(&self) -> Result<(), String> {
        if self.schema_version != PLANNED_CORRESPONDENCE_SCHEMA_VERSION {
            return Err(format!(
                "unsupported planned correspondence schema {}",
                self.schema_version
            ));
        }
        if self.record_type != "planned_correspondence" {
            return Err("record_type must be planned_correspondence".into());
        }
        if self.planned_assertion_revision_id.is_some() != self.planned_assertion_witness.is_some()
        {
            return Err("planned assertion revision and witness must be supplied together".into());
        }
        validate_repo_relative_path(self.match_expectation.repo_relative_path.as_str())?;
        if let Some(selection) = &self.selection {
            let selector = &selection.selector;
            if selector.element_kinds.is_empty()
                && selector.semantic_locators.is_empty()
                && selector.path_patterns.is_empty()
                && selector.tags.is_empty()
            {
                return Err(
                    "planned correspondence selector must constrain at least one dimension".into(),
                );
            }
            if !selector.tags.is_empty() {
                return Err(
                    "planned correspondence selector tags are unsupported by v6 observations"
                        .into(),
                );
            }
            if !selector.element_kinds.is_empty()
                && !selector
                    .element_kinds
                    .iter()
                    .any(|kind| kind == &self.match_expectation.element_kind)
            {
                return Err(
                    "planned correspondence selector must include match.element_kind when kinds are constrained"
                        .into(),
                );
            }
            for (dimension, count) in [
                ("element_kinds", selector.element_kinds.len()),
                ("semantic_locators", selector.semantic_locators.len()),
                ("path_patterns", selector.path_patterns.len()),
                ("tags", selector.tags.len()),
            ] {
                if count > MAX_PLANNED_CORRESPONDENCE_SELECTOR_VALUES {
                    return Err(format!(
                        "planned correspondence selector.{dimension} exceeds {MAX_PLANNED_CORRESPONDENCE_SELECTOR_VALUES} values"
                    ));
                }
            }
            for pattern in &selector.path_patterns {
                validate_selector_path_pattern(pattern.as_str())?;
            }
            if self.transition.is_some() {
                return Err(
                    "planned correspondence selectors cannot be combined with transitions".into(),
                );
            }
        }
        if self
            .advisory
            .as_ref()
            .is_some_and(|value| value.trim().is_empty())
        {
            return Err("advisory must be nonblank when present".into());
        }
        if self
            .advisory
            .as_ref()
            .is_some_and(|value| value.len() > 16_384)
        {
            return Err("advisory exceeds 16384 bytes".into());
        }
        if let Some(transition) = &self.transition {
            if transition.additional_sources.len() > MAX_PLANNED_CORRESPONDENCE_ADDITIONAL_SOURCES {
                return Err(format!(
                    "transition.additional_sources exceeds {MAX_PLANNED_CORRESPONDENCE_ADDITIONAL_SOURCES} sources"
                ));
            }
            validate_repo_relative_path(transition.source.repo_relative_path.as_str())?;
            for source in &transition.additional_sources {
                validate_repo_relative_path(source.repo_relative_path.as_str())?;
            }
            if transition.expected_output_paths.is_empty() {
                return Err("transition.expected_output_paths must not be empty".into());
            }
            if transition.expected_output_paths.len() > MAX_PLANNED_CORRESPONDENCE_OUTPUT_PATHS {
                return Err(format!(
                    "transition.expected_output_paths exceeds {MAX_PLANNED_CORRESPONDENCE_OUTPUT_PATHS} paths"
                ));
            }
            if !transition
                .expected_output_paths
                .iter()
                .any(|path| path == &self.match_expectation.repo_relative_path)
            {
                return Err(
                    "transition.expected_output_paths must include match.repo_relative_path".into(),
                );
            }
            match transition.kind {
                PlannedCorrespondenceTransitionKind::Move => {
                    if !transition.additional_sources.is_empty() {
                        return Err("move transitions cannot declare additional sources".into());
                    }
                    if transition.expected_output_paths.len() != 1 {
                        return Err("move transitions require exactly one output path".into());
                    }
                }
                PlannedCorrespondenceTransitionKind::Split => {
                    if !transition.additional_sources.is_empty() {
                        return Err("split transitions cannot declare additional sources".into());
                    }
                    if transition.expected_output_paths.len() < 2 {
                        return Err("split transitions require at least two output paths".into());
                    }
                }
                PlannedCorrespondenceTransitionKind::Merge => {
                    if transition.additional_sources.is_empty() {
                        return Err("merge transitions require at least two source paths".into());
                    }
                    if transition.expected_output_paths.len() != 1 {
                        return Err("merge transitions require exactly one output path".into());
                    }
                }
            }
            for path in &transition.expected_output_paths {
                validate_repo_relative_path(path.as_str())?;
            }
            for (index, path) in transition.expected_output_paths.iter().enumerate() {
                if transition.expected_output_paths[index + 1..]
                    .iter()
                    .any(|candidate| candidate == path)
                {
                    return Err("transition.expected_output_paths must be unique".into());
                }
            }
            let mut source_paths = vec![&transition.source.repo_relative_path];
            source_paths.extend(
                transition
                    .additional_sources
                    .iter()
                    .map(|source| &source.repo_relative_path),
            );
            if source_paths
                .iter()
                .enumerate()
                .any(|(index, path)| source_paths[..index].contains(path))
            {
                return Err("transition source paths must be unique".into());
            }
            if transition
                .expected_output_paths
                .iter()
                .any(|path| source_paths.contains(&path))
            {
                return Err(
                    "transition.expected_output_paths must not include a source path".into(),
                );
            }
        }
        Ok(())
    }
}

/// Computes the exact witness of a prospective planned-correspondence input.
///
/// # Errors
///
/// Returns an error when canonical JSON serialization or witness construction fails.
pub fn compute_planned_correspondence_witness(
    planned: &PlannedCorrespondence,
) -> Result<ContentWitness, String> {
    let bytes = serde_json::to_vec(planned).map_err(|error| error.to_string())?;
    ContentWitness::new(format!("sha256:{:x}", Sha256::digest(bytes)))
        .map_err(|error| error.to_string())
}

fn validate_repo_relative_path(path: &str) -> Result<(), String> {
    if path.is_empty() || path.starts_with('/') || path.contains('\\') {
        return Err(
            "match.repo_relative_path must be a normalized repository-relative path".into(),
        );
    }
    if path
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err("match.repo_relative_path contains a non-normalized segment".into());
    }
    Ok(())
}

fn validate_selector_path_pattern(pattern: &str) -> Result<(), String> {
    if pattern.is_empty() || pattern.starts_with('/') || pattern.contains('\\') {
        return Err(
            "planned correspondence selector path patterns must be repository-relative".into(),
        );
    }
    if pattern
        .split('/')
        .any(|part| part.is_empty() || part == "." || part == "..")
    {
        return Err(
            "planned correspondence selector path patterns contain a non-normalized segment".into(),
        );
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    fn record(path: &str, advisory: Option<&str>) -> PlannedCorrespondence {
        PlannedCorrespondence {
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:test").unwrap(),
            planned_assertion_id: V6Identity::new("plan:test").unwrap(),
            lifecycle: None,
            planned_assertion_revision_id: None,
            planned_assertion_witness: None,
            applicability: serde_json::from_value(serde_json::json!({
                "project_id": "project:test"
            }))
            .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: V6Identity::new("source/file").unwrap(),
                repo_relative_path: V6Identity::new(path).unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            selection: None,
            transition: None,
            advisory: advisory.map(str::to_owned),
        }
    }

    #[test]
    fn exact_paths_and_advisory_are_strict() {
        assert!(
            record(
                "src/domain/accounts/service.py",
                Some("Move src/accounts.py.")
            )
            .validate()
            .is_ok()
        );
        for path in [
            "/src/service.py",
            "src\\service.py",
            "src/../service.py",
            "src//service.py",
        ] {
            assert!(record(path, None).validate().is_err(), "{path}");
        }
        assert!(record("src/service.py", Some("  ")).validate().is_err());
    }

    #[test]
    fn selectors_require_supported_dimensions_and_exclude_transitions() {
        let mut value = record("src/service.py", None);
        value.selection = Some(PlannedCorrespondenceSelection {
            selector: V6ElementSelector {
                element_kinds: vec![V6Identity::new("source/file").unwrap()],
                semantic_locators: Vec::new(),
                path_patterns: vec![V6Identity::new("src/*.py").unwrap()],
                tags: Vec::new(),
            },
            cardinality: MappingCardinality::OneOrMore,
        });
        assert!(value.validate().is_ok());

        value.selection.as_mut().unwrap().selector.tags =
            vec![V6Identity::new("role:service").unwrap()];
        assert!(value.validate().is_err());

        value.selection.as_mut().unwrap().selector.tags.clear();
        value.selection.as_mut().unwrap().selector.semantic_locators = (0
            ..=MAX_PLANNED_CORRESPONDENCE_SELECTOR_VALUES)
            .map(|index| V6Identity::new(format!("locator:{index}")).unwrap())
            .collect();
        let error = value.validate().unwrap_err();
        assert!(error.contains("selector.semantic_locators exceeds"));

        let mut transition = record("new/service.py", None);
        transition.selection = Some(PlannedCorrespondenceSelection {
            selector: V6ElementSelector {
                element_kinds: vec![V6Identity::new("source/file").unwrap()],
                semantic_locators: Vec::new(),
                path_patterns: vec![V6Identity::new("new/*.py").unwrap()],
                tags: Vec::new(),
            },
            cardinality: MappingCardinality::One,
        });
        transition.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Move,
            group_id: V6Identity::new("transition:service").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("source/file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            additional_sources: Vec::new(),
            expected_output_paths: vec![V6Identity::new("new/service.py").unwrap()],
            legacy_source_policy: None,
            identity_policy: None,
        });
        assert!(transition.validate().is_err());
    }

    #[test]
    fn transitions_require_structured_outputs() {
        let mut value = record("new/api.py", None);
        value.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Split,
            group_id: V6Identity::new("transition:service").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/service.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            additional_sources: Vec::new(),
            expected_output_paths: vec![
                V6Identity::new("new/core.py").unwrap(),
                V6Identity::new("new/api.py").unwrap(),
            ],
            legacy_source_policy: None,
            identity_policy: None,
        });
        assert!(value.validate().is_ok());

        value.transition.as_mut().unwrap().additional_sources = (0
            ..=MAX_PLANNED_CORRESPONDENCE_ADDITIONAL_SOURCES)
            .map(|index| PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new(format!("legacy/extra-{index}.py")).unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            })
            .collect();
        let error = value.validate().unwrap_err();
        assert!(error.contains("transition.additional_sources exceeds"));

        value
            .transition
            .as_mut()
            .unwrap()
            .expected_output_paths
            .pop();
        assert!(value.validate().is_err());
    }

    #[test]
    fn merge_transitions_require_multiple_sources_and_one_output() {
        let mut value = record("new/service.py", None);
        value.transition = Some(PlannedCorrespondenceTransition {
            kind: PlannedCorrespondenceTransitionKind::Merge,
            group_id: V6Identity::new("transition:merge").unwrap(),
            source: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/api.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            },
            additional_sources: vec![PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("legacy/db.py").unwrap(),
                language: Some(V6Identity::new("python").unwrap()),
            }],
            expected_output_paths: vec![V6Identity::new("new/service.py").unwrap()],
            legacy_source_policy: Some(PlannedCorrespondenceLegacySourcePolicy::MustDisappear),
            identity_policy: Some(PlannedCorrespondenceIdentityPolicy::Preserve),
        });
        assert!(value.validate().is_ok());

        value
            .transition
            .as_mut()
            .unwrap()
            .expected_output_paths
            .push(V6Identity::new("new/extra.py").unwrap());
        assert!(value.validate().is_err());
    }

    fn batch_resolution(id: &str) -> PlannedCorrespondenceResolution {
        let planned_id = V6Identity::new(format!("planned-correspondence:{id}")).unwrap();
        let revision_id =
            V6Identity::new(format!("planned-correspondence-revision:{id}:1")).unwrap();
        let witness = ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap();
        PlannedCorrespondenceResolution {
            planned_correspondence_revision_id: revision_id,
            planned_correspondence_witness: witness.clone(),
            resolved: ResolvedCorrespondence {
                schema_version: RESOLVED_CORRESPONDENCE_SCHEMA_VERSION.into(),
                record_type: "resolved_correspondence".into(),
                planned_correspondence_id: planned_id,
                planned_assertion_id: V6Identity::new(format!("plan:{id}")).unwrap(),
                planned_assertion_revision_id: None,
                planned_assertion_witness: None,
                planned_correspondence_witness: witness,
                selection: None,
                state: ResolvedCorrespondenceState::Satisfied,
                reason: V6Identity::new("exact_match").unwrap(),
                candidates: Vec::new(),
                candidates_truncated: false,
                related_candidates: Vec::new(),
                transition: None,
                snapshot: None,
                advisory: None,
            },
            conflicts: Vec::new(),
        }
    }

    #[test]
    fn batch_pages_are_sorted_and_non_overlapping() {
        let snapshot: SnapshotWitness = serde_json::from_value(serde_json::json!({
            "snapshot_id": "snapshot:test",
            "content_witness": format!("sha256:{}", "b".repeat(64)),
            "observed_at": "content-addressed",
            "provider_id": "elements.test"
        }))
        .unwrap();
        let first = PlannedCorrespondenceBatchResolution::from_resolutions_page(
            serde_json::from_value(serde_json::json!("project:test")).unwrap(),
            snapshot.clone(),
            vec![batch_resolution("b"), batch_resolution("a")],
            1,
            0,
            Some("next-page".into()),
        )
        .unwrap();
        assert_eq!(first.total, 2);
        assert_eq!(first.returned, 1);
        assert!(first.has_more);
        assert_eq!(first.continuation.as_deref(), Some("next-page"));
        assert_eq!(
            first.resolutions[0]
                .resolved
                .planned_correspondence_id
                .as_str(),
            "planned-correspondence:a"
        );

        let second = PlannedCorrespondenceBatchResolution::from_resolutions_page(
            serde_json::from_value(serde_json::json!("project:test")).unwrap(),
            snapshot,
            vec![batch_resolution("b"), batch_resolution("a")],
            1,
            1,
            None,
        )
        .unwrap();
        assert!(!second.has_more);
        assert_eq!(second.continuation, None);
        assert_eq!(
            second.resolutions[0]
                .resolved
                .planned_correspondence_id
                .as_str(),
            "planned-correspondence:b"
        );
    }
}
