//! Deterministic, recoverable migration of legacy architecture intent to v4.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs::{self, OpenOptions},
    io::Write,
    path::Path,
    sync::atomic::{AtomicU64, Ordering},
};

use elements_core::{ArchitectureModel, IntentContext, reconcile, resolve_planned_elements};
use elements_schema::{
    CHANGE_RESOLUTION_CONTRACT, INTENT_SCHEMA_VERSION, IntentLifecycle, IntentMigrationWitness,
    IntentRecord, MappingRequirement, PlannedSpecificity, ProjectId, RealizationExpectation,
    SYSTEM_SPEC_VERSION, V4_INTENT_SCHEMA_VERSION, V4_SYSTEM_SPEC_VERSION, validate_intent_records,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{DatasetContext, ErrorKind, MachineError, change_provider};

pub const DEFAULT_RETAINED_INTENT: &str = ".elements/elements.intent.v1.jsonl";
pub const DEFAULT_MIGRATION_REPORT: &str = ".elements/elements.intent.migration.json";

static TEMP_SEQUENCE: AtomicU64 = AtomicU64::new(0);

#[derive(Clone, Debug)]
pub struct MigrationPaths<'a> {
    pub source: &'a Path,
    pub target: &'a Path,
    pub retained_source: &'a Path,
    pub report: &'a Path,
    pub project_metadata: &'a Path,
    pub change_ledger: &'a Path,
    pub scaffold: &'a Path,
    pub repository_root: &'a Path,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationArtifact {
    pub file_name: String,
    pub schema_versions: Vec<String>,
    pub record_count: usize,
    pub content_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationInventoryEntry {
    pub sequence: usize,
    pub id: String,
    pub record_type: String,
    pub source_record_digest: String,
    pub target_record_digest: String,
    pub disposition: String,
    pub transformations: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AssessmentParity {
    pub equivalent: bool,
    pub source_digest: String,
    pub target_digest: String,
    pub evaluated_identity_count: usize,
    pub finding_count: usize,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct MigrationPrerequisites {
    pub system_spec_version: String,
    pub project_metadata_valid: bool,
    pub change_ledger_valid: bool,
    pub exact_change_contract: String,
    pub authority_boundary: String,
    pub scaffold_file: String,
    pub scaffold_content_digest: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct RecoveryPlan {
    pub retained_source_file: String,
    pub retained_source_digest: String,
    pub rollback_supported: bool,
    pub rollback_instruction: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentMigrationReport {
    pub schema_version: String,
    pub project_id: ProjectId,
    pub prerequisites: MigrationPrerequisites,
    pub source: MigrationArtifact,
    pub target: MigrationArtifact,
    pub inventory: Vec<MigrationInventoryEntry>,
    pub semantic_field_parity: bool,
    pub assessment_parity: AssessmentParity,
    pub recovery: RecoveryPlan,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MigrationResponse {
    pub dry_run: bool,
    pub changed: bool,
    pub report: IntentMigrationReport,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct MigrationCheckResponse {
    pub valid: bool,
    pub report_digest: String,
    pub source_record_count: usize,
    pub cutover_target_record_count: usize,
    pub target_record_count: usize,
    pub unchanged_migrated_record_count: usize,
    pub updated_native_record_count: usize,
    pub appended_native_record_count: usize,
    pub appended_compatibility_record_count: usize,
    pub current_target_digest: String,
}

/// Closed Specification 5.0 migration-audit dispositions.
///
/// Every legacy planned Element appears in exactly one category. The audit is
/// advisory: no category authorizes rewriting the source record or inventing a
/// composed-plan decomposition.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum V5MigrationAuditCategory {
    ConcreteOneToOneCandidate,
    MissingCandidate,
    MultiMatchNeedingDecomposition,
    OverlapNeedingResolution,
    UnmappedConceptualRecord,
    ExplicitLifecycleDecisionNeeded,
    ComposedCompatible,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V5MigrationAuditItem {
    pub plan_id: String,
    pub source_schema_version: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub project_id: Option<ProjectId>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub migration: Option<IntentMigrationWitness>,
    pub name: String,
    pub lifecycle: IntentLifecycle,
    pub specificity: PlannedSpecificity,
    pub category: V5MigrationAuditCategory,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub required_mapping_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub observed_ids: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub overlap_plan_ids: Vec<String>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V5MigrationAuditCounts {
    pub concrete_one_to_one_candidate: usize,
    pub missing_candidate: usize,
    pub multi_match_needing_decomposition: usize,
    pub overlap_needing_resolution: usize,
    pub unmapped_conceptual_record: usize,
    pub explicit_lifecycle_decision_needed: usize,
    pub composed_compatible: usize,
}

impl V5MigrationAuditCounts {
    fn record(&mut self, category: V5MigrationAuditCategory) {
        match category {
            V5MigrationAuditCategory::ConcreteOneToOneCandidate => {
                self.concrete_one_to_one_candidate += 1;
            }
            V5MigrationAuditCategory::MissingCandidate => self.missing_candidate += 1,
            V5MigrationAuditCategory::MultiMatchNeedingDecomposition => {
                self.multi_match_needing_decomposition += 1;
            }
            V5MigrationAuditCategory::OverlapNeedingResolution => {
                self.overlap_needing_resolution += 1;
            }
            V5MigrationAuditCategory::UnmappedConceptualRecord => {
                self.unmapped_conceptual_record += 1;
            }
            V5MigrationAuditCategory::ExplicitLifecycleDecisionNeeded => {
                self.explicit_lifecycle_decision_needed += 1;
            }
            V5MigrationAuditCategory::ComposedCompatible => self.composed_compatible += 1,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct V5MigrationAudit {
    pub schema_version: String,
    pub system_spec_version: String,
    pub read_only: bool,
    pub source_schema_versions: Vec<String>,
    pub planned_record_count: usize,
    pub counts: V5MigrationAuditCounts,
    pub items: Vec<V5MigrationAuditItem>,
}

struct PreparedMigration {
    source_bytes: Vec<u8>,
    target_bytes: Vec<u8>,
    report_bytes: Vec<u8>,
    report: IntentMigrationReport,
}

struct PreparedRecords {
    source_bytes: Vec<u8>,
    source_lines: Vec<Vec<u8>>,
    source_records: Vec<IntentRecord>,
    target_records: Vec<IntentRecord>,
    target_lines: Vec<Vec<u8>>,
    target_bytes: Vec<u8>,
}

/// Classifies legacy planned architecture for a reviewed Specification 5.0
/// migration without changing records or inventing decompositions.
///
/// Applicability records are intentionally ignored for this inventory: every
/// retained legacy planned Element must receive one migration disposition, not
/// only the plans active in one runtime context. Layer selectors still resolve
/// through the same deterministic Elements reconciliation implementation.
///
/// # Errors
///
/// Returns a typed invalid-input error when the stream is invalid or contains
/// no legacy planned records. Native Specification 5.0 revisions are validated
/// with the rest of the stream, but are not migration-audit inputs.
pub fn audit_v5(
    model: &ArchitectureModel,
    records: &[IntentRecord],
) -> Result<V5MigrationAudit, MachineError> {
    validate_records(records, "v5 migration audit source")?;
    let plans = records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedElement(plan) if !plan.is_v5() => Some(plan),
            _ => None,
        })
        .collect::<Vec<_>>();
    if plans.is_empty() {
        return Err(invalid(
            "v5 migration audit requires at least one legacy planned element",
        ));
    }

    // Resolve all legacy plans in one context-free inventory. Clones are used
    // solely to make proposed/deferred/terminal records visible to the
    // accepted-plan resolver; the caller's retained source remains untouched.
    let resolution_records = v5_audit_resolution_records(records);
    let resolutions =
        resolve_planned_elements(model, &resolution_records, &IntentContext::default());

    let mut items = plans
        .iter()
        .map(|plan| v5_audit_item(plan, resolutions.get(&plan.common.id)))
        .collect::<Vec<_>>();
    items.sort_by(|left, right| left.plan_id.cmp(&right.plan_id));
    mark_v5_audit_overlaps(&mut items);

    let mut counts = V5MigrationAuditCounts::default();
    for item in &items {
        counts.record(item.category);
    }
    let source_schema_versions = items
        .iter()
        .map(|item| item.source_schema_version.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect();
    Ok(V5MigrationAudit {
        schema_version: "elements.intent-migration-audit/2.0".into(),
        system_spec_version: SYSTEM_SPEC_VERSION.into(),
        read_only: true,
        source_schema_versions,
        planned_record_count: items.len(),
        counts,
        items,
    })
}

fn v5_audit_resolution_records(records: &[IntentRecord]) -> Vec<IntentRecord> {
    records
        .iter()
        .filter_map(|record| match record {
            IntentRecord::PlannedElement(plan) if !plan.is_v5() => {
                let mut auditable = plan.clone();
                auditable.lifecycle = IntentLifecycle::Accepted;
                Some(IntentRecord::PlannedElement(auditable))
            }
            IntentRecord::Applicability(_) | IntentRecord::PlannedElement(_) => None,
            _ => Some(record.clone()),
        })
        .collect()
}

fn v5_audit_item(
    plan: &elements_schema::PlannedElement,
    resolution: Option<&elements_core::PlannedResolution>,
) -> V5MigrationAuditItem {
    let required_mapping_ids = plan
        .mappings
        .iter()
        .filter(|mapping| mapping.requirement == MappingRequirement::Required)
        .map(|mapping| mapping.id.clone())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    let observed_ids = resolution
        .into_iter()
        .flat_map(|resolution| &resolution.mappings)
        .filter(|mapping| mapping.requirement == MappingRequirement::Required)
        .flat_map(|mapping| mapping.observed_ids.iter().cloned())
        .collect::<BTreeSet<_>>()
        .into_iter()
        .collect::<Vec<_>>();
    V5MigrationAuditItem {
        plan_id: plan.common.id.clone(),
        source_schema_version: plan.common.schema_version.clone(),
        project_id: plan.common.project_id.clone(),
        migration: plan.common.migration.clone(),
        name: plan.name.clone(),
        lifecycle: plan.lifecycle,
        specificity: plan.specificity,
        category: initial_v5_audit_category(plan, observed_ids.len()),
        required_mapping_ids,
        observed_ids,
        overlap_plan_ids: Vec::new(),
    }
}

fn mark_v5_audit_overlaps(items: &mut [V5MigrationAuditItem]) {
    let mut claimants = BTreeMap::<String, Vec<usize>>::new();
    for (index, item) in items.iter().enumerate() {
        if item.category == V5MigrationAuditCategory::ConcreteOneToOneCandidate {
            claimants
                .entry(item.observed_ids[0].clone())
                .or_default()
                .push(index);
        }
    }
    for claimant_indexes in claimants.values().filter(|indexes| indexes.len() > 1) {
        let plan_ids = claimant_indexes
            .iter()
            .map(|index| items[*index].plan_id.clone())
            .collect::<Vec<_>>();
        for index in claimant_indexes {
            items[*index].category = V5MigrationAuditCategory::OverlapNeedingResolution;
            items[*index].overlap_plan_ids = plan_ids
                .iter()
                .filter(|plan_id| *plan_id != &items[*index].plan_id)
                .cloned()
                .collect();
        }
    }
}

fn initial_v5_audit_category(
    plan: &elements_schema::PlannedElement,
    observed_count: usize,
) -> V5MigrationAuditCategory {
    if matches!(
        plan.lifecycle,
        IntentLifecycle::Withdrawn | IntentLifecycle::NotApplicable | IntentLifecycle::Superseded
    ) || plan.realization == RealizationExpectation::NotApplicable
    {
        return V5MigrationAuditCategory::ExplicitLifecycleDecisionNeeded;
    }
    if plan.realization == RealizationExpectation::Composed {
        return V5MigrationAuditCategory::ComposedCompatible;
    }
    match observed_count {
        0 if plan.realization == RealizationExpectation::Unspecified
            && matches!(
                plan.specificity,
                PlannedSpecificity::Conceptual | PlannedSpecificity::Capability
            ) =>
        {
            V5MigrationAuditCategory::UnmappedConceptualRecord
        }
        0 => V5MigrationAuditCategory::MissingCandidate,
        1 => V5MigrationAuditCategory::ConcreteOneToOneCandidate,
        _ => V5MigrationAuditCategory::MultiMatchNeedingDecomposition,
    }
}

/// Migrates a validated legacy stream while retaining exact recovery bytes.
///
/// The mutation is explicit and local. All parsing, v4 provider checks,
/// semantic comparisons, and serialization finish before the first write.
///
/// # Errors
///
/// Returns a typed failure without touching the target when any prerequisite,
/// inventory, validation, or parity check fails.
pub fn migrate(
    paths: &MigrationPaths<'_>,
    dry_run: bool,
) -> Result<MigrationResponse, MachineError> {
    let prepared = prepare(paths)?;
    let changed = fs::read(paths.target).map_or(true, |bytes| bytes != prepared.target_bytes)
        || fs::read(paths.report).map_or(true, |bytes| bytes != prepared.report_bytes)
        || fs::read(paths.retained_source).map_or(true, |bytes| bytes != prepared.source_bytes);
    if !dry_run && changed {
        retain_source(paths.retained_source, &prepared.source_bytes)?;
        write_atomic(paths.target, &prepared.target_bytes)?;
        write_atomic(paths.report, &prepared.report_bytes)?;
    }
    Ok(MigrationResponse {
        dry_run,
        changed,
        report: prepared.report,
    })
}

/// Verifies the immutable cutover audit and the evolved canonical stream.
///
/// # Errors
///
/// Returns a typed failure when the retained source or report no longer proves
/// the deterministic cutover, or when a current record still claiming a
/// migration witness differs from its frozen cutover representation. Native v4
/// updates and additions are validated separately and do not rewrite history.
pub fn check(paths: &MigrationPaths<'_>) -> Result<MigrationCheckResponse, MachineError> {
    change_provider::capabilities(paths.project_metadata, paths.change_ledger)?;
    let metadata = change_provider::load_project_metadata(paths.project_metadata)?;
    let records = prepare_records(paths.source, metadata.project_id())?;
    require_exact(
        paths.retained_source,
        &records.source_bytes,
        "retained source",
    )?;
    let report_bytes = fs::read(paths.report).map_err(|error| read_error(paths.report, &error))?;
    let report = serde_json::from_slice::<IntentMigrationReport>(&report_bytes)
        .map_err(|error| invalid(format!("invalid intent migration report: {error}")))?;
    validate_report(paths, metadata.project_id(), &records, &report)?;
    let current_bytes = fs::read(paths.target).map_err(|error| read_error(paths.target, &error))?;
    let current_records = parse_current_records(&current_bytes)?;
    let evolution = validate_evolved_target(
        &records.target_records,
        &current_records,
        metadata.project_id(),
    )?;
    Ok(MigrationCheckResponse {
        valid: true,
        report_digest: digest(&report_bytes),
        source_record_count: report.source.record_count,
        cutover_target_record_count: report.target.record_count,
        target_record_count: current_records.len(),
        unchanged_migrated_record_count: evolution.unchanged_migrated,
        updated_native_record_count: evolution.updated_native,
        appended_native_record_count: evolution.appended_native,
        appended_compatibility_record_count: evolution.appended_compatibility,
        current_target_digest: digest(&current_bytes),
    })
}

struct EvolutionCounts {
    unchanged_migrated: usize,
    updated_native: usize,
    appended_native: usize,
    appended_compatibility: usize,
}

fn validate_report(
    paths: &MigrationPaths<'_>,
    project_id: &ProjectId,
    records: &PreparedRecords,
    report: &IntentMigrationReport,
) -> Result<(), MachineError> {
    if !report.assessment_parity.equivalent
        || report.assessment_parity.source_digest != report.assessment_parity.target_digest
        || !valid_digest(&report.assessment_parity.source_digest)
    {
        return Err(stale(
            "migration report assessment parity is not self-consistent",
        ));
    }
    if !valid_digest(&report.prerequisites.scaffold_content_digest) {
        return Err(stale("migration report scaffold digest is invalid"));
    }
    let expected = build_report(
        paths,
        project_id.clone(),
        records,
        report.assessment_parity.clone(),
        report.prerequisites.scaffold_content_digest.clone(),
    );
    if report != &expected {
        return Err(stale(format!(
            "migration report {} does not match the deterministic cutover audit",
            paths.report.display()
        )));
    }
    Ok(())
}

fn parse_current_records(bytes: &[u8]) -> Result<Vec<IntentRecord>, MachineError> {
    let records = record_lines(bytes)?
        .into_iter()
        .map(|line| {
            serde_json::from_slice::<IntentRecord>(&line)
                .map_err(|error| invalid(format!("invalid current intent record: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_records(&records, "current")?;
    Ok(records)
}

fn validate_evolved_target(
    cutover: &[IntentRecord],
    current: &[IntentRecord],
    project_id: &ProjectId,
) -> Result<EvolutionCounts, MachineError> {
    let cutover_by_id = cutover
        .iter()
        .map(|record| (record.common().id.as_str(), record))
        .collect::<std::collections::BTreeMap<_, _>>();
    let current_by_id = current
        .iter()
        .map(|record| (record.common().id.as_str(), record))
        .collect::<std::collections::BTreeMap<_, _>>();
    let mut current_v5_by_stable_id = BTreeMap::<&str, Vec<&IntentRecord>>::new();
    for record in current {
        if let IntentRecord::PlannedElement(plan) = record
            && plan.is_v5()
        {
            current_v5_by_stable_id
                .entry(plan.stable_id())
                .or_default()
                .push(record);
        }
    }
    let mut counts = EvolutionCounts {
        unchanged_migrated: 0,
        updated_native: 0,
        appended_native: 0,
        appended_compatibility: 0,
    };
    for (id, expected) in &cutover_by_id {
        if let Some(actual) = current_by_id.get(id) {
            if actual.common().migration.is_some() {
                if *actual != *expected {
                    return Err(stale(format!(
                        "migrated intent record {id:?} differs from its cutover witness"
                    )));
                }
                counts.unchanged_migrated += 1;
            } else {
                validate_native_project(actual, project_id)?;
                counts.updated_native += 1;
            }
        } else if let Some(revisions) = current_v5_by_stable_id.get(id) {
            validate_v5_cutover_replacement(expected, revisions, project_id)?;
            counts.updated_native += 1;
        } else {
            return Err(stale(format!(
                "current intent is missing cutover record {id:?}"
            )));
        }
    }
    for (id, record) in current_by_id {
        if cutover_by_id.contains_key(id) {
            continue;
        }
        if let IntentRecord::PlannedElement(plan) = record
            && plan.is_v5()
        {
            if cutover_by_id.contains_key(plan.stable_id()) {
                continue;
            }
            validate_current_project(record, project_id)?;
            counts.appended_compatibility += 1;
            continue;
        }
        if record.common().migration.is_some() {
            return Err(stale(format!(
                "post-cutover intent record {id:?} fabricates a migration witness"
            )));
        }
        if record.common().schema_version == V4_INTENT_SCHEMA_VERSION {
            validate_native_project(record, project_id)?;
            counts.appended_native += 1;
        } else {
            counts.appended_compatibility += 1;
        }
    }
    Ok(counts)
}

fn validate_v5_cutover_replacement(
    expected: &IntentRecord,
    revisions: &[&IntentRecord],
    project_id: &ProjectId,
) -> Result<(), MachineError> {
    let IntentRecord::PlannedElement(expected_plan) = expected else {
        return Err(stale(format!(
            "non-element cutover record {:?} cannot be replaced by v5 planned revisions",
            expected.common().id
        )));
    };
    let Some(IntentRecord::PlannedElement(first)) = revisions.first().copied() else {
        return Err(stale(format!(
            "v5 replacement history for {:?} is empty",
            expected_plan.stable_id()
        )));
    };
    for revision in revisions {
        validate_current_project(revision, project_id)?;
    }

    let mut expected_bytes = serde_json::to_vec(expected).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!(
                "serialize cutover record {:?} for v5 witness verification: {error}",
                expected.common().id
            ),
            false,
        )
    })?;
    expected_bytes.push(b'\n');
    let expected_digest = digest(&expected_bytes);
    let expected_sequence = expected
        .common()
        .migration
        .as_ref()
        .map(|migration| migration.source_sequence);
    let Some(witness) = first.common.migration.as_ref() else {
        return Err(stale(format!(
            "first v5 revision for cutover identity {:?} lacks a migration witness",
            expected_plan.stable_id()
        )));
    };
    if witness.system_spec_version != SYSTEM_SPEC_VERSION
        || witness.source_schema_version != V4_INTENT_SCHEMA_VERSION
        || witness.source_record_digest != expected_digest
        || Some(witness.source_sequence) != expected_sequence
        || first.content_witness != expected_digest
    {
        return Err(stale(format!(
            "first v5 revision for cutover identity {:?} does not witness its exact v4 representation",
            expected_plan.stable_id()
        )));
    }
    Ok(())
}

fn validate_current_project(
    record: &IntentRecord,
    project_id: &ProjectId,
) -> Result<(), MachineError> {
    if record.common().project_id.as_ref() != Some(project_id) {
        return Err(stale(format!(
            "current intent record {:?} must belong to project {:?}",
            record.common().id,
            project_id.as_str()
        )));
    }
    Ok(())
}

fn validate_native_project(
    record: &IntentRecord,
    project_id: &ProjectId,
) -> Result<(), MachineError> {
    if record.common().schema_version != V4_INTENT_SCHEMA_VERSION
        || record.common().project_id.as_ref() != Some(project_id)
    {
        return Err(stale(format!(
            "updated cutover record {:?} must be native v4 intent for project {:?}",
            record.common().id,
            project_id.as_str()
        )));
    }
    Ok(())
}

fn prepare(paths: &MigrationPaths<'_>) -> Result<PreparedMigration, MachineError> {
    change_provider::capabilities(paths.project_metadata, paths.change_ledger)?;
    let metadata = change_provider::load_project_metadata(paths.project_metadata)?;
    let records = prepare_records(paths.source, metadata.project_id())?;
    let scaffold_bytes =
        fs::read(paths.scaffold).map_err(|error| read_error(paths.scaffold, &error))?;
    let assessment_parity = assess_parity(paths, &records.source_records, &records.target_records)?;
    let report = build_report(
        paths,
        metadata.project_id().clone(),
        &records,
        assessment_parity,
        digest(&scaffold_bytes),
    );
    let mut report_bytes = serde_json::to_vec_pretty(&report).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize intent migration report: {error}"),
            false,
        )
    })?;
    report_bytes.push(b'\n');
    Ok(PreparedMigration {
        source_bytes: records.source_bytes,
        target_bytes: records.target_bytes,
        report_bytes,
        report,
    })
}

fn prepare_records(
    source_path: &Path,
    project_id: &ProjectId,
) -> Result<PreparedRecords, MachineError> {
    let source_bytes = crate::bounded_input::read_file(
        source_path,
        crate::operation_registry::MAX_OPERATION_INPUT_BYTES,
    )
    .map_err(|error| {
        if error.details.contains_key("path") {
            error
        } else {
            error.with_detail("path", source_path.display().to_string())
        }
    })?;
    let source_lines = record_lines(&source_bytes)?;
    let source_records = source_lines
        .iter()
        .map(|line| {
            serde_json::from_slice::<IntentRecord>(line)
                .map_err(|error| invalid(format!("invalid legacy intent record: {error}")))
        })
        .collect::<Result<Vec<_>, _>>()?;
    validate_records(&source_records, "legacy")?;
    if source_records.is_empty() {
        return Err(invalid("legacy intent stream must not be empty"));
    }
    if source_records
        .iter()
        .any(|record| record.common().schema_version != INTENT_SCHEMA_VERSION)
    {
        return Err(invalid(format!(
            "legacy migration requires every record to use schema {INTENT_SCHEMA_VERSION:?}"
        )));
    }

    let mut target_records = Vec::with_capacity(source_records.len());
    for (index, (source, line)) in source_records.iter().zip(&source_lines).enumerate() {
        let mut target = source.clone();
        let common = target.common_mut();
        V4_INTENT_SCHEMA_VERSION.clone_into(&mut common.schema_version);
        common.project_id = Some(project_id.clone());
        common.migration = Some(IntentMigrationWitness {
            system_spec_version: V4_SYSTEM_SPEC_VERSION.to_owned(),
            source_schema_version: source.common().schema_version.clone(),
            source_sequence: index + 1,
            source_record_digest: digest(line),
        });
        target_records.push(target);
    }
    validate_records(&target_records, "migrated")?;
    let semantic_field_parity = source_records
        .iter()
        .zip(&target_records)
        .all(|(source, target)| semantically_equal(source, target));
    if !semantic_field_parity {
        return Err(invalid(
            "migrated intent changed architecture semantic fields",
        ));
    }

    let target_lines = target_records
        .iter()
        .map(|record| {
            serde_json::to_vec(record).map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("serialize migrated intent: {error}"),
                    false,
                )
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let target_bytes = encode_lines(&target_lines);
    Ok(PreparedRecords {
        source_bytes,
        source_lines,
        source_records,
        target_records,
        target_lines,
        target_bytes,
    })
}

fn assess_parity(
    paths: &MigrationPaths<'_>,
    source_records: &[IntentRecord],
    target_records: &[IntentRecord],
) -> Result<AssessmentParity, MachineError> {
    let context = DatasetContext::load(Some(paths.scaffold), paths.repository_root)?;
    let source_assessment = reconcile(
        &context.model,
        source_records,
        &IntentContext::default(),
        None,
    );
    let target_assessment = reconcile(
        &context.model,
        target_records,
        &IntentContext::default(),
        None,
    );
    if source_assessment != target_assessment {
        return Err(invalid(
            "migrated intent changed reconciliation or policy assessment",
        ));
    }
    let assessment_bytes = serde_json::to_vec(&source_assessment).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize migration assessment: {error}"),
            false,
        )
    })?;
    let assessment_digest = digest(&assessment_bytes);
    Ok(AssessmentParity {
        equivalent: true,
        source_digest: assessment_digest.clone(),
        target_digest: assessment_digest,
        evaluated_identity_count: source_assessment.evaluated_intent_ids.len(),
        finding_count: source_assessment.findings.len(),
    })
}

fn build_report(
    paths: &MigrationPaths<'_>,
    project_id: ProjectId,
    records: &PreparedRecords,
    assessment_parity: AssessmentParity,
    scaffold_content_digest: String,
) -> IntentMigrationReport {
    let inventory = records
        .source_records
        .iter()
        .zip(&records.source_lines)
        .zip(&records.target_lines)
        .enumerate()
        .map(
            |(index, ((source, source_line), target_line))| MigrationInventoryEntry {
                sequence: index + 1,
                id: source.common().id.clone(),
                record_type: record_type_name(source),
                source_record_digest: digest(source_line),
                target_record_digest: digest(target_line),
                disposition: "transformed".into(),
                transformations: vec![
                    "namespaced_schema_version".into(),
                    "stable_project_identity".into(),
                    "exact_source_witness".into(),
                ],
            },
        )
        .collect::<Vec<_>>();
    let source_versions = records
        .source_records
        .iter()
        .map(|record| record.common().schema_version.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    let target_versions = records
        .target_records
        .iter()
        .map(|record| record.common().schema_version.clone())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    IntentMigrationReport {
        schema_version: "elements.intent-migration-report/1.0".into(),
        project_id,
        prerequisites: MigrationPrerequisites {
            system_spec_version: V4_SYSTEM_SPEC_VERSION.into(),
            project_metadata_valid: true,
            change_ledger_valid: true,
            exact_change_contract: CHANGE_RESOLUTION_CONTRACT.into(),
            authority_boundary: "architecture_local".into(),
            scaffold_file: file_name(paths.scaffold),
            scaffold_content_digest,
        },
        source: MigrationArtifact {
            file_name: file_name(paths.retained_source),
            schema_versions: source_versions,
            record_count: records.source_records.len(),
            content_digest: digest(&records.source_bytes),
        },
        target: MigrationArtifact {
            file_name: file_name(paths.target),
            schema_versions: target_versions,
            record_count: records.target_records.len(),
            content_digest: digest(&records.target_bytes),
        },
        inventory,
        semantic_field_parity: true,
        assessment_parity,
        recovery: RecoveryPlan {
            retained_source_file: file_name(paths.retained_source),
            retained_source_digest: digest(&records.source_bytes),
            rollback_supported: true,
            rollback_instruction: format!(
                "restore {} as {} after validating the retained stream",
                file_name(paths.retained_source),
                file_name(paths.target)
            ),
        },
    }
}

fn semantically_equal(source: &IntentRecord, target: &IntentRecord) -> bool {
    let mut normalized = target.clone();
    let common = normalized.common_mut();
    common
        .schema_version
        .clone_from(&source.common().schema_version);
    common.project_id.clone_from(&source.common().project_id);
    common.migration.clone_from(&source.common().migration);
    &normalized == source
}

fn validate_records(records: &[IntentRecord], label: &str) -> Result<(), MachineError> {
    let validation = validate_intent_records(records);
    if validation.has_errors() {
        return Err(invalid(format!(
            "invalid {label} intent: {}",
            validation
                .issues
                .iter()
                .map(ToString::to_string)
                .collect::<Vec<_>>()
                .join("; ")
        )));
    }
    Ok(())
}

fn record_lines(bytes: &[u8]) -> Result<Vec<Vec<u8>>, MachineError> {
    let mut lines = Vec::new();
    for line in bytes.split(|byte| *byte == b'\n') {
        let trimmed = trim_ascii(line);
        if trimmed.is_empty() || trimmed.starts_with(b"#") || trimmed.starts_with(b"//") {
            continue;
        }
        std::str::from_utf8(trimmed)
            .map_err(|error| invalid(format!("legacy intent is not valid UTF-8: {error}")))?;
        lines.push(line.to_vec());
    }
    Ok(lines)
}

fn trim_ascii(mut bytes: &[u8]) -> &[u8] {
    while bytes.first().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[1..];
    }
    while bytes.last().is_some_and(u8::is_ascii_whitespace) {
        bytes = &bytes[..bytes.len() - 1];
    }
    bytes
}

fn encode_lines(lines: &[Vec<u8>]) -> Vec<u8> {
    let mut bytes = Vec::new();
    for line in lines {
        bytes.extend_from_slice(line);
        bytes.push(b'\n');
    }
    bytes
}

fn retain_source(path: &Path, expected: &[u8]) -> Result<(), MachineError> {
    match fs::read(path) {
        Ok(bytes) if bytes == expected => Ok(()),
        Ok(_) => Err(MachineError::new(
            ErrorKind::Conflict,
            format!(
                "retained intent source {} already exists with different bytes",
                path.display()
            ),
            false,
        )),
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => write_atomic(path, expected),
        Err(error) => Err(read_error(path, &error)),
    }
}

fn require_exact(path: &Path, expected: &[u8], label: &str) -> Result<(), MachineError> {
    let actual = fs::read(path).map_err(|error| read_error(path, &error))?;
    if actual != expected {
        return Err(MachineError::new(
            ErrorKind::StaleState,
            format!(
                "{label} {} does not match deterministic migration",
                path.display()
            ),
            false,
        ));
    }
    Ok(())
}

fn write_atomic(path: &Path, bytes: &[u8]) -> Result<(), MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| write_error(path, &error))?;
    let name = path
        .file_name()
        .and_then(|value| value.to_str())
        .unwrap_or("intent-migration");
    let sequence = TEMP_SEQUENCE.fetch_add(1, Ordering::Relaxed);
    let temporary = parent.join(format!(".{name}.{}.{}.tmp", std::process::id(), sequence));
    let mut file = OpenOptions::new()
        .write(true)
        .create_new(true)
        .open(&temporary)
        .map_err(|error| write_error(path, &error))?;
    file.write_all(bytes)
        .and_then(|()| file.sync_all())
        .map_err(|error| write_error(path, &error))?;
    drop(file);
    fs::rename(&temporary, path).map_err(|error| write_error(path, &error))?;
    if let Ok(directory) = fs::File::open(parent) {
        directory
            .sync_all()
            .map_err(|error| write_error(path, &error))?;
    }
    Ok(())
}

fn digest(bytes: &[u8]) -> String {
    format!("sha256:{:x}", Sha256::digest(bytes))
}

fn valid_digest(value: &str) -> bool {
    value.len() == 71
        && value.starts_with("sha256:")
        && value[7..].bytes().all(|byte| byte.is_ascii_hexdigit())
}

fn record_type_name(record: &IntentRecord) -> String {
    serde_json::to_value(record.record_type())
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_default()
}

fn file_name(path: &Path) -> String {
    path.file_name().map_or_else(
        || path.display().to_string(),
        |value| value.to_string_lossy().into_owned(),
    )
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, false)
}

fn read_error(path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == std::io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("read intent migration artifact {}: {error}", path.display()),
        error.kind() != std::io::ErrorKind::InvalidData,
    )
}

fn write_error(path: &Path, error: &std::io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!(
            "write intent migration artifact {}: {error}",
            path.display()
        ),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::intent_mutation::{
        MutationOptions, PromotionOptions, import_intent, propose_promotion,
    };
    use elements_schema::Record;

    fn observed_for_v5_audit() -> ArchitectureModel {
        ArchitectureModel::from_records(
            [
                r#"{"record_type":"element","id":"file:a","kind":"file","language":"rust","semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"src/a.rs"}}"#,
                r#"{"record_type":"element","id":"file:b","kind":"file","language":"rust","semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"src/b.rs"}}"#,
                r#"{"record_type":"element","id":"file:shared","kind":"file","language":"rust","semantic_locator":{"kind":"file","language":"rust","repo_relative_path":"src/shared.rs"}}"#,
            ]
            .into_iter()
            .map(|json| serde_json::from_str::<Record>(json).unwrap()),
        )
        .unwrap()
    }

    fn v5_audit_item<'a>(audit: &'a V5MigrationAudit, id: &str) -> &'a V5MigrationAuditItem {
        audit.items.iter().find(|item| item.plan_id == id).unwrap()
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One fixture intentionally covers every closed disposition.
    fn v5_audit_classifies_every_legacy_plan_once_without_mutation() {
        let records = [
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:composed","provenance":"declared","project_id":"project:test","name":"Composed","specificity":"capability","lifecycle":"accepted","realization":"composed"}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:candidate","provenance":"declared","project_id":"project:test","migration":{"system_spec_version":"4.0","source_schema_version":"1.1","source_sequence":1,"source_record_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"name":"Candidate","specificity":"file","lifecycle":"accepted","realization":"expected","parent_id":"plan:composed","mappings":[{"id":"primary","element_ids":["file:a"],"cardinality":"one_or_more"}]}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:missing","provenance":"declared","project_id":"project:test","name":"Missing","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"primary","element_ids":["file:missing"]}]}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:multi","provenance":"declared","project_id":"project:test","name":"Multi","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"primary","selector":{"kinds":["file"]},"cardinality":"one_or_more"}]}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:overlap-a","provenance":"declared","project_id":"project:test","name":"Overlap A","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"primary","element_ids":["file:shared"]}]}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:overlap-b","provenance":"declared","project_id":"project:test","name":"Overlap B","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"primary","semantic_locators":[{"kind":"file","language":"rust","repo_relative_path":"src/shared.rs"}]}]}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:concept","provenance":"declared","project_id":"project:test","name":"Functional aspiration","specificity":"conceptual","lifecycle":"accepted","realization":"unspecified"}"#,
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:abandoned","provenance":"declared","project_id":"project:test","name":"Abandoned","specificity":"file","lifecycle":"not_applicable","realization":"not_applicable"}"#,
        ]
        .into_iter()
        .map(|json| serde_json::from_str::<IntentRecord>(json).unwrap())
        .collect::<Vec<_>>();
        assert!(!validate_intent_records(&records).has_errors());
        let retained = records.clone();

        let audit = audit_v5(&observed_for_v5_audit(), &records).unwrap();

        assert_eq!(records, retained);
        assert!(audit.read_only);
        assert_eq!(audit.system_spec_version, "5.0");
        assert_eq!(audit.source_schema_versions, ["elements.intent/2.0"]);
        assert_eq!(audit.planned_record_count, 8);
        assert_eq!(audit.items.len(), 8);
        assert_eq!(
            audit.counts,
            V5MigrationAuditCounts {
                concrete_one_to_one_candidate: 1,
                missing_candidate: 1,
                multi_match_needing_decomposition: 1,
                overlap_needing_resolution: 2,
                unmapped_conceptual_record: 1,
                explicit_lifecycle_decision_needed: 1,
                composed_compatible: 1,
            }
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:candidate").category,
            V5MigrationAuditCategory::ConcreteOneToOneCandidate
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:candidate").observed_ids,
            ["file:a"]
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:candidate")
                .migration
                .as_ref()
                .unwrap()
                .source_record_digest,
            "sha256:1111111111111111111111111111111111111111111111111111111111111111"
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:missing").category,
            V5MigrationAuditCategory::MissingCandidate
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:multi").category,
            V5MigrationAuditCategory::MultiMatchNeedingDecomposition
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:multi").observed_ids,
            ["file:a", "file:b", "file:shared"]
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:overlap-a").category,
            V5MigrationAuditCategory::OverlapNeedingResolution
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:overlap-a").overlap_plan_ids,
            ["plan:overlap-b"]
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:overlap-b").overlap_plan_ids,
            ["plan:overlap-a"]
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:concept").category,
            V5MigrationAuditCategory::UnmappedConceptualRecord
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:abandoned").category,
            V5MigrationAuditCategory::ExplicitLifecycleDecisionNeeded
        );
        assert_eq!(
            v5_audit_item(&audit, "plan:composed").category,
            V5MigrationAuditCategory::ComposedCompatible
        );
    }

    #[test]
    fn v5_audit_ignores_native_revisions_in_a_valid_mixed_stream() {
        let legacy = serde_json::from_str::<IntentRecord>(
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:legacy-api","provenance":"declared","project_id":"project:test","migration":{"system_spec_version":"4.0","source_schema_version":"1.1","source_sequence":7,"source_record_digest":"sha256:7777777777777777777777777777777777777777777777777777777777777777"},"name":"Legacy API","specificity":"file","lifecycle":"accepted","realization":"expected","mappings":[{"id":"primary","element_ids":["file:a"]}]}"#,
        )
        .unwrap();
        let native = serde_json::from_str::<IntentRecord>(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:a"},"realization_binding_revision_id":"binding:api:1"}"#,
        )
        .unwrap();
        let records = vec![native.clone(), legacy.clone()];

        let audit = audit_v5(&observed_for_v5_audit(), &records).unwrap();

        assert_eq!(records, [native, legacy]);
        assert_eq!(audit.source_schema_versions, ["elements.intent/2.0"]);
        assert_eq!(audit.planned_record_count, 1);
        assert_eq!(audit.items.len(), 1);
        assert_eq!(audit.items[0].plan_id, "plan:legacy-api");
        assert_eq!(
            audit.items[0].category,
            V5MigrationAuditCategory::ConcreteOneToOneCandidate
        );
        assert_eq!(audit.items[0].observed_ids, ["file:a"]);
        assert_eq!(
            audit.items[0]
                .migration
                .as_ref()
                .unwrap()
                .source_record_digest,
            "sha256:7777777777777777777777777777777777777777777777777777777777777777"
        );
    }

    #[test]
    fn v5_audit_reports_typed_no_legacy_for_native_only_stream() {
        let record = serde_json::from_str::<IntentRecord>(
            r#"{"schema_version":"elements.intent/3.0","record_type":"planned_element","id":"plan-revision:api:1","planned_element_id":"plan:api","revision":1,"content_witness":"sha256:1111111111111111111111111111111111111111111111111111111111111111","recorded_at":"2026-07-23T00:00:00Z","provenance":"declared","project_id":"project:test","name":"API","specificity":"file","lifecycle":"accepted","plan_kind":"concrete","realization":"expected","primary_realization":{"mechanism":"element_id","element_id":"file:a"},"realization_binding_revision_id":"binding:api:1"}"#,
        )
        .unwrap();

        let error = audit_v5(&observed_for_v5_audit(), &[record]).unwrap_err();

        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(
            error
                .message
                .contains("requires at least one legacy planned element")
        );
        assert!(!error.recoverable);
    }

    #[test]
    fn migration_check_accepts_exact_v5_replacement_of_cutover_identity() {
        let cutover = serde_json::from_str::<IntentRecord>(
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:cli","provenance":"declared","project_id":"project:test","migration":{"system_spec_version":"4.0","source_schema_version":"1.1","source_sequence":10,"source_record_digest":"sha256:1111111111111111111111111111111111111111111111111111111111111111"},"name":"CLI","specificity":"package","lifecycle":"accepted","realization":"expected","mappings":[{"id":"cli","element_ids":["el:package-cli"],"requirement":"required","cardinality":"one"}]}"#,
        )
        .unwrap();
        let mut cutover_bytes = serde_json::to_vec(&cutover).unwrap();
        cutover_bytes.push(b'\n');
        let source_digest = digest(&cutover_bytes);
        let current = serde_json::from_value::<IntentRecord>(serde_json::json!({
            "schema_version": "elements.intent/3.0",
            "record_type": "planned_element",
            "id": "plan-revision:cli:1",
            "planned_element_id": "plan:cli",
            "revision": 1,
            "content_witness": source_digest,
            "recorded_at": "2026-07-24T17:54:54Z",
            "provenance": "declared",
            "project_id": "project:test",
            "migration": {
                "system_spec_version": "5.0",
                "source_schema_version": "elements.intent/2.0",
                "source_sequence": 10,
                "source_record_digest": source_digest
            },
            "name": "CLI",
            "specificity": "package",
            "lifecycle": "proposed",
            "plan_kind": "concrete",
            "realization": "expected",
            "primary_realization": {
                "mechanism": "element_id",
                "element_id": "el:package-cli"
            },
            "realization_binding_revision_id": "realization-binding:cli:1"
        }))
        .unwrap();
        let project_id = ProjectId::new("project:test").unwrap();

        let counts = validate_evolved_target(
            std::slice::from_ref(&cutover),
            std::slice::from_ref(&current),
            &project_id,
        )
        .unwrap();

        assert_eq!(counts.unchanged_migrated, 0);
        assert_eq!(counts.updated_native, 1);
        assert_eq!(counts.appended_native, 0);
        assert_eq!(counts.appended_compatibility, 0);

        let mut tampered = current;
        tampered
            .common_mut()
            .migration
            .as_mut()
            .unwrap()
            .source_record_digest =
            "sha256:2222222222222222222222222222222222222222222222222222222222222222".into();
        let Err(error) = validate_evolved_target(&[cutover], &[tampered], &project_id) else {
            panic!("tampered v5 source witness must be rejected");
        };
        assert!(
            error
                .message
                .contains("does not witness its exact v4 representation")
        );
    }

    #[test]
    #[allow(clippy::too_many_lines)] // One end-to-end cutover, recovery, and tamper scenario.
    fn migration_is_dry_run_safe_recoverable_and_checkable() {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir(&elements).unwrap();
        let source = elements.join("elements.intent.jsonl");
        let target = source.clone();
        let retained = elements.join("elements.intent.v1.jsonl");
        let report = elements.join("elements.intent.migration.json");
        let metadata = elements.join("elements.project.json");
        let ledger = elements.join("elements.changes.jsonl");
        let scaffold = elements.join("elements.scaffold.jsonl");
        let source_bytes = concat!(
            "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:root\",\"provenance\":\"declared\",\"name\":\"Root\",\"specificity\":\"conceptual\",\"lifecycle\":\"accepted\",\"realization\":\"unspecified\"}\n",
            "{\"schema_version\":\"1.1\",\"record_type\":\"planned_element\",\"id\":\"plan:file\",\"provenance\":\"declared\",\"name\":\"File\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"parent_id\":\"plan:root\",\"mappings\":[{\"id\":\"file\",\"element_ids\":[\"file:a\"],\"requirement\":\"required\",\"cardinality\":\"one\"}]}\n"
        )
        .as_bytes()
        .to_vec();
        fs::write(&source, &source_bytes).unwrap();
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:test"}"#,
        )
        .unwrap();
        fs::write(&ledger, "").unwrap();
        fs::write(&scaffold, "{\"record_type\":\"element\",\"id\":\"file:a\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a.rs\"}}\n").unwrap();
        let paths = MigrationPaths {
            source: &source,
            target: &target,
            retained_source: &retained,
            report: &report,
            project_metadata: &metadata,
            change_ledger: &ledger,
            scaffold: &scaffold,
            repository_root: root.path(),
        };

        let preview = migrate(&paths, true).unwrap();
        assert!(preview.dry_run);
        assert!(preview.changed);
        assert_eq!(fs::read(&source).unwrap(), source_bytes);
        assert!(!retained.exists());
        assert!(!report.exists());

        let applied = migrate(&paths, false).unwrap();
        assert!(!applied.dry_run);
        assert!(applied.report.semantic_field_parity);
        assert!(applied.report.assessment_parity.equivalent);
        assert_eq!(applied.report.inventory.len(), 2);
        assert_eq!(fs::read(&retained).unwrap(), source_bytes);
        let target_records = record_lines(&fs::read(&target).unwrap()).unwrap();
        assert!(target_records.iter().all(|line| {
            let record: IntentRecord = serde_json::from_slice(line).unwrap();
            record.common().schema_version == V4_INTENT_SCHEMA_VERSION
                && record.common().project_id.as_ref().unwrap().as_str() == "project:test"
        }));

        let check_paths = MigrationPaths {
            source: &retained,
            ..paths
        };
        let checked = check(&check_paths).unwrap();
        assert!(checked.valid);
        assert_eq!(checked.cutover_target_record_count, 2);
        assert_eq!(checked.target_record_count, 2);
        assert_eq!(checked.unchanged_migrated_record_count, 2);
        assert_eq!(checked.updated_native_record_count, 0);
        assert_eq!(checked.appended_native_record_count, 0);
        assert_eq!(checked.appended_compatibility_record_count, 0);
        assert!(!migrate(&check_paths, false).unwrap().changed);

        let native: IntentRecord = serde_json::from_str(
            r#"{"schema_version":"elements.intent/2.0","record_type":"planned_element","id":"plan:native","provenance":"declared","project_id":"project:test","name":"Native addition","specificity":"capability","lifecycle":"proposed","realization":"unspecified","parent_id":"plan:root"}"#,
        )
        .unwrap();
        let append =
            import_intent(&target, vec![native], &MutationOptions { dry_run: false }).unwrap();
        assert_eq!(append.summary.created, 1);
        let evolved = check(&check_paths).unwrap();
        assert_eq!(evolved.target_record_count, 3);
        assert_eq!(evolved.unchanged_migrated_record_count, 2);
        assert_eq!(evolved.appended_native_record_count, 1);
        let current = parse_current_records(&fs::read(&target).unwrap()).unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        let reconciliation = reconcile(&context.model, &current, &IntentContext::default(), None);
        assert!(
            reconciliation
                .evaluated_intent_ids
                .contains(&"plan:root".to_owned())
        );

        let proposal = propose_promotion(
            &target,
            &PromotionOptions {
                ids: ["plan:native".to_owned()].into_iter().collect(),
                ..PromotionOptions::default()
            },
        )
        .unwrap();
        assert_eq!(proposal.items.len(), 1);
        assert_eq!(proposal.items[0].id, "plan:native");

        let mut updated_root = append
            .records
            .iter()
            .find(|record| record.common().id == "plan:root")
            .unwrap()
            .clone();
        updated_root.common_mut().migration = None;
        let IntentRecord::PlannedElement(root) = &mut updated_root else {
            panic!("plan:root must be a planned element");
        };
        root.description = "Updated after the cutover".into();
        let update = import_intent(
            &target,
            vec![updated_root],
            &MutationOptions { dry_run: false },
        )
        .unwrap();
        assert_eq!(update.summary.updated, 1);
        let evolved = check(&check_paths).unwrap();
        assert_eq!(evolved.unchanged_migrated_record_count, 1);
        assert_eq!(evolved.updated_native_record_count, 1);
        assert_eq!(evolved.appended_native_record_count, 1);

        let report_bytes = fs::read(&report).unwrap();
        let mut tampered_report: serde_json::Value = serde_json::from_slice(&report_bytes).unwrap();
        tampered_report["inventory"][0]["source_record_digest"] =
            serde_json::Value::String(format!("sha256:{}", "0".repeat(64)));
        fs::write(
            &report,
            serde_json::to_vec_pretty(&tampered_report).unwrap(),
        )
        .unwrap();
        let error = check(&check_paths).unwrap_err();
        assert!(error.message.contains("deterministic cutover audit"));
        fs::write(&report, report_bytes).unwrap();

        let mut tampered = update
            .records
            .iter()
            .find(|record| record.common().id == "plan:file")
            .unwrap()
            .clone();
        let IntentRecord::PlannedElement(file) = &mut tampered else {
            panic!("plan:file must be a planned element");
        };
        file.description = "Tampered while retaining the witness".into();
        import_intent(&target, vec![tampered], &MutationOptions { dry_run: false }).unwrap();
        let error = check(&check_paths).unwrap_err();
        assert!(error.message.contains("differs from its cutover witness"));
    }
}
