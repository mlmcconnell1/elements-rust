//! Repository-local, append-only automation-profile selection.
//!
//! Selection policy is deliberately explicit: an invocation override wins,
//! otherwise the repository head wins, and an absent repository history uses
//! the shipped `controlled` profile. Once a higher-precedence source exists,
//! an invalid, stale, inactive, unavailable, or time-invalid selection is an
//! error and never falls through to a lower-precedence source.

use std::{
    collections::BTreeSet,
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_schema::{
    AUTOMATION_MAX_COLLECTION_ITEMS, AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION, AutomationActor,
    AutomationDefinitionLifecycle, AutomationGovernanceRecord, AutomationPolicyWitness,
    AutomationProducer, AutomationProfileSelectionRevision, AutomationRevision,
    AutomationSelectionSource, ContentWitness, V6Identity, compute_automation_content_witness,
    encode_automation_governance_record, is_canonical_automation_timestamp,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    policy_catalog::{AutomationPolicyCatalog, AutomationProfile, AutomationProfileDefinition},
};

/// Default repository-local selection history.
pub const DEFAULT_PROFILE_SELECTION_STORE: &str =
    ".elements/elements.automation-profile-selection.jsonl";
/// Safe bootstrap used only when no repository selection has ever been stored.
pub const SAFE_BOOTSTRAP_PROFILE: AutomationProfile = AutomationProfile::Controlled;
/// Hard upper bound for a repository selection file.
pub const MAX_PROFILE_SELECTION_STORE_BYTES: usize = 16 * 1024 * 1024;
/// Hard upper bound for immutable selection revisions.
pub const MAX_PROFILE_SELECTION_REVISIONS: usize = 4096;
/// Default bounded history page size.
pub const DEFAULT_PROFILE_SELECTION_PAGE_LIMIT: usize = 50;
/// Maximum bounded history page size.
pub const MAX_PROFILE_SELECTION_PAGE_LIMIT: usize = 128;

const PROFILE_SELECTION_RECORD_TYPE: &str = "automation_profile_selection_revision";

/// Exact head witness used for compare-and-set.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSelectionWitness {
    pub stable_id: V6Identity,
    pub revision_id: V6Identity,
    pub content_witness: ContentWitness,
}

/// Named profile and all exact policy revisions selected with it.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSelectionTarget {
    pub profile_id: V6Identity,
    pub policy_revisions: Vec<AutomationPolicyWitness>,
}

/// Audit and CAS metadata for one set or reset operation.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ProfileSelectionMutation {
    pub revision_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_current: Option<ProfileSelectionWitness>,
    pub recorded_at: V6Identity,
    pub actor: AutomationActor,
    pub producer: AutomationProducer,
    pub reason: String,
}

/// Exact reviewable append for a profile set or reset.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileSelectionMutationPreview {
    pub operation: &'static str,
    pub project_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub before: Option<ProfileSelectionWitness>,
    pub after: ProfileSelectionWitness,
    pub source_content_witness: ContentWitness,
    pub catalog_witness: ContentWitness,
    pub proposal_digest: ContentWitness,
    pub record: AutomationProfileSelectionRevision,
    /// Exact canonical bytes appended after an optional separating newline.
    pub append_jsonl: String,
}

/// Result of dry-run, append, or an unchanged idempotent retry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileSelectionApplyResponse {
    pub status: &'static str,
    pub dry_run: bool,
    pub before: Option<ProfileSelectionWitness>,
    pub after: ProfileSelectionWitness,
    pub proposal_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub catalog_witness: ContentWitness,
    pub byte_count: usize,
}

/// Effective selection with exact provenance.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct EffectiveProfileSelection {
    pub project_id: V6Identity,
    pub source: AutomationSelectionSource,
    pub profile: AutomationProfile,
    pub profile_id: V6Identity,
    pub profile_definition: AutomationProfileDefinition,
    pub policy_revisions: Vec<AutomationPolicyWitness>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub repository_selection: Option<ProfileSelectionWitness>,
    pub catalog_witness: ContentWitness,
    resolution_witness: ContentWitness,
}

impl EffectiveProfileSelection {
    /// Opaque proof that the profile-selection service resolved this exact
    /// project, source, definition, policy set, and catalog snapshot.
    #[must_use]
    pub const fn resolution_witness(&self) -> &ContentWitness {
        &self.resolution_witness
    }
}

/// Bounded immutable profile-selection history.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProfileSelectionHistoryPage {
    pub items: Vec<AutomationProfileSelectionRevision>,
    pub total: usize,
    pub has_more: bool,
    pub source_content_witness: ContentWitness,
}

/// Creates an exact target for one shipped named profile.
///
/// # Errors
///
/// Returns an error if the catalog cannot expand the requested profile.
pub fn target_for_profile(
    catalog: &AutomationPolicyCatalog,
    profile: AutomationProfile,
) -> Result<ProfileSelectionTarget, MachineError> {
    let expanded = catalog.expand_profile(profile)?;
    Ok(ProfileSelectionTarget {
        profile_id: expanded.definition.profile_id,
        policy_revisions: vec![expanded.definition.policy],
    })
}

/// Shows the current repository selection and validates every exact policy.
///
/// # Errors
///
/// Missing history is reported as `NotFound`; malformed, stale, inactive,
/// unavailable, or time-invalid selections fail closed.
pub fn show_repository_profile(
    path: &Path,
    catalog: &AutomationPolicyCatalog,
    project_id: &V6Identity,
    evaluated_at: &V6Identity,
) -> Result<EffectiveProfileSelection, MachineError> {
    ensure_catalog_project(catalog, project_id)?;
    validate_evaluation_time(evaluated_at)?;
    let loaded = LoadedSelectionStore::read(path).map_err(|error| {
        with_selection_source(error, AutomationSelectionSource::RepositorySelection)
    })?;
    let current = loaded.current().ok_or_else(|| {
        with_selection_source(
            selection_error(
                ErrorKind::NotFound,
                "repository_selection_missing",
                "repository automation-profile selection does not exist",
            ),
            AutomationSelectionSource::RepositorySelection,
        )
    })?;
    ensure_project(current, project_id)?;
    effective_from_revision(
        current,
        catalog,
        evaluated_at,
        AutomationSelectionSource::RepositorySelection,
    )
}

/// Resolves invocation override, repository selection, or safe bootstrap.
///
/// Higher-precedence invalid input fails closed and never falls through.
///
/// # Errors
///
/// Returns a typed failure for malformed repository history or any invalid,
/// stale, inactive, unavailable, or time-invalid selected policy.
pub fn resolve_effective_profile(
    path: &Path,
    catalog: &AutomationPolicyCatalog,
    project_id: &V6Identity,
    invocation_override: Option<&ProfileSelectionTarget>,
    evaluated_at: &V6Identity,
) -> Result<EffectiveProfileSelection, MachineError> {
    ensure_catalog_project(catalog, project_id)?;
    validate_evaluation_time(evaluated_at)?;
    if let Some(target) = invocation_override {
        return effective_from_target(
            target,
            catalog,
            evaluated_at,
            AutomationSelectionSource::InvocationOverride,
            None,
        );
    }

    let loaded = LoadedSelectionStore::read(path).map_err(|error| {
        with_selection_source(error, AutomationSelectionSource::RepositorySelection)
    })?;
    if let Some(current) = loaded.current() {
        ensure_project(current, project_id)?;
        return effective_from_revision(
            current,
            catalog,
            evaluated_at,
            AutomationSelectionSource::RepositorySelection,
        );
    }

    let target = target_for_profile(catalog, SAFE_BOOTSTRAP_PROFILE).map_err(|error| {
        with_selection_source(error, AutomationSelectionSource::BootstrapDefault)
    })?;
    effective_from_target(
        &target,
        catalog,
        evaluated_at,
        AutomationSelectionSource::BootstrapDefault,
        None,
    )
}

/// Returns one bounded page of retained immutable repository revisions.
///
/// # Errors
///
/// Rejects zero or oversized limits and malformed repository history.
pub fn profile_selection_history(
    path: &Path,
    offset: usize,
    limit: usize,
) -> Result<ProfileSelectionHistoryPage, MachineError> {
    if limit == 0 || limit > MAX_PROFILE_SELECTION_PAGE_LIMIT {
        return Err(selection_error(
            ErrorKind::InvalidInput,
            "invalid_page_limit",
            format!(
                "profile selection page limit must be between 1 and {MAX_PROFILE_SELECTION_PAGE_LIMIT}"
            ),
        ));
    }
    let loaded = LoadedSelectionStore::read(path)?;
    let total = loaded.selections.len();
    let items = loaded
        .selections
        .iter()
        .skip(offset)
        .take(limit)
        .cloned()
        .collect::<Vec<_>>();
    Ok(ProfileSelectionHistoryPage {
        has_more: offset.saturating_add(items.len()) < total,
        items,
        total,
        source_content_witness: source_witness(&loaded.bytes),
    })
}

/// Previews an audited repository profile change.
///
/// # Errors
///
/// Rejects invalid targets, malformed history, stale CAS witnesses, duplicate
/// revision identities, and non-monotonic audit timestamps.
pub fn preview_set_profile(
    path: &Path,
    catalog: &AutomationPolicyCatalog,
    project_id: &V6Identity,
    target: ProfileSelectionTarget,
    mutation: ProfileSelectionMutation,
) -> Result<ProfileSelectionMutationPreview, MachineError> {
    ensure_catalog_project(catalog, project_id)?;
    build_preview("set", path, catalog, project_id, target, mutation)
}

/// Previews an audited reset to the safe `controlled` profile.
///
/// Reset appends a repository revision; it never removes prior history.
///
/// # Errors
///
/// Rejects malformed history, stale CAS witnesses, duplicate revision
/// identities, and non-monotonic audit timestamps.
pub fn preview_reset_profile(
    path: &Path,
    catalog: &AutomationPolicyCatalog,
    project_id: &V6Identity,
    mutation: ProfileSelectionMutation,
) -> Result<ProfileSelectionMutationPreview, MachineError> {
    ensure_catalog_project(catalog, project_id)?;
    let target = target_for_profile(catalog, SAFE_BOOTSTRAP_PROFILE)?;
    build_preview("reset", path, catalog, project_id, target, mutation)
}

/// Applies an exact preview under an exclusive compare-and-replace lock.
///
/// A dry run performs all checks without writing. Reapplying an identical
/// retained revision succeeds unchanged.
///
/// # Errors
///
/// Rejects tampering, stale source/catalog/head witnesses, revision identity
/// collisions, invalid prospective history, and durable I/O failures.
pub fn apply_profile_selection_preview(
    path: &Path,
    catalog: &AutomationPolicyCatalog,
    preview: &ProfileSelectionMutationPreview,
    dry_run: bool,
) -> Result<ProfileSelectionApplyResponse, MachineError> {
    ensure_catalog_project(catalog, &preview.project_id)?;
    verify_preview(preview)?;
    let _store_lock = if dry_run {
        None
    } else {
        Some(acquire_selection_store_lock(path)?)
    };
    let loaded = LoadedSelectionStore::read(path)?;

    if let Some(existing) = loaded
        .selections
        .iter()
        .find(|record| record.revision.revision_id == preview.record.revision.revision_id)
    {
        if existing == &preview.record {
            if loaded.current() == Some(existing) {
                return Ok(apply_response(
                    "already_applied",
                    dry_run,
                    preview,
                    loaded.bytes.len(),
                    source_witness(&loaded.bytes),
                    catalog.catalog_witness().clone(),
                ));
            }
            return Err(selection_error(
                ErrorKind::StaleState,
                "applied_revision_not_current",
                "profile selection preview was applied previously but is no longer current",
            )
            .with_detail(
                "revision_id",
                preview.record.revision.revision_id.to_string(),
            ));
        }
        return Err(selection_error(
            ErrorKind::Conflict,
            "revision_id_collision",
            "profile selection revision identity is retained with different content",
        )
        .with_detail(
            "revision_id",
            preview.record.revision.revision_id.to_string(),
        ));
    }

    let actual_source = source_witness(&loaded.bytes);
    if actual_source != preview.source_content_witness {
        return Err(selection_error(
            ErrorKind::StaleState,
            "stale_source",
            "profile selection preview was built from different repository bytes",
        )
        .with_detail(
            "expected_source_witness",
            preview.source_content_witness.to_string(),
        )
        .with_detail("actual_source_witness", actual_source.to_string()));
    }
    if catalog.catalog_witness() != &preview.catalog_witness {
        return Err(selection_error(
            ErrorKind::StaleState,
            "stale_catalog",
            "profile selection preview was built from a different policy catalog",
        )
        .with_detail(
            "expected_catalog_witness",
            preview.catalog_witness.to_string(),
        )
        .with_detail(
            "actual_catalog_witness",
            catalog.catalog_witness().to_string(),
        ));
    }
    verify_current(loaded.current(), preview.before.as_ref())?;
    ensure_project(&preview.record, &preview.project_id)?;
    effective_from_revision(
        &preview.record,
        catalog,
        &preview.record.revision.recorded_at,
        AutomationSelectionSource::RepositorySelection,
    )?;

    let mut bytes = loaded.bytes;
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(preview.append_jsonl.as_bytes());
    LoadedSelectionStore::parse(bytes.clone())?;
    let after_source = source_witness(&bytes);
    if !dry_run {
        crate::merge::write_file(path, &bytes)?;
    }
    Ok(apply_response(
        if dry_run { "dry_run" } else { "applied" },
        dry_run,
        preview,
        bytes.len(),
        after_source,
        catalog.catalog_witness().clone(),
    ))
}

fn build_preview(
    operation: &'static str,
    path: &Path,
    catalog: &AutomationPolicyCatalog,
    project_id: &V6Identity,
    mut target: ProfileSelectionTarget,
    mutation: ProfileSelectionMutation,
) -> Result<ProfileSelectionMutationPreview, MachineError> {
    validate_evaluation_time(&mutation.recorded_at)?;
    normalize_target(&mut target)?;
    effective_from_target(
        &target,
        catalog,
        &mutation.recorded_at,
        AutomationSelectionSource::RepositorySelection,
        None,
    )?;
    let loaded = LoadedSelectionStore::read(path)?;
    if let Some(current) = loaded.current() {
        ensure_project(current, project_id)?;
    }
    let before = loaded.current().map(selection_witness);
    verify_current(loaded.current(), mutation.expected_current.as_ref())?;
    if loaded
        .selections
        .iter()
        .any(|record| record.revision.revision_id == mutation.revision_id)
    {
        return Err(selection_error(
            ErrorKind::Conflict,
            "revision_id_collision",
            "profile selection revision identity already exists",
        ));
    }
    if loaded.selections.len() >= MAX_PROFILE_SELECTION_REVISIONS {
        return Err(selection_error(
            ErrorKind::Conflict,
            "history_limit_reached",
            "profile selection history has reached its hard revision bound",
        ));
    }
    if loaded
        .current()
        .is_some_and(|current| mutation.recorded_at <= current.revision.recorded_at)
    {
        return Err(selection_error(
            ErrorKind::StaleState,
            "non_monotonic_recorded_at",
            "profile selection audit time must be later than the retained head",
        ));
    }

    let record = new_selection_record(&loaded, project_id, target, mutation)?;
    let append_jsonl = canonical_append(&record)?;
    let after = selection_witness(&record);
    let mut preview = ProfileSelectionMutationPreview {
        operation,
        project_id: project_id.clone(),
        before,
        after,
        source_content_witness: source_witness(&loaded.bytes),
        catalog_witness: catalog.catalog_witness().clone(),
        proposal_digest: zero_witness(),
        record,
        append_jsonl,
    };
    preview.proposal_digest = preview_digest(&preview)?;
    Ok(preview)
}

fn new_selection_record(
    loaded: &LoadedSelectionStore,
    project_id: &V6Identity,
    target: ProfileSelectionTarget,
    mutation: ProfileSelectionMutation,
) -> Result<AutomationProfileSelectionRevision, MachineError> {
    let revision_number = u64::try_from(loaded.selections.len()).map_err(|_| {
        selection_error(
            ErrorKind::Internal,
            "revision_overflow",
            "profile selection revision count cannot be represented",
        )
    })? + 1;
    let mut record = AutomationProfileSelectionRevision {
        schema_version: AUTOMATION_PROFILE_SELECTION_SCHEMA_VERSION.into(),
        record_type: PROFILE_SELECTION_RECORD_TYPE.into(),
        revision: AutomationRevision {
            stable_id: selection_stable_id(project_id)?,
            revision_id: mutation.revision_id,
            revision: revision_number,
            previous_revision_id: loaded
                .current()
                .map(|current| current.revision.revision_id.clone()),
            previous_content_witness: loaded
                .current()
                .map(|current| current.revision.content_witness.clone()),
            recorded_at: mutation.recorded_at,
            recorded_by: mutation.actor,
            producer: mutation.producer,
            content_witness: zero_witness(),
        },
        project_id: project_id.clone(),
        profile_id: target.profile_id,
        policy_revisions: target.policy_revisions,
        lifecycle: AutomationDefinitionLifecycle::Active,
        source: AutomationSelectionSource::RepositorySelection,
        rationale: mutation.reason,
    };
    let governance = AutomationGovernanceRecord::ProfileSelection(record.clone());
    record.revision.content_witness =
        compute_automation_content_witness(&governance).map_err(|error| {
            selection_error(
                ErrorKind::Internal,
                "witness_failed",
                format!("compute profile selection witness: {error}"),
            )
        })?;
    validate_selection_record(&record)?;
    Ok(record)
}

fn effective_from_revision(
    revision: &AutomationProfileSelectionRevision,
    catalog: &AutomationPolicyCatalog,
    evaluated_at: &V6Identity,
    source: AutomationSelectionSource,
) -> Result<EffectiveProfileSelection, MachineError> {
    if revision.lifecycle != AutomationDefinitionLifecycle::Active {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::Conflict,
                "selection_inactive",
                "selected repository profile revision is not active",
            ),
            source,
        ));
    }
    if revision.source != AutomationSelectionSource::RepositorySelection {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::InvalidInput,
                "invalid_repository_source",
                "persisted profile selection must identify repository provenance",
            ),
            source,
        ));
    }
    effective_from_target(
        &ProfileSelectionTarget {
            profile_id: revision.profile_id.clone(),
            policy_revisions: revision.policy_revisions.clone(),
        },
        catalog,
        evaluated_at,
        source,
        Some(selection_witness(revision)),
    )
}

fn effective_from_target(
    target: &ProfileSelectionTarget,
    catalog: &AutomationPolicyCatalog,
    evaluated_at: &V6Identity,
    source: AutomationSelectionSource,
    repository_selection: Option<ProfileSelectionWitness>,
) -> Result<EffectiveProfileSelection, MachineError> {
    let definition = selected_profile_definition(target, catalog, source)?;
    validate_target_pins(target, &definition, catalog, evaluated_at, source)?;
    let mut effective = EffectiveProfileSelection {
        project_id: catalog.project_id().clone(),
        source,
        profile: definition.profile,
        profile_id: target.profile_id.clone(),
        profile_definition: definition,
        policy_revisions: target.policy_revisions.clone(),
        repository_selection,
        catalog_witness: catalog.catalog_witness().clone(),
        resolution_witness: zero_witness(),
    };
    effective.resolution_witness = effective_selection_witness(&effective)?;
    Ok(effective)
}

pub(crate) fn verify_effective_profile_selection(
    selection: &EffectiveProfileSelection,
    project_id: &V6Identity,
    catalog_witness: &ContentWitness,
) -> Result<(), MachineError> {
    if &selection.project_id != project_id
        || &selection.catalog_witness != catalog_witness
        || effective_selection_witness(selection)? != selection.resolution_witness
    {
        return Err(selection_error(
            ErrorKind::StaleState,
            "invalid_effective_selection_resolution",
            "effective profile selection is not an exact current service resolution",
        ));
    }
    Ok(())
}

fn effective_selection_witness(
    selection: &EffectiveProfileSelection,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct Input<'a> {
        project_id: &'a V6Identity,
        source: AutomationSelectionSource,
        profile: AutomationProfile,
        profile_id: &'a V6Identity,
        profile_definition: &'a AutomationProfileDefinition,
        policy_revisions: &'a [AutomationPolicyWitness],
        repository_selection: &'a Option<ProfileSelectionWitness>,
        catalog_witness: &'a ContentWitness,
    }
    let bytes = serde_json::to_vec(&Input {
        project_id: &selection.project_id,
        source: selection.source,
        profile: selection.profile,
        profile_id: &selection.profile_id,
        profile_definition: &selection.profile_definition,
        policy_revisions: &selection.policy_revisions,
        repository_selection: &selection.repository_selection,
        catalog_witness: &selection.catalog_witness,
    })
    .map_err(|error| {
        selection_error(
            ErrorKind::Internal,
            "effective_selection_witness_failed",
            format!("serialize effective selection resolution: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-profile-selection.effective/1\0",
        &bytes,
    ))
}

fn selected_profile_definition(
    target: &ProfileSelectionTarget,
    catalog: &AutomationPolicyCatalog,
    source: AutomationSelectionSource,
) -> Result<AutomationProfileDefinition, MachineError> {
    catalog
        .list_profiles()
        .into_iter()
        .find(|definition| definition.profile_id == target.profile_id)
        .ok_or_else(|| {
            with_selection_source(
                selection_error(
                    ErrorKind::NotFound,
                    "profile_unavailable",
                    "selected named automation profile is unavailable",
                )
                .with_detail("profile_id", target.profile_id.to_string()),
                source,
            )
        })
}

fn validate_target_pins(
    target: &ProfileSelectionTarget,
    definition: &AutomationProfileDefinition,
    catalog: &AutomationPolicyCatalog,
    evaluated_at: &V6Identity,
    source: AutomationSelectionSource,
) -> Result<(), MachineError> {
    if target.policy_revisions.is_empty()
        || target.policy_revisions.len() > AUTOMATION_MAX_COLLECTION_ITEMS
    {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::InvalidInput,
                "invalid_policy_witness_count",
                "profile selection must pin a bounded, non-empty policy revision set",
            ),
            source,
        ));
    }
    let unique = target
        .policy_revisions
        .iter()
        .map(|witness| witness.policy_id.as_str())
        .collect::<BTreeSet<_>>();
    if unique.len() != target.policy_revisions.len() {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::Conflict,
                "duplicate_policy_witness",
                "profile selection contains a duplicate policy identity",
            ),
            source,
        ));
    }
    if !target.policy_revisions.contains(&definition.policy) {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::StaleState,
                "profile_policy_not_pinned",
                "profile selection does not pin the named profile's exact policy revision",
            ),
            source,
        ));
    }
    for expected in &target.policy_revisions {
        validate_policy_pin(expected, catalog, evaluated_at, source)?;
    }
    Ok(())
}

fn validate_policy_pin(
    expected: &AutomationPolicyWitness,
    catalog: &AutomationPolicyCatalog,
    evaluated_at: &V6Identity,
    source: AutomationSelectionSource,
) -> Result<(), MachineError> {
    let entry = catalog.show(expected.policy_id.as_str()).map_err(|_| {
        with_selection_source(
            selection_error(
                ErrorKind::NotFound,
                "policy_unavailable",
                "selected exact policy revision is unavailable",
            )
            .with_detail("policy_id", expected.policy_id.to_string()),
            source,
        )
    })?;
    let actual = policy_witness(&entry.policy);
    if actual != *expected {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::StaleState,
                "stale_policy_witness",
                "selected exact policy revision is no longer current",
            )
            .with_detail("policy_id", expected.policy_id.to_string())
            .with_detail("expected_revision_id", expected.revision_id.to_string())
            .with_detail("actual_revision_id", actual.revision_id.to_string()),
            source,
        ));
    }
    if entry.policy.lifecycle != AutomationDefinitionLifecycle::Active {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::Conflict,
                "policy_inactive",
                "selected policy revision is not active",
            )
            .with_detail("policy_id", expected.policy_id.to_string()),
            source,
        ));
    }
    if entry
        .policy
        .effective_from
        .as_ref()
        .is_some_and(|start| evaluated_at < start)
        || entry
            .policy
            .expires_at
            .as_ref()
            .is_some_and(|end| evaluated_at >= end)
    {
        return Err(with_selection_source(
            selection_error(
                ErrorKind::StaleState,
                "policy_outside_validity",
                "selected policy revision is not valid at the evaluation time",
            )
            .with_detail("policy_id", expected.policy_id.to_string())
            .with_detail("evaluated_at", evaluated_at.to_string()),
            source,
        ));
    }
    Ok(())
}

fn normalize_target(target: &mut ProfileSelectionTarget) -> Result<(), MachineError> {
    target.policy_revisions.sort_by(|left, right| {
        left.policy_id
            .cmp(&right.policy_id)
            .then_with(|| left.revision_id.cmp(&right.revision_id))
            .then_with(|| left.content_witness.cmp(&right.content_witness))
    });
    if target
        .policy_revisions
        .windows(2)
        .any(|pair| pair[0].policy_id == pair[1].policy_id)
    {
        return Err(selection_error(
            ErrorKind::Conflict,
            "duplicate_policy_witness",
            "profile selection contains a duplicate policy identity",
        ));
    }
    Ok(())
}

fn verify_current(
    actual: Option<&AutomationProfileSelectionRevision>,
    expected: Option<&ProfileSelectionWitness>,
) -> Result<(), MachineError> {
    let actual_witness = actual.map(selection_witness);
    if actual_witness.as_ref() == expected {
        return Ok(());
    }
    Err(selection_error(
        ErrorKind::StaleState,
        "stale_selection_revision",
        "profile selection head changed after review",
    )
    .with_detail(
        "expected_selection_witness",
        expected.map_or_else(|| "missing".into(), selection_witness_string),
    )
    .with_detail(
        "actual_selection_witness",
        actual_witness
            .as_ref()
            .map_or_else(|| "missing".into(), selection_witness_string),
    ))
}

fn ensure_project(
    revision: &AutomationProfileSelectionRevision,
    project_id: &V6Identity,
) -> Result<(), MachineError> {
    if &revision.project_id == project_id {
        return Ok(());
    }
    Err(selection_error(
        ErrorKind::Conflict,
        "project_mismatch",
        "repository profile selection belongs to a different project",
    )
    .with_detail("expected_project_id", project_id.to_string())
    .with_detail("actual_project_id", revision.project_id.to_string()))
}

fn ensure_catalog_project(
    catalog: &AutomationPolicyCatalog,
    project_id: &V6Identity,
) -> Result<(), MachineError> {
    if catalog.project_id() == project_id {
        return Ok(());
    }
    Err(selection_error(
        ErrorKind::Conflict,
        "catalog_project_mismatch",
        "automation policy catalog belongs to a different project",
    )
    .with_detail("expected_project_id", project_id.to_string())
    .with_detail("catalog_project_id", catalog.project_id().to_string()))
}

fn validate_evaluation_time(evaluated_at: &V6Identity) -> Result<(), MachineError> {
    if is_canonical_automation_timestamp(evaluated_at.as_str()) {
        return Ok(());
    }
    Err(selection_error(
        ErrorKind::InvalidInput,
        "invalid_evaluation_time",
        "profile selection evaluation time must be YYYY-MM-DDTHH:MM:SSZ",
    ))
}

fn selection_stable_id(project_id: &V6Identity) -> Result<V6Identity, MachineError> {
    V6Identity::new(format!("automation-profile-selection:{project_id}")).map_err(|error| {
        selection_error(
            ErrorKind::InvalidInput,
            "invalid_selection_identity",
            format!("derive repository profile selection identity: {error}"),
        )
    })
}

fn verify_preview(preview: &ProfileSelectionMutationPreview) -> Result<(), MachineError> {
    let expected_digest = preview_digest(preview)?;
    if expected_digest != preview.proposal_digest {
        return Err(selection_error(
            ErrorKind::InvalidInput,
            "proposal_digest_mismatch",
            "profile selection proposal digest does not match its mutation",
        ));
    }
    if canonical_append(&preview.record)? != preview.append_jsonl {
        return Err(selection_error(
            ErrorKind::InvalidInput,
            "append_bytes_mismatch",
            "profile selection append bytes do not match the canonical record",
        ));
    }
    if preview.after != selection_witness(&preview.record) {
        return Err(selection_error(
            ErrorKind::InvalidInput,
            "after_witness_mismatch",
            "profile selection after witness does not match its record",
        ));
    }
    if !matches!(preview.operation, "set" | "reset") {
        return Err(selection_error(
            ErrorKind::InvalidInput,
            "invalid_operation",
            "profile selection operation must be set or reset",
        ));
    }
    Ok(())
}

fn preview_digest(
    preview: &ProfileSelectionMutationPreview,
) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        operation: &'a str,
        project_id: &'a V6Identity,
        before: &'a Option<ProfileSelectionWitness>,
        after: &'a ProfileSelectionWitness,
        source_content_witness: &'a ContentWitness,
        catalog_witness: &'a ContentWitness,
        record: &'a AutomationProfileSelectionRevision,
        append_jsonl: &'a str,
    }
    let input = DigestInput {
        operation: preview.operation,
        project_id: &preview.project_id,
        before: &preview.before,
        after: &preview.after,
        source_content_witness: &preview.source_content_witness,
        catalog_witness: &preview.catalog_witness,
        record: &preview.record,
        append_jsonl: &preview.append_jsonl,
    };
    let bytes = serde_json::to_vec(&input).map_err(|error| {
        selection_error(
            ErrorKind::Internal,
            "digest_failed",
            format!("serialize profile selection proposal digest: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-profile-selection.preview/1\0",
        &bytes,
    ))
}

fn canonical_append(record: &AutomationProfileSelectionRevision) -> Result<String, MachineError> {
    let mut encoded = encode_automation_governance_record(
        &AutomationGovernanceRecord::ProfileSelection(record.clone()),
    )
    .map_err(|error| {
        selection_error(
            ErrorKind::Internal,
            "serialize_failed",
            format!("serialize profile selection revision: {error}"),
        )
    })?;
    encoded.push('\n');
    Ok(encoded)
}

fn validate_selection_record(
    record: &AutomationProfileSelectionRevision,
) -> Result<(), MachineError> {
    let encoded = encode_automation_governance_record(
        &AutomationGovernanceRecord::ProfileSelection(record.clone()),
    )
    .map_err(|error| {
        selection_error(
            ErrorKind::Internal,
            "serialize_failed",
            format!("serialize profile selection revision: {error}"),
        )
    })?;
    match elements_schema::decode_automation_governance_record(&encoded).map_err(|error| {
        selection_error(
            ErrorKind::InvalidInput,
            "invalid_selection_record",
            format!("profile selection record failed schema validation: {error}"),
        )
    })? {
        AutomationGovernanceRecord::ProfileSelection(_) => Ok(()),
        _ => unreachable!("encoded selection decoded as a different record type"),
    }
}

fn acquire_selection_store_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        selection_error(
            ErrorKind::Internal,
            "lock_directory_failed",
            format!(
                "create profile selection lock directory {}: {error}",
                parent.display()
            ),
        )
    })?;
    let mut lock_name = path.file_name().map_or_else(
        || OsString::from("automation-profile-selection"),
        OsString::from,
    );
    lock_name.push(".lock");
    let lock_path: PathBuf = parent.join(lock_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| {
            selection_error(
                ErrorKind::Internal,
                "lock_open_failed",
                format!(
                    "open profile selection lock {}: {error}",
                    lock_path.display()
                ),
            )
        })?;
    file.lock().map_err(|error| {
        selection_error(
            ErrorKind::Internal,
            "lock_failed",
            format!(
                "lock profile selection store {}: {error}",
                lock_path.display()
            ),
        )
    })?;
    Ok(file)
}

fn apply_response(
    status: &'static str,
    dry_run: bool,
    preview: &ProfileSelectionMutationPreview,
    byte_count: usize,
    source_after: ContentWitness,
    catalog_witness: ContentWitness,
) -> ProfileSelectionApplyResponse {
    ProfileSelectionApplyResponse {
        status,
        dry_run,
        before: preview.before.clone(),
        after: preview.after.clone(),
        proposal_digest: preview.proposal_digest.clone(),
        source_content_witness_before: preview.source_content_witness.clone(),
        source_content_witness_after: source_after,
        catalog_witness,
        byte_count,
    }
}

struct LoadedSelectionStore {
    bytes: Vec<u8>,
    selections: Vec<AutomationProfileSelectionRevision>,
}

impl LoadedSelectionStore {
    fn read(path: &Path) -> Result<Self, MachineError> {
        let (bytes, existed) = match fs::read(path) {
            Ok(bytes) => (bytes, true),
            Err(error) if error.kind() == io::ErrorKind::NotFound => (Vec::new(), false),
            Err(error) => {
                return Err(selection_error(
                    ErrorKind::Internal,
                    "read_failed",
                    format!("read profile selection store {}: {error}", path.display()),
                )
                .with_detail("path", path.display().to_string()));
            }
        };
        let loaded = Self::parse(bytes)?;
        if existed && loaded.selections.is_empty() {
            return Err(selection_error(
                ErrorKind::InvalidInput,
                "empty_repository_selection",
                "an existing profile selection store must retain at least one revision",
            )
            .with_detail("path", path.display().to_string()));
        }
        Ok(loaded)
    }

    fn parse(bytes: Vec<u8>) -> Result<Self, MachineError> {
        if bytes.len() > MAX_PROFILE_SELECTION_STORE_BYTES {
            return Err(selection_error(
                ErrorKind::InvalidInput,
                "store_too_large",
                format!(
                    "profile selection store exceeds {MAX_PROFILE_SELECTION_STORE_BYTES} bytes"
                ),
            ));
        }
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            selection_error(
                ErrorKind::InvalidInput,
                "invalid_utf8",
                format!("profile selection store is not UTF-8: {error}"),
            )
        })?;
        let mut selections = Vec::new();
        for (line_index, line) in text.lines().enumerate() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            if selections.len() >= MAX_PROFILE_SELECTION_REVISIONS {
                return Err(selection_error(
                    ErrorKind::InvalidInput,
                    "history_limit_exceeded",
                    "profile selection history exceeds its hard revision bound",
                ));
            }
            let record =
                elements_schema::decode_automation_governance_record(trimmed).map_err(|error| {
                    selection_error(
                        ErrorKind::InvalidInput,
                        "decode_failed",
                        format!(
                            "profile selection record at line {} is invalid: {error}",
                            line_index + 1
                        ),
                    )
                    .with_detail("line", (line_index + 1).to_string())
                })?;
            let AutomationGovernanceRecord::ProfileSelection(selection) = record else {
                return Err(selection_error(
                    ErrorKind::InvalidInput,
                    "wrong_record_type",
                    "profile selection store may contain only profile selection revisions",
                )
                .with_detail("line", (line_index + 1).to_string()));
            };
            selections.push(selection);
        }
        validate_selection_chain(&selections)?;
        Ok(Self { bytes, selections })
    }

    fn current(&self) -> Option<&AutomationProfileSelectionRevision> {
        self.selections.last()
    }
}

fn validate_selection_chain(
    selections: &[AutomationProfileSelectionRevision],
) -> Result<(), MachineError> {
    let mut revision_ids = BTreeSet::new();
    for (index, current) in selections.iter().enumerate() {
        if !revision_ids.insert(current.revision.revision_id.as_str()) {
            return Err(selection_error(
                ErrorKind::InvalidInput,
                "duplicate_revision_id",
                "profile selection history contains a duplicate revision identity",
            ));
        }
        if current.lifecycle != AutomationDefinitionLifecycle::Active
            || current.source != AutomationSelectionSource::RepositorySelection
        {
            return Err(selection_error(
                ErrorKind::InvalidInput,
                "invalid_repository_revision",
                "persisted profile selection revisions must be active repository selections",
            ));
        }
        if current.revision.stable_id != selection_stable_id(&current.project_id)?
            || current.revision.revision != u64::try_from(index).unwrap_or(u64::MAX) + 1
        {
            return Err(selection_error(
                ErrorKind::InvalidInput,
                "invalid_revision_chain",
                "profile selection history has an invalid stable identity or revision number",
            ));
        }
        match index
            .checked_sub(1)
            .and_then(|previous| selections.get(previous))
        {
            None if current.revision.previous_revision_id.is_none()
                && current.revision.previous_content_witness.is_none() => {}
            Some(previous)
                if current.project_id == previous.project_id
                    && current.revision.previous_revision_id.as_ref()
                        == Some(&previous.revision.revision_id)
                    && current.revision.previous_content_witness.as_ref()
                        == Some(&previous.revision.content_witness)
                    && current.revision.recorded_at > previous.revision.recorded_at => {}
            _ => {
                return Err(selection_error(
                    ErrorKind::InvalidInput,
                    "invalid_revision_chain",
                    "profile selection history is not one contiguous monotonic chain",
                ));
            }
        }
    }
    Ok(())
}

fn selection_witness(selection: &AutomationProfileSelectionRevision) -> ProfileSelectionWitness {
    ProfileSelectionWitness {
        stable_id: selection.revision.stable_id.clone(),
        revision_id: selection.revision.revision_id.clone(),
        content_witness: selection.revision.content_witness.clone(),
    }
}

fn policy_witness(policy: &elements_schema::AutomationPolicyRevision) -> AutomationPolicyWitness {
    AutomationPolicyWitness {
        policy_id: policy.policy_id.clone(),
        revision_id: policy.revision.revision_id.clone(),
        content_witness: policy.revision.content_witness.clone(),
    }
}

fn source_witness(bytes: &[u8]) -> ContentWitness {
    domain_witness(b"elements.automation-profile-selection.source/1\0", bytes)
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter always produces a valid content witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64)))
        .expect("zero witness always has valid shape")
}

fn selection_witness_string(witness: &ProfileSelectionWitness) -> String {
    format!(
        "{}@{}#{}",
        witness.stable_id, witness.revision_id, witness.content_witness
    )
}

fn selection_source_name(source: AutomationSelectionSource) -> &'static str {
    match source {
        AutomationSelectionSource::InvocationOverride => "invocation_override",
        AutomationSelectionSource::RepositorySelection => "repository_selection",
        AutomationSelectionSource::BootstrapDefault => "bootstrap_default",
    }
}

fn with_selection_source(error: MachineError, source: AutomationSelectionSource) -> MachineError {
    error.with_detail("selection_source", selection_source_name(source))
}

fn selection_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
) -> MachineError {
    MachineError::new(
        kind,
        message,
        matches!(kind, ErrorKind::StaleState | ErrorKind::Internal),
    )
    .with_detail("profile_selection_code", code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{AutomationActorKind, AutomationPolicyRevision, AutomationProducer};
    use std::{sync::mpsc, time::Duration};

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn actor() -> AutomationActor {
        AutomationActor {
            actor_id: id("human:profile-reviewer"),
            kind: AutomationActorKind::Human,
            display_name: Some("Profile Reviewer".into()),
        }
    }

    fn producer() -> AutomationProducer {
        AutomationProducer {
            tool_id: id("tool:test"),
            tool_version: id("1.0.0"),
            model_id: Some(id("model:test")),
            session_id: Some(id("session:test")),
        }
    }

    fn mutation(
        suffix: &str,
        time: &str,
        expected_current: Option<ProfileSelectionWitness>,
    ) -> ProfileSelectionMutation {
        ProfileSelectionMutation {
            revision_id: id(&format!("profile-selection-revision:{suffix}")),
            expected_current,
            recorded_at: id(time),
            actor: actor(),
            producer: producer(),
            reason: format!("Reviewed profile selection {suffix}"),
        }
    }

    fn custom_policy(
        project_id: &V6Identity,
        suffix: &str,
        expires_at: Option<&str>,
    ) -> AutomationPolicyRevision {
        let shipped = AutomationPolicyCatalog::shipped(project_id).unwrap();
        let mut custom = shipped
            .expand_profile(AutomationProfile::Solo)
            .unwrap()
            .policy;
        custom.policy_id = id(&format!("policy:custom:{suffix}"));
        custom.revision.stable_id = custom.policy_id.clone();
        custom.revision.revision_id = id(&format!("policy-revision:custom:{suffix}:1"));
        custom.revision.recorded_at = id("2026-07-28T20:00:00Z");
        custom.revision.content_witness = zero_witness();
        custom.expires_at = expires_at.map(id);
        custom.name = format!("Custom policy {suffix}");
        custom.rationale = format!("Exercise selection policy {suffix}");
        let governance = AutomationGovernanceRecord::Policy(custom.clone());
        custom.revision.content_witness = compute_automation_content_witness(&governance).unwrap();
        custom
    }

    #[test]
    fn set_reset_history_survives_restart_and_preserves_audit_witnesses() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested/profile.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();

        let set = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("one", "2026-07-28T21:00:00Z", None),
        )
        .unwrap();
        assert_eq!(set.before, None);
        assert_eq!(set.record.revision.recorded_by, actor());
        assert_eq!(set.record.rationale, "Reviewed profile selection one");
        apply_profile_selection_preview(&path, &catalog, &set, false).unwrap();

        let restarted = show_repository_profile(
            &path,
            &AutomationPolicyCatalog::shipped(&project_id).unwrap(),
            &project_id,
            &id("2026-07-28T21:30:00Z"),
        )
        .unwrap();
        assert_eq!(restarted.profile, AutomationProfile::Solo);
        assert_eq!(
            restarted.source,
            AutomationSelectionSource::RepositorySelection
        );
        assert_eq!(
            restarted.profile_definition,
            catalog
                .expand_profile(AutomationProfile::Solo)
                .unwrap()
                .definition
        );
        let clone_root = tempfile::tempdir().unwrap();
        let clone_path = clone_root.path().join("relocated/profile.jsonl");
        fs::create_dir_all(clone_path.parent().unwrap()).unwrap();
        fs::write(&clone_path, fs::read(&path).unwrap()).unwrap();
        let cloned = show_repository_profile(
            &clone_path,
            &AutomationPolicyCatalog::shipped(&project_id).unwrap(),
            &project_id,
            &id("2026-07-28T21:30:00Z"),
        )
        .unwrap();
        assert_eq!(cloned, restarted);

        let reset = preview_reset_profile(
            &path,
            &catalog,
            &project_id,
            mutation(
                "two",
                "2026-07-28T22:00:00Z",
                restarted.repository_selection,
            ),
        )
        .unwrap();
        assert_eq!(reset.before, Some(set.after.clone()));
        assert_eq!(
            reset.record.revision.previous_content_witness,
            Some(set.after.content_witness)
        );
        apply_profile_selection_preview(&path, &catalog, &reset, false).unwrap();

        let page = profile_selection_history(&path, 0, 50).unwrap();
        assert_eq!(page.total, 2);
        assert_eq!(page.items[0].profile_id, set.record.profile_id);
        assert_eq!(page.items[1].profile_id, reset.record.profile_id);
        assert_eq!(
            show_repository_profile(&path, &catalog, &project_id, &id("2026-07-28T23:00:00Z"))
                .unwrap()
                .profile,
            SAFE_BOOTSTRAP_PROFILE
        );
    }

    #[test]
    fn precedence_and_source_reporting_are_exact() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("profile.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let now = id("2026-07-28T23:00:00Z");

        let bootstrap =
            resolve_effective_profile(&path, &catalog, &project_id, None, &now).unwrap();
        assert_eq!(bootstrap.profile, AutomationProfile::Controlled);
        assert_eq!(
            bootstrap.source,
            AutomationSelectionSource::BootstrapDefault
        );

        let set = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("repository", "2026-07-28T21:00:00Z", None),
        )
        .unwrap();
        apply_profile_selection_preview(&path, &catalog, &set, false).unwrap();
        let repository =
            resolve_effective_profile(&path, &catalog, &project_id, None, &now).unwrap();
        assert_eq!(repository.profile, AutomationProfile::Solo);
        assert_eq!(
            repository.source,
            AutomationSelectionSource::RepositorySelection
        );

        let invocation = target_for_profile(&catalog, AutomationProfile::Segregated).unwrap();
        let overridden =
            resolve_effective_profile(&path, &catalog, &project_id, Some(&invocation), &now)
                .unwrap();
        assert_eq!(overridden.profile, AutomationProfile::Segregated);
        assert_eq!(
            overridden.source,
            AutomationSelectionSource::InvocationOverride
        );
    }

    #[test]
    fn invalid_higher_precedence_sources_never_fall_through() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("profile.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let now = id("2026-07-28T23:00:00Z");
        let set = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("repository", "2026-07-28T21:00:00Z", None),
        )
        .unwrap();
        apply_profile_selection_preview(&path, &catalog, &set, false).unwrap();

        let invalid_override = ProfileSelectionTarget {
            profile_id: id("profile:missing"),
            policy_revisions: target_for_profile(&catalog, AutomationProfile::Controlled)
                .unwrap()
                .policy_revisions,
        };
        let error =
            resolve_effective_profile(&path, &catalog, &project_id, Some(&invalid_override), &now)
                .unwrap_err();
        assert_eq!(error.details["selection_source"], "invocation_override");
        assert_eq!(
            error.details["profile_selection_code"],
            "profile_unavailable"
        );

        fs::write(&path, b"{\"not\":\"a selection\"}\n").unwrap();
        let error =
            resolve_effective_profile(&path, &catalog, &project_id, None, &now).unwrap_err();
        assert_eq!(error.details["profile_selection_code"], "decode_failed");

        fs::write(&path, b"# selection was removed incorrectly\n").unwrap();
        let error =
            resolve_effective_profile(&path, &catalog, &project_id, None, &now).unwrap_err();
        assert_eq!(
            error.details["profile_selection_code"],
            "empty_repository_selection"
        );
        assert_eq!(error.details["selection_source"], "repository_selection");
    }

    #[test]
    fn expired_additional_policy_fails_closed() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("profile.jsonl");
        let project_id = id("project:test");
        let custom = custom_policy(&project_id, "expired", Some("2026-07-28T22:00:00Z"));
        let catalog =
            AutomationPolicyCatalog::with_repository_policies(&project_id, vec![custom.clone()])
                .unwrap();
        let mut target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        target.policy_revisions.push(policy_witness(&custom));
        let error = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target,
            mutation("expired", "2026-07-28T23:00:00Z", None),
        )
        .unwrap_err();
        assert_eq!(
            error.details["profile_selection_code"],
            "policy_outside_validity"
        );
        assert_eq!(error.details["selection_source"], "repository_selection");
    }

    #[test]
    fn dry_run_is_mutation_free_and_stale_cas_is_rejected() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("profile.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let first = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("first", "2026-07-28T21:00:00Z", None),
        )
        .unwrap();
        let competing = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Collaborative).unwrap(),
            mutation("competing", "2026-07-28T21:00:01Z", None),
        )
        .unwrap();

        let dry = apply_profile_selection_preview(&path, &catalog, &first, true).unwrap();
        assert_eq!(dry.status, "dry_run");
        assert!(!path.exists());
        apply_profile_selection_preview(&path, &catalog, &competing, false).unwrap();
        let error = apply_profile_selection_preview(&path, &catalog, &first, false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(error.details["profile_selection_code"], "stale_source");

        let catalog_path = root.path().join("catalog-drift.jsonl");
        let catalog_preview = preview_set_profile(
            &catalog_path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("catalog-drift", "2026-07-28T22:00:00Z", None),
        )
        .unwrap();
        let expanded_catalog = AutomationPolicyCatalog::with_repository_policies(
            &project_id,
            vec![custom_policy(&project_id, "catalog-drift", None)],
        )
        .unwrap();
        let error = apply_profile_selection_preview(
            &catalog_path,
            &expanded_catalog,
            &catalog_preview,
            false,
        )
        .unwrap_err();
        assert_eq!(error.details["profile_selection_code"], "stale_catalog");
    }

    #[test]
    fn retry_is_idempotent_and_reports_the_current_catalog_witness() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("profile.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let preview = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("retry", "2026-07-28T21:00:00Z", None),
        )
        .unwrap();
        apply_profile_selection_preview(&path, &catalog, &preview, false).unwrap();
        let retained = fs::read(&path).unwrap();

        let expanded_catalog = AutomationPolicyCatalog::with_repository_policies(
            &project_id,
            vec![custom_policy(&project_id, "unrelated", None)],
        )
        .unwrap();
        assert_ne!(
            expanded_catalog.catalog_witness(),
            catalog.catalog_witness()
        );
        let resolved = resolve_effective_profile(
            &path,
            &expanded_catalog,
            &project_id,
            None,
            &id("2026-07-28T23:00:00Z"),
        )
        .unwrap();
        assert_eq!(resolved.profile, AutomationProfile::Solo);
        assert_eq!(
            resolved.catalog_witness,
            *expanded_catalog.catalog_witness()
        );
        let retry =
            apply_profile_selection_preview(&path, &expanded_catalog, &preview, false).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(retry.catalog_witness, *expanded_catalog.catalog_witness());
        assert_eq!(fs::read(&path).unwrap(), retained);

        let later = preview_set_profile(
            &path,
            &expanded_catalog,
            &project_id,
            target_for_profile(&expanded_catalog, AutomationProfile::Collaborative).unwrap(),
            mutation("later", "2026-07-28T22:00:00Z", Some(preview.after.clone())),
        )
        .unwrap();
        apply_profile_selection_preview(&path, &expanded_catalog, &later, false).unwrap();
        let stale_retry =
            apply_profile_selection_preview(&path, &expanded_catalog, &preview, false).unwrap_err();
        assert_eq!(stale_retry.kind, ErrorKind::StaleState);
        assert_eq!(
            stale_retry.details["profile_selection_code"],
            "applied_revision_not_current"
        );
    }

    #[test]
    fn wrong_project_catalog_never_bootstraps_or_overrides() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("missing-profile.jsonl");
        let project_id = id("project:expected");
        let wrong_project = id("project:wrong");
        let catalog = AutomationPolicyCatalog::shipped(&wrong_project).unwrap();
        let override_target = target_for_profile(&catalog, AutomationProfile::Solo).unwrap();
        for invocation_override in [None, Some(&override_target)] {
            let error = resolve_effective_profile(
                &path,
                &catalog,
                &project_id,
                invocation_override,
                &id("2026-07-28T23:00:00Z"),
            )
            .unwrap_err();
            assert_eq!(
                error.details["profile_selection_code"],
                "catalog_project_mismatch"
            );
        }
        assert!(!path.exists());
    }

    #[test]
    fn apply_holds_lock_and_concurrent_cas_has_one_winner() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("profile.jsonl");
        let project_id = id("project:test");
        let catalog = AutomationPolicyCatalog::shipped(&project_id).unwrap();
        let held_preview = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Solo).unwrap(),
            mutation("held", "2026-07-28T21:00:00Z", None),
        )
        .unwrap();
        let lock = acquire_selection_store_lock(&path).unwrap();
        let thread_path = path.clone();
        let thread_catalog = catalog.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            result_tx
                .send(apply_profile_selection_preview(
                    &thread_path,
                    &thread_catalog,
                    &held_preview,
                    false,
                ))
                .unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            result_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));
        drop(lock);
        assert_eq!(
            result_rx
                .recv_timeout(Duration::from_secs(2))
                .unwrap()
                .unwrap()
                .status,
            "applied"
        );
        worker.join().unwrap();

        let head =
            show_repository_profile(&path, &catalog, &project_id, &id("2026-07-28T23:00:00Z"))
                .unwrap()
                .repository_selection;
        let left = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Collaborative).unwrap(),
            mutation("left", "2026-07-28T22:00:00Z", head.clone()),
        )
        .unwrap();
        let right = preview_set_profile(
            &path,
            &catalog,
            &project_id,
            target_for_profile(&catalog, AutomationProfile::Segregated).unwrap(),
            mutation("right", "2026-07-28T22:00:01Z", head),
        )
        .unwrap();
        let left_path = path.clone();
        let right_path = path.clone();
        let left_catalog = catalog.clone();
        let right_catalog = catalog.clone();
        let left_worker = std::thread::spawn(move || {
            apply_profile_selection_preview(&left_path, &left_catalog, &left, false)
        });
        let right_worker = std::thread::spawn(move || {
            apply_profile_selection_preview(&right_path, &right_catalog, &right, false)
        });
        let results = [left_worker.join().unwrap(), right_worker.join().unwrap()];
        assert_eq!(results.iter().filter(|result| result.is_ok()).count(), 1);
        assert_eq!(
            results
                .iter()
                .filter_map(|result| result.as_ref().err())
                .filter(|error| error.kind == ErrorKind::StaleState)
                .count(),
            1
        );
        assert_eq!(profile_selection_history(&path, 0, 50).unwrap().total, 2);
    }
}
