//! Repository-local append-only persistence for custom automation policies.

use std::{
    ffi::OsString,
    fs::{self, File, OpenOptions},
    io,
    path::{Path, PathBuf},
};

use elements_schema::{
    AutomationDefinitionLifecycle, AutomationGovernanceRecord, AutomationPolicyRevision,
    AutomationPolicyWitness, ContentWitness, V6Identity, encode_automation_governance_record,
};
use serde::Serialize;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    governance_contracts::decode_automation_governance_jsonl,
    policy_catalog::{AutomationPolicyCatalog, PolicyLifecycleChange},
};

/// Default repository-local stream of custom policy revisions.
pub const DEFAULT_POLICY_CATALOG_STORE: &str = ".elements/elements.automation-policies.jsonl";
const MAX_HISTORICAL_POLICY_STORE_BYTES: usize = 64 * 1024 * 1024;
const MAX_HISTORICAL_POLICY_REVISIONS: usize = 16_384;

/// Reviewable exact append to the repository-owned policy stream.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PolicyCatalogMutationPreview {
    pub operation: &'static str,
    pub project_id: V6Identity,
    pub policy_id: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub previous_policy: Option<AutomationPolicyWitness>,
    pub source_content_witness: ContentWitness,
    pub catalog_witness_before: ContentWitness,
    pub catalog_witness_after: ContentWitness,
    pub proposal_digest: ContentWitness,
    pub record: AutomationPolicyRevision,
    /// Exact canonical bytes appended after an optional separating newline.
    pub append_jsonl: String,
}

/// Result of a dry run, successful append, or idempotent retry.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PolicyCatalogApplyResponse {
    pub status: &'static str,
    pub dry_run: bool,
    pub policy: AutomationPolicyWitness,
    pub proposal_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub catalog_witness: ContentWitness,
    pub byte_count: usize,
}

/// Loads the shipped catalog plus every repository-owned policy revision.
///
/// A missing repository store is equivalent to an empty custom-policy stream;
/// malformed or non-policy records fail closed.
///
/// # Errors
///
/// Returns a typed failure for unreadable or malformed JSONL, invalid policy
/// history, or collisions with immutable built-in identities.
pub fn load_policy_catalog(
    path: &Path,
    project_id: &V6Identity,
) -> Result<AutomationPolicyCatalog, MachineError> {
    LoadedPolicyStore::read(path)?.catalog(project_id)
}

/// Loads the exact catalog visible at one retained source-byte witness.
///
/// The witness must identify the complete store, the empty prehistory, or the
/// exact byte prefix immediately before a retained canonical policy revision.
/// This is used to reconstruct sealed plans after their policy mutation has
/// already been retained; it never treats a later catalog head as historical
/// input.
///
/// # Errors
///
/// Rejects oversized histories, malformed policy streams, and source
/// witnesses that do not identify one exact retained prefix.
pub(crate) fn load_policy_catalog_at_source_witness(
    path: &Path,
    project_id: &V6Identity,
    expected_source: &ContentWitness,
) -> Result<AutomationPolicyCatalog, MachineError> {
    let loaded = LoadedPolicyStore::read(path)?;
    if loaded.bytes.len() > MAX_HISTORICAL_POLICY_STORE_BYTES
        || loaded.policies.len() > MAX_HISTORICAL_POLICY_REVISIONS
    {
        return Err(policy_store_error(
            ErrorKind::InvalidInput,
            "historical_source_limit",
            "policy history exceeds the bounded reconstruction limit",
        ));
    }
    let text = std::str::from_utf8(&loaded.bytes).map_err(|error| {
        policy_store_error(
            ErrorKind::InvalidInput,
            "invalid_utf8",
            format!("custom policy store is not UTF-8: {error}"),
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(b"elements.automation-policy-store.source/1\0");
    let mut policy_count = 0usize;
    for line in text.split_inclusive('\n') {
        let trimmed = line.trim();
        if !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//") {
            let candidate = ContentWitness::new(format!("sha256:{:x}", digest.clone().finalize()))
                .expect("SHA-256 formatter always produces a valid content witness");
            if candidate == *expected_source {
                return loaded.catalog_prefix(project_id, policy_count);
            }
            policy_count = policy_count.saturating_add(1);
        }
        digest.update(line.as_bytes());
    }
    let complete = ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("SHA-256 formatter always produces a valid content witness");
    if complete == *expected_source {
        return loaded.catalog(project_id);
    }
    Err(policy_store_error(
        ErrorKind::StaleState,
        "historical_source_missing",
        "policy source witness does not identify an exact retained history prefix",
    )
    .with_detail("expected_source_witness", expected_source.to_string())
    .with_detail("current_source_witness", complete.to_string()))
}

/// Previews the first immutable revision of a repository-owned policy.
///
/// # Errors
///
/// Rejects malformed repository history, built-in or existing policy
/// identities, non-initial revisions, and invalid governance records.
pub fn preview_custom_policy(
    path: &Path,
    project_id: &V6Identity,
    policy: AutomationPolicyRevision,
) -> Result<PolicyCatalogMutationPreview, MachineError> {
    let loaded = LoadedPolicyStore::read(path)?;
    if let Some(index) = loaded.revision_index(&policy.revision.revision_id) {
        if loaded.policies[index] != policy {
            return Err(revision_collision(&policy.revision.revision_id));
        }
        return reconstruct_retained_preview(
            &loaded,
            index,
            "add_custom",
            project_id,
            None,
            policy,
        );
    }
    let mut catalog = loaded.catalog(project_id)?;
    let before = catalog.catalog_witness().clone();
    catalog.add_custom(policy.clone())?;
    let after = catalog.catalog_witness().clone();
    build_preview(
        "add_custom",
        project_id,
        &loaded.bytes,
        before,
        after,
        None,
        policy,
    )
}

/// Previews a lifecycle revision using exact current-policy compare-and-set.
///
/// # Errors
///
/// Rejects malformed repository history, built-in or missing policies, stale
/// current witnesses, invalid transitions, and revision-identity collisions.
pub fn preview_policy_transition(
    path: &Path,
    project_id: &V6Identity,
    change: PolicyLifecycleChange,
) -> Result<PolicyCatalogMutationPreview, MachineError> {
    let loaded = LoadedPolicyStore::read(path)?;
    if let Some(index) = loaded.revision_index(&change.revision_id) {
        let mut catalog = loaded.catalog_prefix(project_id, index)?;
        let previous = catalog
            .current(change.policy_id.as_str())
            .map(|entry| policy_witness(&entry.policy));
        let operation = lifecycle_operation(change.target);
        let policy_id = change.policy_id.clone();
        catalog.transition(change)?;
        let record = catalog
            .current(policy_id.as_str())
            .ok_or_else(|| {
                policy_store_error(
                    ErrorKind::Internal,
                    "transition_result_missing",
                    "successful transition did not retain a current revision",
                )
            })?
            .policy
            .clone();
        if record != loaded.policies[index] {
            return Err(revision_collision(&record.revision.revision_id));
        }
        return reconstruct_retained_preview(
            &loaded, index, operation, project_id, previous, record,
        );
    }
    let mut catalog = loaded.catalog(project_id)?;
    let before = catalog.catalog_witness().clone();
    let policy_id = change.policy_id.clone();
    let operation = lifecycle_operation(change.target);
    let previous = catalog
        .current(policy_id.as_str())
        .map(|entry| policy_witness(&entry.policy));
    catalog.transition(change)?;
    let record = catalog
        .current(policy_id.as_str())
        .ok_or_else(|| {
            policy_store_error(
                ErrorKind::Internal,
                "transition_result_missing",
                "successful transition did not retain a current revision",
            )
            .with_detail("policy_id", policy_id.to_string())
        })?
        .policy
        .clone();
    let after = catalog.catalog_witness().clone();
    build_preview(
        operation,
        project_id,
        &loaded.bytes,
        before,
        after,
        previous,
        record,
    )
}

/// Applies an exact policy preview atomically, performs a mutation-free dry
/// run, or reports an unchanged successful retry.
///
/// # Errors
///
/// Rejects a tampered preview, stale source/catalog/current witnesses,
/// conflicting revision identity, invalid prospective history, or durable I/O
/// failure.
pub fn apply_policy_preview(
    path: &Path,
    preview: &PolicyCatalogMutationPreview,
    dry_run: bool,
) -> Result<PolicyCatalogApplyResponse, MachineError> {
    verify_preview(preview)?;
    let _store_lock = if dry_run {
        None
    } else {
        Some(acquire_policy_store_lock(path)?)
    };
    let loaded = LoadedPolicyStore::read(path)?;
    if let Some(index) = loaded.revision_index(&preview.record.revision.revision_id) {
        let existing = &loaded.policies[index];
        if existing == &preview.record {
            let source = loaded.source_through(index)?;
            let catalog = loaded.catalog_prefix(&preview.project_id, index.saturating_add(1))?;
            return Ok(apply_response(
                "already_applied",
                dry_run,
                preview,
                source.len(),
                source_witness(source),
                catalog.catalog_witness().clone(),
            ));
        }
        return Err(policy_store_error(
            ErrorKind::Conflict,
            "revision_id_collision",
            "policy revision identity is retained with different content",
        )
        .with_detail(
            "revision_id",
            preview.record.revision.revision_id.to_string(),
        ));
    }

    let actual_source = source_witness(&loaded.bytes);
    if actual_source != preview.source_content_witness {
        return Err(policy_store_error(
            ErrorKind::StaleState,
            "stale_source",
            "policy preview was built from different repository policy bytes",
        )
        .with_detail(
            "expected_source_witness",
            preview.source_content_witness.to_string(),
        )
        .with_detail("actual_source_witness", actual_source.to_string()));
    }

    let mut catalog = loaded.catalog(&preview.project_id)?;
    if catalog.catalog_witness() != &preview.catalog_witness_before {
        return Err(policy_store_error(
            ErrorKind::StaleState,
            "stale_catalog",
            "policy preview was built from a different effective catalog",
        )
        .with_detail(
            "expected_catalog_witness",
            preview.catalog_witness_before.to_string(),
        )
        .with_detail(
            "actual_catalog_witness",
            catalog.catalog_witness().to_string(),
        ));
    }
    verify_current_policy(&catalog, preview)?;
    apply_to_catalog(&mut catalog, preview)?;
    if catalog.catalog_witness() != &preview.catalog_witness_after {
        return Err(policy_store_error(
            ErrorKind::InvalidInput,
            "catalog_witness_mismatch",
            "policy preview does not produce its declared catalog witness",
        )
        .with_detail(
            "expected_catalog_witness",
            preview.catalog_witness_after.to_string(),
        )
        .with_detail(
            "actual_catalog_witness",
            catalog.catalog_witness().to_string(),
        ));
    }

    let mut bytes = loaded.bytes;
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(preview.append_jsonl.as_bytes());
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

fn acquire_policy_store_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent).map_err(|error| {
        policy_store_error(
            ErrorKind::Internal,
            "lock_directory_failed",
            format!(
                "create policy store lock directory {}: {error}",
                parent.display()
            ),
        )
    })?;
    let mut lock_name = path
        .file_name()
        .map_or_else(|| OsString::from("automation-policies"), OsString::from);
    lock_name.push(".lock");
    let lock_path: PathBuf = parent.join(lock_name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| {
            policy_store_error(
                ErrorKind::Internal,
                "lock_open_failed",
                format!("open policy store lock {}: {error}", lock_path.display()),
            )
        })?;
    file.lock().map_err(|error| {
        policy_store_error(
            ErrorKind::Internal,
            "lock_failed",
            format!("lock policy store {}: {error}", lock_path.display()),
        )
    })?;
    Ok(file)
}

fn build_preview(
    operation: &'static str,
    project_id: &V6Identity,
    source: &[u8],
    catalog_witness_before: ContentWitness,
    catalog_witness_after: ContentWitness,
    previous_policy: Option<AutomationPolicyWitness>,
    record: AutomationPolicyRevision,
) -> Result<PolicyCatalogMutationPreview, MachineError> {
    let append_jsonl = canonical_append(&record)?;
    let mut preview = PolicyCatalogMutationPreview {
        operation,
        project_id: project_id.clone(),
        policy_id: record.policy_id.clone(),
        previous_policy,
        source_content_witness: source_witness(source),
        catalog_witness_before,
        catalog_witness_after,
        proposal_digest: zero_witness(),
        record,
        append_jsonl,
    };
    preview.proposal_digest = preview_digest(&preview)?;
    Ok(preview)
}

fn reconstruct_retained_preview(
    loaded: &LoadedPolicyStore,
    index: usize,
    operation: &'static str,
    project_id: &V6Identity,
    previous_policy: Option<AutomationPolicyWitness>,
    record: AutomationPolicyRevision,
) -> Result<PolicyCatalogMutationPreview, MachineError> {
    let source = loaded.source_prefix(index)?;
    let before = loaded
        .catalog_prefix(project_id, index)?
        .catalog_witness()
        .clone();
    let after = loaded
        .catalog_prefix(project_id, index.saturating_add(1))?
        .catalog_witness()
        .clone();
    build_preview(
        operation,
        project_id,
        source,
        before,
        after,
        previous_policy,
        record,
    )
}

fn verify_preview(preview: &PolicyCatalogMutationPreview) -> Result<(), MachineError> {
    let expected_digest = preview_digest(preview)?;
    if expected_digest != preview.proposal_digest {
        return Err(policy_store_error(
            ErrorKind::InvalidInput,
            "proposal_digest_mismatch",
            "policy proposal digest does not match its mutation",
        )
        .with_detail("expected_proposal_digest", expected_digest.to_string())
        .with_detail(
            "actual_proposal_digest",
            preview.proposal_digest.to_string(),
        ));
    }
    let expected_append = canonical_append(&preview.record)?;
    if expected_append != preview.append_jsonl {
        return Err(policy_store_error(
            ErrorKind::InvalidInput,
            "append_bytes_mismatch",
            "policy append bytes do not match the canonical preview record",
        ));
    }
    if preview.policy_id != preview.record.policy_id {
        return Err(policy_store_error(
            ErrorKind::InvalidInput,
            "policy_id_mismatch",
            "policy preview identity does not match its record",
        ));
    }
    Ok(())
}

fn verify_current_policy(
    catalog: &AutomationPolicyCatalog,
    preview: &PolicyCatalogMutationPreview,
) -> Result<(), MachineError> {
    match (
        &preview.previous_policy,
        catalog.current(preview.policy_id.as_str()),
    ) {
        (None, None) => Ok(()),
        (Some(expected), Some(actual)) if policy_witness(&actual.policy) == *expected => Ok(()),
        (expected, actual) => Err(policy_store_error(
            ErrorKind::StaleState,
            "stale_policy_revision",
            "policy current revision changed after preview",
        )
        .with_detail(
            "expected_policy_witness",
            expected
                .as_ref()
                .map_or_else(|| "missing".into(), witness_string),
        )
        .with_detail(
            "actual_policy_witness",
            actual.map_or_else(
                || "missing".into(),
                |entry| witness_string(&policy_witness(&entry.policy)),
            ),
        )),
    }
}

fn apply_to_catalog(
    catalog: &mut AutomationPolicyCatalog,
    preview: &PolicyCatalogMutationPreview,
) -> Result<(), MachineError> {
    match &preview.previous_policy {
        None => {
            catalog.add_custom(preview.record.clone())?;
        }
        Some(previous) => {
            catalog.transition(PolicyLifecycleChange {
                policy_id: preview.record.policy_id.clone(),
                revision_id: preview.record.revision.revision_id.clone(),
                expected_current: previous.clone(),
                target: preview.record.lifecycle,
                recorded_at: preview.record.revision.recorded_at.clone(),
                actor: preview.record.revision.recorded_by.clone(),
                producer: preview.record.revision.producer.clone(),
                rationale: preview.record.rationale.clone(),
            })?;
            let actual = catalog.current(preview.policy_id.as_str()).ok_or_else(|| {
                policy_store_error(
                    ErrorKind::Internal,
                    "transition_result_missing",
                    "successful transition did not retain a current policy",
                )
                .with_detail("policy_id", preview.policy_id.to_string())
            })?;
            if actual.policy != preview.record {
                return Err(policy_store_error(
                    ErrorKind::InvalidInput,
                    "transition_record_mismatch",
                    "policy preview record is not the canonical lifecycle transition",
                ));
            }
        }
    }
    Ok(())
}

fn canonical_append(record: &AutomationPolicyRevision) -> Result<String, MachineError> {
    let mut encoded =
        encode_automation_governance_record(&AutomationGovernanceRecord::Policy(record.clone()))
            .map_err(|error| {
                policy_store_error(
                    ErrorKind::Internal,
                    "serialize_failed",
                    format!("serialize custom policy revision: {error}"),
                )
            })?;
    encoded.push('\n');
    Ok(encoded)
}

fn preview_digest(preview: &PolicyCatalogMutationPreview) -> Result<ContentWitness, MachineError> {
    #[derive(Serialize)]
    struct DigestInput<'a> {
        operation: &'a str,
        project_id: &'a V6Identity,
        policy_id: &'a V6Identity,
        previous_policy: &'a Option<AutomationPolicyWitness>,
        source_content_witness: &'a ContentWitness,
        catalog_witness_before: &'a ContentWitness,
        catalog_witness_after: &'a ContentWitness,
        record: &'a AutomationPolicyRevision,
        append_jsonl: &'a str,
    }
    let input = DigestInput {
        operation: preview.operation,
        project_id: &preview.project_id,
        policy_id: &preview.policy_id,
        previous_policy: &preview.previous_policy,
        source_content_witness: &preview.source_content_witness,
        catalog_witness_before: &preview.catalog_witness_before,
        catalog_witness_after: &preview.catalog_witness_after,
        record: &preview.record,
        append_jsonl: &preview.append_jsonl,
    };
    let bytes = serde_json::to_vec(&input).map_err(|error| {
        policy_store_error(
            ErrorKind::Internal,
            "digest_failed",
            format!("serialize policy proposal digest: {error}"),
        )
    })?;
    Ok(domain_witness(
        b"elements.automation-policy-store.preview/1\0",
        &bytes,
    ))
}

fn source_witness(bytes: &[u8]) -> ContentWitness {
    domain_witness(b"elements.automation-policy-store.source/1\0", bytes)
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

fn policy_witness(policy: &AutomationPolicyRevision) -> AutomationPolicyWitness {
    AutomationPolicyWitness {
        policy_id: policy.policy_id.clone(),
        revision_id: policy.revision.revision_id.clone(),
        content_witness: policy.revision.content_witness.clone(),
    }
}

fn witness_string(witness: &AutomationPolicyWitness) -> String {
    format!(
        "{}@{}#{}",
        witness.policy_id, witness.revision_id, witness.content_witness
    )
}

const fn lifecycle_operation(lifecycle: AutomationDefinitionLifecycle) -> &'static str {
    match lifecycle {
        AutomationDefinitionLifecycle::Proposed => "propose",
        AutomationDefinitionLifecycle::Active => "activate",
        AutomationDefinitionLifecycle::Deprecated => "deprecate",
        AutomationDefinitionLifecycle::Withdrawn => "withdraw",
        AutomationDefinitionLifecycle::Superseded => "supersede",
    }
}

fn apply_response(
    status: &'static str,
    dry_run: bool,
    preview: &PolicyCatalogMutationPreview,
    byte_count: usize,
    source_after: ContentWitness,
    catalog_witness: ContentWitness,
) -> PolicyCatalogApplyResponse {
    PolicyCatalogApplyResponse {
        status,
        dry_run,
        policy: policy_witness(&preview.record),
        proposal_digest: preview.proposal_digest.clone(),
        source_content_witness_before: preview.source_content_witness.clone(),
        source_content_witness_after: source_after,
        catalog_witness,
        byte_count,
    }
}

struct LoadedPolicyStore {
    bytes: Vec<u8>,
    policies: Vec<AutomationPolicyRevision>,
}

impl LoadedPolicyStore {
    fn read(path: &Path) -> Result<Self, MachineError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
            Err(error) => {
                return Err(policy_store_error(
                    ErrorKind::Internal,
                    "read_failed",
                    format!("read custom policy store {}: {error}", path.display()),
                )
                .with_detail("path", path.display().to_string()));
            }
        };
        let text = std::str::from_utf8(&bytes).map_err(|error| {
            policy_store_error(
                ErrorKind::InvalidInput,
                "invalid_utf8",
                format!("custom policy store is not UTF-8: {error}"),
            )
            .with_detail("path", path.display().to_string())
        })?;
        let records = decode_automation_governance_jsonl(text)?;
        let mut policies = Vec::with_capacity(records.len());
        for (record_index, record) in records.into_iter().enumerate() {
            let AutomationGovernanceRecord::Policy(policy) = record else {
                return Err(policy_store_error(
                    ErrorKind::InvalidInput,
                    "wrong_record_type",
                    "custom policy store may contain only automation policy revisions",
                )
                .with_detail("record_index", record_index.to_string())
                .with_detail("path", path.display().to_string()));
            };
            policies.push(policy);
        }
        Ok(Self { bytes, policies })
    }

    fn catalog(&self, project_id: &V6Identity) -> Result<AutomationPolicyCatalog, MachineError> {
        AutomationPolicyCatalog::with_repository_policies(project_id, self.policies.clone())
    }

    fn catalog_prefix(
        &self,
        project_id: &V6Identity,
        end: usize,
    ) -> Result<AutomationPolicyCatalog, MachineError> {
        AutomationPolicyCatalog::with_repository_policies(project_id, self.policies[..end].to_vec())
    }

    fn revision_index(&self, revision_id: &V6Identity) -> Option<usize> {
        self.policies
            .iter()
            .position(|policy| policy.revision.revision_id == *revision_id)
    }

    fn source_prefix(&self, index: usize) -> Result<&[u8], MachineError> {
        let (start, _) = self.canonical_span(index)?;
        Ok(&self.bytes[..start])
    }

    fn source_through(&self, index: usize) -> Result<&[u8], MachineError> {
        let (_, end) = self.canonical_span(index)?;
        Ok(&self.bytes[..end])
    }

    fn canonical_span(&self, index: usize) -> Result<(usize, usize), MachineError> {
        let append = canonical_append(&self.policies[index])?;
        let needle = append.as_bytes();
        let start = self
            .bytes
            .windows(needle.len())
            .enumerate()
            .find_map(|(start, window)| {
                (window == needle && (start == 0 || self.bytes[start - 1] == b'\n'))
                    .then_some(start)
            })
            .ok_or_else(|| {
                policy_store_error(
                    ErrorKind::Conflict,
                    "revision_id_collision",
                    "retained policy revision does not use its exact canonical append bytes",
                )
                .with_detail(
                    "revision_id",
                    self.policies[index].revision.revision_id.to_string(),
                )
            })?;
        Ok((start, start.saturating_add(needle.len())))
    }
}

fn revision_collision(revision_id: &V6Identity) -> MachineError {
    policy_store_error(
        ErrorKind::Conflict,
        "revision_id_collision",
        "policy revision identity is retained with different content",
    )
    .with_detail("revision_id", revision_id.to_string())
}

fn policy_store_error(
    kind: ErrorKind,
    code: &'static str,
    message: impl Into<String>,
) -> MachineError {
    MachineError::new(
        kind,
        message,
        matches!(kind, ErrorKind::StaleState | ErrorKind::Internal),
    )
    .with_detail("policy_store_code", code)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{
        AutomationActor, AutomationActorKind, AutomationGovernanceRecord, AutomationProducer,
        compute_automation_content_witness,
    };
    use std::{sync::mpsc, time::Duration};

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn custom_policy(project_id: &V6Identity, suffix: &str) -> AutomationPolicyRevision {
        let catalog = AutomationPolicyCatalog::shipped(project_id).unwrap();
        let mut policy = catalog
            .expand_profile(crate::policy_catalog::AutomationProfile::Solo)
            .unwrap()
            .policy;
        policy.policy_id = id(&format!("policy:custom:{suffix}"));
        policy.revision.stable_id = policy.policy_id.clone();
        policy.revision.revision_id = id(&format!("policy-revision:custom:{suffix}:1"));
        policy.revision.previous_revision_id = None;
        policy.revision.previous_content_witness = None;
        policy.revision.recorded_at = id("2026-07-28T21:00:00Z");
        policy.revision.recorded_by = actor("agent:author");
        policy.revision.producer = producer();
        policy.revision.content_witness = zero_witness();
        policy.name = format!("Custom {suffix}");
        policy.precedence = 500;
        policy.supersedes = None;
        policy.rationale = format!("Custom policy {suffix}");
        restamp(&mut policy);
        policy
    }

    fn actor(value: &str) -> AutomationActor {
        AutomationActor {
            actor_id: id(value),
            kind: AutomationActorKind::Agent,
            display_name: None,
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

    fn restamp(policy: &mut AutomationPolicyRevision) {
        let record = AutomationGovernanceRecord::Policy(policy.clone());
        policy.revision.content_witness = compute_automation_content_witness(&record).unwrap();
    }

    fn transition(
        policy: &AutomationPolicyRevision,
        lifecycle: AutomationDefinitionLifecycle,
    ) -> PolicyLifecycleChange {
        PolicyLifecycleChange {
            policy_id: policy.policy_id.clone(),
            revision_id: id(&format!(
                "policy-revision:custom:{}:2",
                policy
                    .policy_id
                    .as_str()
                    .trim_start_matches("policy:custom:")
            )),
            expected_current: policy_witness(policy),
            target: lifecycle,
            recorded_at: id("2026-07-28T22:00:00Z"),
            actor: actor("human:reviewer"),
            producer: producer(),
            rationale: "Reviewed lifecycle transition".into(),
        }
    }

    #[test]
    fn add_dry_run_apply_retry_and_prior_bytes_are_preserved() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("nested/policies.jsonl");
        let project_id = id("project:test");
        let policy = custom_policy(&project_id, "one");
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(&path, b"# retained repository policy header").unwrap();
        let before = fs::read(&path).unwrap();

        let preview = preview_custom_policy(&path, &project_id, policy.clone()).unwrap();
        let dry_run = apply_policy_preview(&path, &preview, true).unwrap();
        assert_eq!(dry_run.status, "dry_run");
        assert!(dry_run.dry_run);
        assert_eq!(fs::read(&path).unwrap(), before);

        let applied = apply_policy_preview(&path, &preview, false).unwrap();
        assert_eq!(applied.status, "applied");
        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(&before));
        assert_eq!(
            bytes.strip_prefix(before.as_slice()).unwrap(),
            format!("\n{}", preview.append_jsonl).as_bytes()
        );

        let retry = apply_policy_preview(&path, &preview, false).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(fs::read(&path).unwrap(), bytes);
        assert_eq!(LoadedPolicyStore::read(&path).unwrap().policies, [policy]);
        assert_eq!(
            load_policy_catalog(&path, &project_id)
                .unwrap()
                .current("policy:custom:one")
                .unwrap()
                .policy
                .revision
                .revision,
            1
        );
    }

    #[test]
    fn lifecycle_transition_appends_and_retains_the_initial_revision() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policies.jsonl");
        let project_id = id("project:test");
        let policy = custom_policy(&project_id, "lifecycle");
        let add = preview_custom_policy(&path, &project_id, policy.clone()).unwrap();
        apply_policy_preview(&path, &add, false).unwrap();
        let before_transition = fs::read(&path).unwrap();

        let preview = preview_policy_transition(
            &path,
            &project_id,
            transition(&policy, AutomationDefinitionLifecycle::Deprecated),
        )
        .unwrap();
        assert_eq!(preview.previous_policy, Some(policy_witness(&policy)));
        apply_policy_preview(&path, &preview, false).unwrap();

        let bytes = fs::read(&path).unwrap();
        assert!(bytes.starts_with(&before_transition));
        let loaded = LoadedPolicyStore::read(&path).unwrap();
        assert_eq!(loaded.policies.len(), 2);
        assert_eq!(loaded.policies[0], policy);
        assert_eq!(
            loaded.policies[1].lifecycle,
            AutomationDefinitionLifecycle::Deprecated
        );
        assert_eq!(
            loaded.policies[1].revision.previous_revision_id,
            Some(loaded.policies[0].revision.revision_id.clone())
        );
        assert_eq!(
            loaded.policies[1].revision.previous_content_witness,
            Some(loaded.policies[0].revision.content_witness.clone())
        );
    }

    #[test]
    fn retained_add_reconstructs_the_exact_preview_after_later_appends() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policies.jsonl");
        let project_id = id("project:test");
        let policy = custom_policy(&project_id, "reconstruct-add");
        let original = preview_custom_policy(&path, &project_id, policy.clone()).unwrap();
        let original_application = apply_policy_preview(&path, &original, false).unwrap();

        let later_policy = custom_policy(&project_id, "later-add");
        let later = preview_custom_policy(&path, &project_id, later_policy).unwrap();
        apply_policy_preview(&path, &later, false).unwrap();

        let reconstructed = preview_custom_policy(&path, &project_id, policy.clone()).unwrap();
        assert_eq!(reconstructed, original);
        let retry = apply_policy_preview(&path, &reconstructed, false).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert_eq!(retry.byte_count, original_application.byte_count);
        assert_eq!(
            retry.source_content_witness_after,
            original_application.source_content_witness_after
        );
        assert_eq!(retry.catalog_witness, original_application.catalog_witness);

        let mut conflicting = policy;
        conflicting.name = "Conflicting retained add".into();
        conflicting.revision.content_witness = zero_witness();
        restamp(&mut conflicting);
        let error = preview_custom_policy(&path, &project_id, conflicting).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(error.details["policy_store_code"], "revision_id_collision");
    }

    #[test]
    fn retained_transition_reconstructs_the_exact_preview_after_later_appends() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policies.jsonl");
        let project_id = id("project:test");
        let policy = custom_policy(&project_id, "reconstruct-transition");
        let add = preview_custom_policy(&path, &project_id, policy.clone()).unwrap();
        apply_policy_preview(&path, &add, false).unwrap();

        let change = transition(&policy, AutomationDefinitionLifecycle::Deprecated);
        let original = preview_policy_transition(&path, &project_id, change.clone()).unwrap();
        apply_policy_preview(&path, &original, false).unwrap();

        let later_policy = custom_policy(&project_id, "later-transition");
        let later = preview_custom_policy(&path, &project_id, later_policy).unwrap();
        apply_policy_preview(&path, &later, false).unwrap();

        let reconstructed = preview_policy_transition(&path, &project_id, change.clone()).unwrap();
        assert_eq!(reconstructed, original);

        let mut conflicting = change;
        conflicting.rationale = "Different retained transition".into();
        let error = preview_policy_transition(&path, &project_id, conflicting).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(error.details["policy_store_code"], "revision_id_collision");
    }

    #[test]
    fn historical_catalog_resolution_uses_exact_bounded_source_prefix() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policies.jsonl");
        let project_id = id("project:test");
        let original_catalog = load_policy_catalog(&path, &project_id).unwrap();
        let first = preview_custom_policy(
            &path,
            &project_id,
            custom_policy(&project_id, "historical-first"),
        )
        .unwrap();
        apply_policy_preview(&path, &first, false).unwrap();
        let second = preview_custom_policy(
            &path,
            &project_id,
            custom_policy(&project_id, "historical-second"),
        )
        .unwrap();
        apply_policy_preview(&path, &second, false).unwrap();

        let reconstructed = load_policy_catalog_at_source_witness(
            &path,
            &project_id,
            &first.source_content_witness,
        )
        .unwrap();
        assert_eq!(
            reconstructed.catalog_witness(),
            original_catalog.catalog_witness()
        );
        assert!(
            reconstructed
                .show("policy:custom:historical-first")
                .is_err()
        );

        let error =
            load_policy_catalog_at_source_witness(&path, &project_id, &zero_witness()).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(
            error.details["policy_store_code"],
            "historical_source_missing"
        );
    }

    #[test]
    fn stale_tampered_and_revision_collision_previews_fail_stably() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policies.jsonl");
        let project_id = id("project:test");

        let stale =
            preview_custom_policy(&path, &project_id, custom_policy(&project_id, "stale")).unwrap();
        fs::write(&path, b"# concurrent change\n").unwrap();
        let error = apply_policy_preview(&path, &stale, false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(error.details["policy_store_code"], "stale_source");

        let mut tampered =
            preview_custom_policy(&path, &project_id, custom_policy(&project_id, "tampered"))
                .unwrap();
        tampered.append_jsonl.push(' ');
        let error = apply_policy_preview(&path, &tampered, false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert_eq!(
            error.details["policy_store_code"],
            "proposal_digest_mismatch"
        );

        let collision_preview =
            preview_custom_policy(&path, &project_id, custom_policy(&project_id, "collision"))
                .unwrap();
        let mut collision = collision_preview.record.clone();
        collision.name = "Different retained content".into();
        collision.revision.content_witness = zero_witness();
        restamp(&mut collision);
        fs::write(&path, canonical_append(&collision).unwrap()).unwrap();
        let error = apply_policy_preview(&path, &collision_preview, false).unwrap_err();
        assert_eq!(error.kind, ErrorKind::Conflict);
        assert_eq!(error.details["policy_store_code"], "revision_id_collision");
    }

    #[test]
    fn apply_holds_an_exclusive_store_lock_across_compare_and_replace() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join("policies.jsonl");
        let project_id = id("project:test");
        let preview =
            preview_custom_policy(&path, &project_id, custom_policy(&project_id, "locked"))
                .unwrap();
        let lock = acquire_policy_store_lock(&path).unwrap();
        let thread_path = path.clone();
        let (started_tx, started_rx) = mpsc::channel();
        let (result_tx, result_rx) = mpsc::channel();
        let worker = std::thread::spawn(move || {
            started_tx.send(()).unwrap();
            result_tx
                .send(apply_policy_preview(&thread_path, &preview, false))
                .unwrap();
        });
        started_rx.recv_timeout(Duration::from_secs(1)).unwrap();
        assert!(matches!(
            result_rx.recv_timeout(Duration::from_millis(100)),
            Err(mpsc::RecvTimeoutError::Timeout)
        ));

        drop(lock);
        let result = result_rx.recv_timeout(Duration::from_secs(2)).unwrap();
        assert_eq!(result.unwrap().status, "applied");
        worker.join().unwrap();
    }
}
