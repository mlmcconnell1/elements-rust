//! Bounded composition of already validated architecture mutation plans.
//!
//! A changeset is deliberately narrower than a general transaction: every
//! member is one of the existing Elements-owned architecture append plans, all
//! members target the same v6 authority stream, and application performs one
//! compare-and-set replacement of that stream. Member plans remain intact so
//! their identities, witnesses, rationale, and provenance are not flattened.

use std::{
    collections::BTreeSet,
    fs::{self, File, OpenOptions},
    io,
    path::Path,
};

use elements_core::correspondence::RetainedCorrespondences;
use elements_schema::{ContentWitness, V6Record, decode_v6_record, validate_v6_records};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError, architecture_decision_gate,
    atomic_intent_addition::AtomicIntentAdditionPlan,
    atomic_intent_withdrawal::AtomicIntentWithdrawalPlan,
    correspondence_workflow::CorrespondenceMutationPlan,
};
use elements_schema::ArchitectureMutationPlan;

/// Schema version for a bounded architecture changeset.
pub const ARCHITECTURE_CHANGESET_SCHEMA_VERSION: &str = "elements.architecture_changeset/1.0";
/// Maximum number of independently witnessed mutation plans in one changeset.
pub const ARCHITECTURE_CHANGESET_MAX_ITEMS: usize = 32;
/// Maximum encoded size of one complete changeset plan or receipt.
pub const ARCHITECTURE_CHANGESET_MAX_BYTES: usize = 256 * 1024;
/// Default append-only receipt stream for changeset applications.
pub const DEFAULT_ARCHITECTURE_CHANGESET_RECEIPTS: &str =
    ".elements/elements.architecture-changeset-receipts.jsonl";
const DEFAULT_V6_AUTHORITY: &str = ".elements/elements.v6.jsonl";
const DEFAULT_V6_OBSERVATIONS: &str = ".elements/elements.observations.jsonl";

/// One complete, already planned Elements architecture mutation.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(tag = "kind", rename_all = "snake_case", deny_unknown_fields)]
#[allow(clippy::large_enum_variant)]
pub enum ArchitectureChangesetMember {
    /// One proposed assertion revision or lifecycle transition.
    Assertion { plan: Box<ArchitectureMutationPlan> },
    /// One bounded atomic acceptance batch.
    AssertionBatch {
        plan: Box<elements_schema::ArchitectureBatchAcceptancePlan>,
    },
    /// A bounded proposed-intent graph addition.
    IntentAddition { plan: Box<AtomicIntentAdditionPlan> },
    /// A bounded intent withdrawal with derived correspondence clearing.
    IntentWithdrawal {
        plan: Box<AtomicIntentWithdrawalPlan>,
    },
    /// One exact correspondence revision.
    Correspondence {
        plan: Box<CorrespondenceMutationPlan>,
    },
}

/// Wire input for changeset planning.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureChangesetRequest {
    pub members: Vec<ArchitectureChangesetMember>,
}

/// Canonically ordered, write-free composition of bounded mutation members.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureChangesetPlan {
    pub schema_version: String,
    pub source_content_witness: ContentWitness,
    pub plan_digest: ContentWitness,
    pub members: Vec<ArchitectureChangesetMember>,
    /// Exact canonical v6 JSONL bytes appended by the whole changeset.
    pub append_jsonl: String,
}

/// Whether the authority append or a receipt recovery completed the operation.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ArchitectureChangesetApplicationOutcome {
    Applied,
    RecoveredReceipt,
}

/// Append-only evidence for one complete changeset application.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ArchitectureChangesetApplicationReceipt {
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub member_digests: Vec<ContentWitness>,
    pub revision_ids: Vec<String>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
    pub outcome: ArchitectureChangesetApplicationOutcome,
    pub record_witness: ContentWitness,
}

/// Result of applying or exactly retrying a changeset.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct ArchitectureChangesetApplyResponse {
    pub status: &'static str,
    pub receipt: ArchitectureChangesetApplicationReceipt,
    pub plan_digest: ContentWitness,
    pub source_content_witness_before: ContentWitness,
    pub source_content_witness_after: ContentWitness,
    pub revision_ids: Vec<String>,
    /// Total authority bytes after this application; not the appended-byte length.
    pub byte_count: usize,
}

/// Builds a deterministic changeset from complete member plans without writing.
///
/// Members must have been planned from the same authority witness. They are
/// sorted by kind, first revision identity, and member digest before the
/// aggregate digest and append payload are computed.
///
/// # Errors
/// Rejects an empty or oversized set, mismatched source witnesses, duplicate
/// revision identities, malformed member plans, and invalid prospective v6.
pub fn plan_changeset(
    repository_root: &Path,
    members: Vec<ArchitectureChangesetMember>,
) -> Result<ArchitectureChangesetPlan, MachineError> {
    if members.is_empty() || members.len() > ARCHITECTURE_CHANGESET_MAX_ITEMS {
        return Err(invalid(format!(
            "architecture changeset must contain 1..={ARCHITECTURE_CHANGESET_MAX_ITEMS} members"
        )));
    }
    validate_members(repository_root, &members)?;
    let source = read_optional(&repository_root.join(DEFAULT_V6_AUTHORITY))?;
    let source_content_witness = bytes_witness(&source);
    if members.iter().any(|member| !member.source_matches(&source)) {
        return Err(stale(
            "changeset member was planned from different authority bytes",
        ));
    }
    let members = canonical_members(members);
    let append_jsonl = canonical_append(&members)?;
    validate_prospective(repository_root, &source, &append_jsonl)?;
    let mut plan = ArchitectureChangesetPlan {
        schema_version: ARCHITECTURE_CHANGESET_SCHEMA_VERSION.into(),
        source_content_witness,
        plan_digest: zero_witness(),
        members,
        append_jsonl,
    };
    plan.plan_digest = plan_digest(&plan)?;
    validate_plan(repository_root, &plan)?;
    Ok(plan)
}

/// Applies one exact changeset with one authority compare-and-set write.
///
/// A retry returns the retained receipt. If the authority append completed but
/// receipt persistence did not, a retry reconstructs the receipt. A source
/// change or partial member append is rejected rather than merged.
///
/// # Errors
/// Rejects altered plans, stale or partially applied authority, invalid
/// prospective records, and filesystem or receipt failures.
pub fn apply_changeset(
    repository_root: &Path,
    plan: &ArchitectureChangesetPlan,
) -> Result<ArchitectureChangesetApplyResponse, MachineError> {
    validate_plan(repository_root, plan)?;
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let _authority_lock = acquire_lock(&authority_path)?;
    let receipt_path = repository_root.join(DEFAULT_ARCHITECTURE_CHANGESET_RECEIPTS);
    let _receipt_lock = acquire_lock(&receipt_path)?;
    let receipts = load_receipts(&receipt_path)?;
    let source = read_optional(&authority_path)?;
    let actual_source_witness = bytes_witness(&source);
    let expected_after = append_to_source(&source, plan.append_jsonl.as_bytes());
    let expected_after_witness = bytes_witness(&expected_after);
    if let Some(receipt) = receipts.iter().find(|receipt| {
        receipt.plan_digest == plan.plan_digest
            && receipt.source_content_witness_before == plan.source_content_witness
    }) {
        if actual_source_witness != receipt.source_content_witness_after
            && !receipt_matches_retained_history(&source, &authority_path, plan, receipt)?
        {
            return Err(conflict(
                "changeset receipt does not match retained authority",
            ));
        }
        return Ok(response_from_receipt("already_applied", receipt));
    }
    if actual_source_witness != plan.source_content_witness {
        if actual_source_witness == expected_after_witness {
            let receipt = application_receipt(
                plan,
                &expected_after,
                ArchitectureChangesetApplicationOutcome::RecoveredReceipt,
            )?;
            append_receipt(&receipt_path, &receipt)?;
            return Ok(response_from_receipt("recovered_receipt", &receipt));
        }
        if let Ok(retained) = decode_records(&source, &authority_path) {
            let planned_ids = revision_ids(plan)?;
            if retained.iter().any(|record| {
                record
                    .revision_id()
                    .is_some_and(|revision_id| planned_ids.iter().any(|id| id == revision_id))
            }) {
                return Err(conflict("changeset has a partial retained history"));
            }
        }
        return Err(stale("changeset authority changed after planning"));
    }
    validate_prospective(repository_root, &source, &plan.append_jsonl)?;
    crate::merge::write_file(&authority_path, &expected_after)?;
    let receipt = application_receipt(
        plan,
        &expected_after,
        ArchitectureChangesetApplicationOutcome::Applied,
    )?;
    append_receipt(&receipt_path, &receipt)?;
    Ok(response_from_receipt("applied", &receipt))
}

fn validate_plan(
    repository_root: &Path,
    plan: &ArchitectureChangesetPlan,
) -> Result<(), MachineError> {
    if plan.schema_version != ARCHITECTURE_CHANGESET_SCHEMA_VERSION
        || plan.members.is_empty()
        || plan.members.len() > ARCHITECTURE_CHANGESET_MAX_ITEMS
    {
        return Err(invalid("invalid architecture changeset schema or bounds"));
    }
    validate_members(repository_root, &plan.members)?;
    let canonical_members = canonical_members(plan.members.clone());
    if canonical_members != plan.members {
        return Err(invalid(
            "architecture changeset members are not canonically ordered",
        ));
    }
    let append_jsonl = canonical_append(&plan.members)?;
    if append_jsonl != plan.append_jsonl {
        return Err(invalid(
            "architecture changeset append bytes are not canonical",
        ));
    }
    if plan.plan_digest != plan_digest(plan)? {
        return Err(invalid(
            "architecture changeset plan digest does not match content",
        ));
    }
    let encoded = serde_json::to_vec(plan).map_err(|error| internal(error.to_string()))?;
    if encoded.len() > ARCHITECTURE_CHANGESET_MAX_BYTES {
        return Err(invalid("architecture changeset exceeds encoded-byte bound"));
    }
    Ok(())
}

fn validate_members(
    repository_root: &Path,
    members: &[ArchitectureChangesetMember],
) -> Result<(), MachineError> {
    let mut revision_ids = BTreeSet::new();
    for member in members {
        match member {
            ArchitectureChangesetMember::Assertion { plan } => {
                architecture_decision_gate::validate_mutation_plan(plan)?;
            }
            ArchitectureChangesetMember::AssertionBatch { plan } => {
                architecture_decision_gate::validate_batch_plan(plan)?;
            }
            ArchitectureChangesetMember::IntentAddition { plan } => {
                crate::atomic_intent_addition::validate_plan(plan)?;
            }
            ArchitectureChangesetMember::IntentWithdrawal { plan } => {
                crate::atomic_intent_withdrawal::validate_plan(plan)?;
            }
            ArchitectureChangesetMember::Correspondence { plan } => {
                crate::correspondence_workflow::validate_correspondence_plan(
                    repository_root,
                    plan,
                )?;
            }
        }
        for revision_id in member.revision_ids()? {
            if !revision_ids.insert(revision_id) {
                return Err(conflict("changeset contains a duplicate revision identity"));
            }
        }
    }
    Ok(())
}

fn canonical_members(
    mut members: Vec<ArchitectureChangesetMember>,
) -> Vec<ArchitectureChangesetMember> {
    members.sort_by(|left, right| {
        left.sort_key().cmp(&right.sort_key()).then_with(|| {
            member_digest(left)
                .expect("member digest serialization cannot fail")
                .cmp(&member_digest(right).expect("member digest serialization cannot fail"))
        })
    });
    members
}

fn canonical_append(members: &[ArchitectureChangesetMember]) -> Result<String, MachineError> {
    let mut append = String::new();
    for member in members {
        append.push_str(&member.append_owned());
    }
    if append.is_empty() || !append.ends_with('\n') {
        return Err(invalid(
            "architecture changeset append payload is empty or unterminated",
        ));
    }
    Ok(append)
}

fn validate_prospective(
    repository_root: &Path,
    source: &[u8],
    append_jsonl: &str,
) -> Result<(), MachineError> {
    let after = append_to_source(source, append_jsonl.as_bytes());
    let authority_path = repository_root.join(DEFAULT_V6_AUTHORITY);
    let mut records = decode_records(&after, &authority_path)?;
    let observations_path = repository_root.join(DEFAULT_V6_OBSERVATIONS);
    if observations_path.is_file() {
        records.extend(decode_records(
            &fs::read(&observations_path)
                .map_err(|error| io_error("read v6 observations", &observations_path, &error))?,
            &observations_path,
        )?);
    }
    if let Some(issue) = validate_v6_records(&records).issues.first() {
        return Err(invalid(format!("{}: {}", issue.field, issue.message)));
    }
    RetainedCorrespondences::try_from_records(records)
        .map_err(|error| invalid(error.to_string()))?;
    Ok(())
}

impl ArchitectureChangesetMember {
    fn source_content_witness(&self) -> &ContentWitness {
        match self {
            Self::Assertion { plan } => &plan.source_content_witness,
            Self::AssertionBatch { plan } => &plan.source_content_witness,
            Self::IntentAddition { plan } => &plan.source_content_witness,
            Self::IntentWithdrawal { plan } => &plan.source_content_witness,
            Self::Correspondence { plan } => &plan.source_content_witness,
        }
    }

    fn source_matches(&self, source: &[u8]) -> bool {
        let expected = match self {
            Self::Assertion { .. } | Self::AssertionBatch { .. } => bytes_witness_with_domain(
                b"elements.intent/4.0-planned-assertion-source/1\0",
                source,
            ),
            Self::IntentAddition { .. }
            | Self::IntentWithdrawal { .. }
            | Self::Correspondence { .. } => bytes_witness_with_domain(b"", source),
        };
        self.source_content_witness() == &expected
    }

    fn append_owned(&self) -> String {
        match self {
            Self::Assertion { plan } => plan.append_jsonl.clone(),
            Self::AssertionBatch { plan } => plan
                .items
                .iter()
                .map(|item| item.append_jsonl.as_str())
                .collect(),
            Self::IntentAddition { plan } => plan.append_jsonl.clone(),
            Self::IntentWithdrawal { plan } => plan.append_jsonl.clone(),
            Self::Correspondence { plan } => plan.append_jsonl.clone(),
        }
    }

    fn revision_ids(&self) -> Result<Vec<String>, MachineError> {
        self.append_owned()
            .lines()
            .filter(|line| !line.trim().is_empty())
            .map(|line| {
                decode_v6_record(line)
                    .map_err(|error| invalid(format!("decode changeset member: {error}")))
                    .and_then(|record| {
                        record.revision_id().map(ToOwned::to_owned).ok_or_else(|| {
                            invalid("changeset member record lacks revision identity")
                        })
                    })
            })
            .collect()
    }

    fn sort_key(&self) -> (u8, String) {
        let kind = match self {
            Self::Assertion { .. } => 0,
            Self::AssertionBatch { .. } => 1,
            Self::IntentAddition { .. } => 2,
            Self::IntentWithdrawal { .. } => 3,
            Self::Correspondence { .. } => 4,
        };
        let first_id = self
            .revision_ids()
            .ok()
            .and_then(|ids| ids.into_iter().next())
            .unwrap_or_default();
        (kind, first_id)
    }
}

fn member_digest(member: &ArchitectureChangesetMember) -> Result<ContentWitness, MachineError> {
    hash_canonical(b"elements.architecture-changeset-member/1\0", member)
}

fn plan_digest(plan: &ArchitectureChangesetPlan) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(plan).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("changeset plan serializes as an object")
        .insert("plan_digest".into(), serde_json::json!(zero_witness()));
    hash_canonical(b"elements.architecture-changeset-plan/1\0", &value)
}

fn application_receipt(
    plan: &ArchitectureChangesetPlan,
    after: &[u8],
    outcome: ArchitectureChangesetApplicationOutcome,
) -> Result<ArchitectureChangesetApplicationReceipt, MachineError> {
    let mut receipt = ArchitectureChangesetApplicationReceipt {
        schema_version: ARCHITECTURE_CHANGESET_SCHEMA_VERSION.into(),
        plan_digest: plan.plan_digest.clone(),
        source_content_witness_before: plan.source_content_witness.clone(),
        source_content_witness_after: bytes_witness(after),
        member_digests: plan
            .members
            .iter()
            .map(member_digest)
            .collect::<Result<_, _>>()?,
        revision_ids: revision_ids(plan)?,
        byte_count: after.len(),
        outcome,
        record_witness: zero_witness(),
    };
    receipt.record_witness = receipt_witness(&receipt)?;
    Ok(receipt)
}

fn response_from_receipt(
    status: &'static str,
    receipt: &ArchitectureChangesetApplicationReceipt,
) -> ArchitectureChangesetApplyResponse {
    ArchitectureChangesetApplyResponse {
        status,
        plan_digest: receipt.plan_digest.clone(),
        source_content_witness_before: receipt.source_content_witness_before.clone(),
        source_content_witness_after: receipt.source_content_witness_after.clone(),
        revision_ids: receipt.revision_ids.clone(),
        byte_count: receipt.byte_count,
        receipt: receipt.clone(),
    }
}

fn revision_ids(plan: &ArchitectureChangesetPlan) -> Result<Vec<String>, MachineError> {
    plan.members
        .iter()
        .map(ArchitectureChangesetMember::revision_ids)
        .collect::<Result<Vec<_>, _>>()
        .map(|groups| groups.into_iter().flatten().collect())
}

fn receipt_witness(
    receipt: &ArchitectureChangesetApplicationReceipt,
) -> Result<ContentWitness, MachineError> {
    let mut value = serde_json::to_value(receipt).map_err(|error| internal(error.to_string()))?;
    value
        .as_object_mut()
        .expect("changeset receipt serializes as an object")
        .remove("record_witness");
    hash_canonical(b"elements.architecture-changeset-receipt/1\0", &value)
}

fn hash_canonical(domain: &[u8], value: &impl Serialize) -> Result<ContentWitness, MachineError> {
    let bytes = serde_json::to_vec(value).map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| invalid(error.to_string()))
}

fn load_receipts(
    path: &Path,
) -> Result<Vec<ArchitectureChangesetApplicationReceipt>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => return Err(io_error("read changeset receipts", path, &error)),
    };
    let text = std::str::from_utf8(&bytes)
        .map_err(|error| invalid(format!("changeset receipts are not UTF-8: {error}")))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            let receipt = serde_json::from_str::<ArchitectureChangesetApplicationReceipt>(line)
                .map_err(|error| invalid(format!("invalid changeset receipt: {error}")))?;
            if receipt.record_witness != receipt_witness(&receipt)? {
                return Err(conflict("changeset receipt witness does not match content"));
            }
            Ok(receipt)
        })
        .collect()
}

fn append_receipt(
    path: &Path,
    receipt: &ArchitectureChangesetApplicationReceipt,
) -> Result<(), MachineError> {
    let mut bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io_error("read changeset receipts", path, &error)),
    };
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    serde_json::to_writer(&mut bytes, receipt).map_err(|error| internal(error.to_string()))?;
    bytes.push(b'\n');
    crate::merge::write_file(path, &bytes)
}

fn decode_records(bytes: &[u8], path: &Path) -> Result<Vec<V6Record>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("{} is not UTF-8: {error}", path.display())))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            decode_v6_record(line)
                .map_err(|error| invalid(format!("decode {}: {error}", path.display())))
        })
        .collect()
}

fn receipt_matches_retained_history(
    authority: &[u8],
    authority_path: &Path,
    plan: &ArchitectureChangesetPlan,
    receipt: &ArchitectureChangesetApplicationReceipt,
) -> Result<bool, MachineError> {
    let expected_member_digests = plan
        .members
        .iter()
        .map(member_digest)
        .collect::<Result<Vec<_>, _>>()?;
    if receipt.member_digests != expected_member_digests
        || receipt.revision_ids != revision_ids(plan)?
    {
        return Ok(false);
    }

    let append = plan.append_jsonl.as_bytes();
    let Some(start) = authority
        .windows(append.len())
        .position(|window| window == append)
    else {
        return Ok(false);
    };
    if start != 0 && authority[start - 1] != b'\n' {
        return Ok(false);
    }

    let prefix = &authority[..start];
    let source_before = if bytes_witness(prefix) == plan.source_content_witness {
        prefix
    } else if prefix.ends_with(b"\n")
        && bytes_witness(&prefix[..prefix.len() - 1]) == plan.source_content_witness
    {
        &prefix[..prefix.len() - 1]
    } else {
        return Ok(false);
    };
    let immediate_after = append_to_source(source_before, append);
    if receipt.byte_count != immediate_after.len()
        || receipt.source_content_witness_after != bytes_witness(&immediate_after)
    {
        return Ok(false);
    }

    let retained_records = decode_records(authority, authority_path)?;
    let appended_records = decode_records(append, authority_path)?;
    Ok(retained_records
        .windows(appended_records.len())
        .any(|window| window == appended_records.as_slice()))
}

fn read_optional(path: &Path) -> Result<Vec<u8>, MachineError> {
    match fs::read(path) {
        Ok(bytes) => Ok(bytes),
        Err(error) if error.kind() == io::ErrorKind::NotFound => Ok(Vec::new()),
        Err(error) => Err(io_error("read architecture authority", path, &error)),
    }
}

fn append_to_source(source: &[u8], append: &[u8]) -> Vec<u8> {
    let mut after = source.to_vec();
    if !after.is_empty() && !after.ends_with(b"\n") {
        after.push(b'\n');
    }
    after.extend_from_slice(append);
    after
}

fn bytes_witness(bytes: &[u8]) -> ContentWitness {
    bytes_witness_with_domain(b"", bytes)
}

fn bytes_witness_with_domain(domain: &[u8], bytes: &[u8]) -> ContentWitness {
    let mut hasher = Sha256::new();
    hasher.update(domain);
    hasher.update(bytes);
    let digest = hasher.finalize();
    ContentWitness::new(format!("sha256:{digest:x}")).expect("sha256 output is valid witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("fixed witness is valid")
}

fn acquire_lock(path: &Path) -> Result<File, MachineError> {
    let parent = path.parent().unwrap_or_else(|| Path::new("."));
    fs::create_dir_all(parent)
        .map_err(|error| io_error("create lock directory", parent, &error))?;
    let mut name = path.file_name().map_or_else(
        || "elements.lock".to_owned(),
        |name| name.to_string_lossy().into_owned(),
    );
    name.push_str(".lock");
    let lock_path = parent.join(name);
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .open(&lock_path)
        .map_err(|error| io_error("open changeset lock", &lock_path, &error))?;
    file.lock()
        .map_err(|error| io_error("lock changeset stream", &lock_path, &error))?;
    Ok(file)
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message, true)
}

fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message, false)
}

fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, true)
}

fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        if error.kind() == io::ErrorKind::NotFound {
            ErrorKind::NotFound
        } else {
            ErrorKind::Internal
        },
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}

#[cfg(test)]
mod tests {
    use elements_core::planned_assertions::{
        AssertionProposal, ReviewAttribution, RevisionAttribution,
    };
    use elements_schema::{
        ApplicabilityContext, ContentWitness, ProjectId, V6Identity, V6Provenance, V6ProvenanceKind,
    };

    use super::*;

    fn identity(value: impl Into<String>) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn member(root: &Path, assertion_id: &str, second: u8) -> ArchitectureChangesetMember {
        let attribution = RevisionAttribution {
            revision_id: identity(format!("revision:{assertion_id}")),
            recorded_at: identity(format!("2026-08-09T12:00:{second:02}Z")),
            provenance: V6Provenance {
                kind: V6ProvenanceKind::Declared,
                actor: identity("user:test"),
                authority_witness: None,
            },
        };
        let proposal = AssertionProposal {
            assertion_id: identity(assertion_id),
            project_id: ProjectId::new("project:test").unwrap(),
            applicability: serde_json::from_value::<ApplicabilityContext>(serde_json::json!({
                "project_id": "project:test",
                "semantic_plane": "semantic"
            }))
            .unwrap(),
            rationale: format!("Retain {assertion_id}"),
            target: serde_json::from_value(serde_json::json!({
                "kind": "node",
                "name": assertion_id,
                "element_kind": "semantic/package",
                "direct_realization": "permitted"
            }))
            .unwrap(),
            realization_work_refs: Vec::new(),
        };
        ArchitectureChangesetMember::Assertion {
            plan: Box::new(
                architecture_decision_gate::plan_proposal(root, attribution, proposal).unwrap(),
            ),
        }
    }

    #[test]
    fn combines_members_deterministically_and_retries_without_duplicate_append() {
        let root = tempfile::tempdir().unwrap();
        let left = member(root.path(), "plan:left", 1);
        let right = member(root.path(), "plan:right", 2);
        let first = plan_changeset(root.path(), vec![right.clone(), left.clone()]).unwrap();
        let second = plan_changeset(root.path(), vec![left, right]).unwrap();
        assert_eq!(first, second);
        assert_eq!(first.members.len(), 2);
        assert_eq!(first.append_jsonl.lines().count(), 2);

        let applied = apply_changeset(root.path(), &first).unwrap();
        assert_eq!(applied.status, "applied");

        let later =
            plan_changeset(root.path(), vec![member(root.path(), "plan:later", 3)]).unwrap();
        let later_applied = apply_changeset(root.path(), &later).unwrap();
        assert_eq!(later_applied.status, "applied");

        let retried = apply_changeset(root.path(), &first).unwrap();
        assert_eq!(retried.status, "already_applied");
        assert_eq!(applied.receipt, retried.receipt);
        assert_eq!(
            fs::read_to_string(root.path().join(DEFAULT_V6_AUTHORITY))
                .unwrap()
                .lines()
                .count(),
            3
        );
        assert_eq!(
            load_receipts(&root.path().join(DEFAULT_ARCHITECTURE_CHANGESET_RECEIPTS))
                .unwrap()
                .len(),
            2
        );
    }

    #[test]
    fn rejects_source_change_before_any_member_is_retained() {
        let root = tempfile::tempdir().unwrap();
        let plan = plan_changeset(root.path(), vec![member(root.path(), "plan:stale", 1)]).unwrap();
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(root.path().join(DEFAULT_V6_AUTHORITY), b"not a v6 record\n").unwrap();
        let error = apply_changeset(root.path(), &plan).unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
    }

    #[test]
    fn preserves_an_existing_atomic_acceptance_batch_as_one_member() {
        let root = tempfile::tempdir().unwrap();
        let ArchitectureChangesetMember::Assertion { plan: left } =
            member(root.path(), "plan:batch-left", 1)
        else {
            unreachable!();
        };
        let ArchitectureChangesetMember::Assertion { plan: right } =
            member(root.path(), "plan:batch-right", 2)
        else {
            unreachable!();
        };
        fs::create_dir_all(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(DEFAULT_V6_AUTHORITY),
            format!("{}{}", left.append_jsonl, right.append_jsonl),
        )
        .unwrap();
        let review = ReviewAttribution {
            actor: identity("user:test"),
            authority_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            rationale: identity("batch review"),
        };
        let selections = [left.as_ref(), right.as_ref()]
            .into_iter()
            .enumerate()
            .map(
                |(index, plan)| crate::planned_assertion_workflow::BatchAcceptanceSelection {
                    assertion_id: plan.assertion_id.clone(),
                    revision_id: plan.record.id.clone(),
                    content_witness: plan.record.content_witness.clone(),
                    attribution: RevisionAttribution {
                        revision_id: identity(format!("batch-revision:{index}")),
                        recorded_at: identity(format!("2026-08-09T12:01:0{index}Z")),
                        provenance: plan.record.provenance.clone(),
                    },
                    review: review.clone(),
                },
            )
            .collect();
        let batch =
            architecture_decision_gate::plan_batch_acceptance(root.path(), selections).unwrap();
        let changeset = plan_changeset(
            root.path(),
            vec![ArchitectureChangesetMember::AssertionBatch {
                plan: Box::new(batch.clone()),
            }],
        )
        .unwrap();
        assert_eq!(changeset.members.len(), 1);
        assert_eq!(
            changeset.members[0],
            ArchitectureChangesetMember::AssertionBatch {
                plan: Box::new(batch),
            }
        );
    }
}
