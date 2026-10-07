//! Read-only manifest and migration-readiness audit for `.elements` storage.
//!
//! The manifest assigns every retained artifact to exactly one authority role.
//! Compatibility artifacts remain readable and witnessed, but are never
//! advertised as canonical workflow inputs. Repository policy files are listed
//! separately because they govern Git behavior without carrying architecture
//! authority.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use elements_core::{
    change_ledger::ElementChangeLedger,
    registry::{Entry as RegistryEntry, Registry},
};
use elements_schema::{
    Annotation, ContentWitness, ElementChangeLedgerRecord, PlannedCorrespondenceRevision,
    ProjectMetadata, RetainedReconciliationCheckpointBatch, V6Record, V8IntentElement,
    decode_v6_record, validate_retained_checkpoint_history, validate_v6_records,
    validate_v8_intent_element,
};
use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

/// Stable manifest contract used by repository audits and provider discovery.
pub const STORAGE_MANIFEST_SCHEMA_VERSION: &str = "elements.storage_manifest/1.1";
/// Stable audit response contract.
pub const STORAGE_AUDIT_SCHEMA_VERSION: &str = "elements.storage_audit/1.0";

/// The five non-overlapping Elements storage authority roles.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageRole {
    AuthoredRetainedArchitecture,
    WorkingOperationalIntent,
    PersistentStructuralIdentity,
    RegenerableObservedFacts,
    AppendOnlyHistory,
}

/// Parsing and validation contract for one declared artifact.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageFormat {
    ProjectMetadata,
    NativeV6Jsonl,
    ObservedV6Jsonl,
    AnnotationJsonl,
    RegistryJsonl,
    ScaffoldJsonl,
    ChangeLedgerJsonl,
    RetainedCheckpointJsonl,
    WorkingIntentJsonl,
    PlannedCorrespondenceV7Jsonl,
    Jsonl,
    Json,
    OpaqueText,
}

/// One deterministic manifest entry. Paths are repository-relative and fixed.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StorageArtifactDescriptor {
    pub artifact_id: &'static str,
    pub path: &'static str,
    pub role: StorageRole,
    pub format: StorageFormat,
    pub canonical: bool,
    pub compatibility_only: bool,
    pub required_for_canonical_readiness: bool,
    pub purpose: &'static str,
}

/// Complete authority manifest with local policy artifacts listed separately.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StorageManifest {
    pub schema_version: &'static str,
    pub roles: Vec<StorageRole>,
    pub artifacts: Vec<StorageArtifactDescriptor>,
    pub local_policies: Vec<LocalStoragePolicyDescriptor>,
}

/// A local repository policy file that has no architecture authority role.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct LocalStoragePolicyDescriptor {
    pub artifact_id: &'static str,
    pub path: &'static str,
    pub purpose: &'static str,
}

/// Canonical storage metadata suitable for additive provider discovery.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StorageDiscoveryMetadata {
    pub schema_version: &'static str,
    pub manifest_schema_version: &'static str,
    pub roles: Vec<StorageRole>,
    pub canonical_artifacts: BTreeMap<StorageRole, Vec<&'static str>>,
}

/// Consumer evidence required before legacy lineages are archive-ready.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StorageConsumerReadinessEvidence {
    pub consumer_id: String,
    pub manifest_schema_version: String,
    pub readable_roles: Vec<StorageRole>,
    pub capability_witness: ContentWitness,
}

/// Inputs controlling only compatibility archival readiness.
#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct StorageAuditRequest {
    pub required_consumer_ids: Vec<String>,
    pub consumer_evidence: Vec<StorageConsumerReadinessEvidence>,
}

/// Stable per-artifact audit state.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StorageArtifactState {
    Ready,
    MissingOptional,
    MissingRequired,
    CompatibilityRetained,
    Invalid,
}

/// One deterministic storage-readiness finding.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StorageFinding {
    pub code: &'static str,
    pub message: String,
    pub blocking: bool,
}

/// Annotation semantics retained independently until a lossless native model exists.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AnnotationRetentionAudit {
    pub record_count: usize,
    pub exact_source_witness: String,
    pub semantic_content_witness: String,
    pub explicit_provenance_records: usize,
    pub requires_separate_retention: bool,
}

/// Persistent identity facts proving that rename aliases survive snapshots.
#[derive(Clone, Debug, Default, Eq, PartialEq, Serialize)]
pub struct RegistryContinuityAudit {
    pub identity_count: usize,
    pub alias_locator_count: usize,
    pub rename_continuity_count: usize,
    pub fingerprinted_identity_count: usize,
}

/// Audit result for one declared artifact.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StorageArtifactAudit {
    pub artifact_id: &'static str,
    pub path: &'static str,
    pub role: StorageRole,
    pub canonical: bool,
    pub compatibility_only: bool,
    pub state: StorageArtifactState,
    pub byte_count: usize,
    pub record_count: usize,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub exact_content_witness: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotation_retention: Option<AnnotationRetentionAudit>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub registry_continuity: Option<RegistryContinuityAudit>,
    pub findings: Vec<StorageFinding>,
}

/// Complete deterministic read-only readiness report.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
#[allow(clippy::struct_excessive_bools)] // independent readiness gates are explicit wire facts
pub struct StorageReadinessAudit {
    pub schema_version: &'static str,
    pub manifest_schema_version: &'static str,
    pub manifest_witness: String,
    pub repository_state_witness: String,
    pub canonical_ready: bool,
    pub annotations_lossless_or_separately_retained: bool,
    pub legacy_archive_ready: bool,
    pub cutover_ready: bool,
    pub verified_consumer_ids: Vec<String>,
    pub artifacts: Vec<StorageArtifactAudit>,
    pub findings: Vec<StorageFinding>,
}

/// Returns the fixed storage-role manifest in stable path order.
#[must_use]
#[allow(clippy::too_many_lines)] // explicit inventory is intentionally centralized and auditable
pub fn storage_manifest() -> StorageManifest {
    let mut artifacts = vec![
        artifact(
            "project_metadata",
            ".elements/elements.project.json",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::ProjectMetadata,
            true,
            false,
            true,
            "stable logical Elements project identity",
        ),
        artifact(
            "native_architecture",
            ".elements/elements.v6.jsonl",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::NativeV6Jsonl,
            true,
            false,
            true,
            "canonical retained v6 architecture records",
        ),
        artifact(
            "working_intent",
            crate::working_intent::DEFAULT_WORKING_INTENT_STORE,
            StorageRole::WorkingOperationalIntent,
            StorageFormat::WorkingIntentJsonl,
            true,
            false,
            false,
            "mutable working intent used by live views; never accepted authority",
        ),
        artifact(
            "planned_correspondence_v7",
            crate::planned_correspondence_gate::DEFAULT_PLANNED_CORRESPONDENCE_STORE,
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::PlannedCorrespondenceV7Jsonl,
            true,
            false,
            false,
            "canonical reviewed v7 planned-correspondence revisions, separate from v6 authority",
        ),
        artifact(
            "authored_annotations",
            ".elements/elements.annotations.jsonl",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::AnnotationJsonl,
            false,
            true,
            false,
            "exact authored semantics retained separately until lossless native migration",
        ),
        artifact(
            "retained_v5_intent",
            ".elements/elements.intent.jsonl",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility-readable retained intent bytes",
        ),
        artifact(
            "legacy_intent_v1",
            ".elements/elements.intent.v1.jsonl",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "exact legacy recovery lineage",
        ),
        artifact(
            "legacy_intent_v4_v5_source",
            ".elements/elements.intent.v4-v5-source.jsonl",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "exact retained migration source lineage",
        ),
        artifact(
            "authored_layers",
            ".elements/layers.yaml",
            StorageRole::AuthoredRetainedArchitecture,
            StorageFormat::OpaqueText,
            false,
            true,
            false,
            "authored constraints retained separately pending native migration",
        ),
        artifact(
            "identity_registry",
            ".elements/elements.registry.jsonl",
            StorageRole::PersistentStructuralIdentity,
            StorageFormat::RegistryJsonl,
            true,
            false,
            true,
            "persistent observed identity and rename aliases",
        ),
        artifact(
            "observed_scaffold",
            ".elements/elements.scaffold.jsonl",
            StorageRole::RegenerableObservedFacts,
            StorageFormat::ScaffoldJsonl,
            true,
            false,
            true,
            "deterministically regenerable observed structure",
        ),
        artifact(
            "observed_v6_projection",
            ".elements/elements.observations.jsonl",
            StorageRole::RegenerableObservedFacts,
            StorageFormat::ObservedV6Jsonl,
            true,
            false,
            true,
            "canonical deterministic v6 observed facts from the scaffold extractor snapshot",
        ),
        artifact(
            "semantic_scaffold",
            ".elements/elements.semantic-scaffold.jsonl",
            StorageRole::RegenerableObservedFacts,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility observed-fact lineage",
        ),
        artifact(
            "merged_presentation",
            ".elements/elements.merged.jsonl",
            StorageRole::RegenerableObservedFacts,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility presentation export with no independent authority",
        ),
        artifact(
            "element_changes",
            ".elements/elements.changes.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::ChangeLedgerJsonl,
            true,
            false,
            false,
            "immutable Element changes and amendments",
        ),
        artifact(
            "retained_reconciliation_checkpoints",
            elements_schema::RETAINED_RECONCILIATION_CHECKPOINT_PATH,
            StorageRole::AppendOnlyHistory,
            StorageFormat::RetainedCheckpointJsonl,
            true,
            false,
            false,
            "bounded immutable reconciliation evidence closures and exact retained revision history",
        ),
        artifact(
            "architecture_decisions",
            ".elements/elements.architecture-decisions.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            true,
            false,
            false,
            "exact local architecture plans, approvals, and application receipts",
        ),
        artifact(
            "planned_correspondence_v7_decisions",
            crate::planned_correspondence_gate::DEFAULT_PLANNED_CORRESPONDENCE_LEDGER,
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            true,
            false,
            false,
            "exact v7 planned-correspondence plans, decisions, and application receipts",
        ),
        artifact(
            "atomic_intent_addition_receipts",
            crate::atomic_intent_addition::DEFAULT_ATOMIC_INTENT_ADDITION_RECEIPTS,
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            true,
            false,
            false,
            "exact atomic intent addition application receipts and recovery witnesses",
        ),
        artifact(
            "v6_migration_links",
            ".elements/elements.v6.migration-links.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            true,
            false,
            false,
            "exact v5-to-v6 migration provenance",
        ),
        artifact(
            "intent_migration_audit",
            ".elements/elements.intent.migration.json",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Json,
            false,
            true,
            false,
            "compatibility migration audit lineage",
        ),
        artifact(
            "legacy_automation_decisions",
            ".elements/elements.automation-decisions.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility-only generalized decision history",
        ),
        artifact(
            "legacy_automation_policies",
            ".elements/elements.automation-policies.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility-only generalized policy history",
        ),
        artifact(
            "legacy_automation_profile_selection",
            ".elements/elements.automation-profile-selection.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility-only generalized profile-selection history",
        ),
        artifact(
            "legacy_automation_executor",
            ".elements/elements.automation-executor.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility-only generalized executor recovery history",
        ),
        artifact(
            "legacy_automation_reversals",
            ".elements/elements.automation-reversals.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "compatibility-only generalized reversal history",
        ),
        artifact(
            "legacy_assessments",
            ".elements/elements.assessments.jsonl",
            StorageRole::AppendOnlyHistory,
            StorageFormat::Jsonl,
            false,
            true,
            false,
            "retained architecture-local assessment provenance",
        ),
    ];
    artifacts.sort_by_key(|value| value.path);
    StorageManifest {
        schema_version: STORAGE_MANIFEST_SCHEMA_VERSION,
        roles: all_roles(),
        artifacts,
        local_policies: vec![LocalStoragePolicyDescriptor {
            artifact_id: "local_gitignore",
            path: ".elements/.gitignore",
            purpose: "ignore rebuildable local runtime data without classifying policy as architecture authority",
        }],
    }
}

/// Returns only canonical artifact paths grouped by their single authority role.
#[must_use]
pub fn storage_discovery_metadata() -> StorageDiscoveryMetadata {
    let manifest = storage_manifest();
    let mut canonical_artifacts = BTreeMap::<StorageRole, Vec<&'static str>>::new();
    for artifact in manifest
        .artifacts
        .iter()
        .filter(|artifact| artifact.canonical)
    {
        canonical_artifacts
            .entry(artifact.role)
            .or_default()
            .push(artifact.path);
    }
    StorageDiscoveryMetadata {
        schema_version: "elements.storage_discovery/1.0",
        manifest_schema_version: STORAGE_MANIFEST_SCHEMA_VERSION,
        roles: manifest.roles,
        canonical_artifacts,
    }
}

/// Audits canonical readiness and compatibility archival without writing.
///
/// # Errors
/// Returns I/O failures. Malformed artifacts are retained as deterministic
/// blocking findings rather than short-circuiting the rest of the audit.
pub fn audit_storage(
    repository_root: &Path,
    request: &StorageAuditRequest,
) -> Result<StorageReadinessAudit, MachineError> {
    let manifest = storage_manifest();
    validate_manifest(&manifest)?;
    let manifest_witness = canonical_witness(
        b"elements.storage-manifest/1\0",
        &serde_json::to_vec(&manifest).map_err(|error| internal_serialization(&error))?,
    );
    let mut artifacts = Vec::with_capacity(manifest.artifacts.len());
    for descriptor in &manifest.artifacts {
        artifacts.push(audit_artifact(repository_root, descriptor)?);
    }
    let canonical_ready = artifacts.iter().all(|artifact| {
        !artifact.canonical
            || matches!(
                artifact.state,
                StorageArtifactState::Ready | StorageArtifactState::MissingOptional
            )
    });
    let annotations_lossless_or_separately_retained = artifacts
        .iter()
        .find(|artifact| artifact.artifact_id == "authored_annotations")
        .is_none_or(|artifact| {
            artifact.state == StorageArtifactState::MissingOptional
                || artifact
                    .annotation_retention
                    .as_ref()
                    .is_some_and(|audit| audit.requires_separate_retention)
        });
    let compatibility_present = artifacts.iter().any(|artifact| {
        artifact.compatibility_only
            && artifact.byte_count > 0
            && compatibility_archive_candidate(artifact.artifact_id)
    });
    let (verified_consumer_ids, mut findings) = verify_consumers(request);
    let legacy_archive_ready = !compatibility_present
        || (canonical_ready
            && !request.required_consumer_ids.is_empty()
            && verified_consumer_ids.len()
                == request
                    .required_consumer_ids
                    .iter()
                    .collect::<BTreeSet<_>>()
                    .len());
    if compatibility_present && !legacy_archive_ready {
        findings.push(StorageFinding {
            code: "legacy_archive_blocked",
            message: "compatibility lineages remain readable but required consumer evidence is incomplete".into(),
            blocking: true,
        });
    }
    for artifact in &artifacts {
        findings.extend(
            artifact
                .findings
                .iter()
                .filter(|finding| finding.blocking)
                .cloned(),
        );
    }
    findings.sort_by(|left, right| {
        (left.code, &left.message, left.blocking).cmp(&(right.code, &right.message, right.blocking))
    });
    let repository_state_witness = repository_state_witness(&artifacts);
    let cutover_ready = canonical_ready
        && annotations_lossless_or_separately_retained
        && legacy_archive_ready
        && findings.iter().all(|finding| !finding.blocking);
    Ok(StorageReadinessAudit {
        schema_version: STORAGE_AUDIT_SCHEMA_VERSION,
        manifest_schema_version: STORAGE_MANIFEST_SCHEMA_VERSION,
        manifest_witness,
        repository_state_witness,
        canonical_ready,
        annotations_lossless_or_separately_retained,
        legacy_archive_ready,
        cutover_ready,
        verified_consumer_ids,
        artifacts,
        findings,
    })
}

#[allow(clippy::too_many_arguments)] // manifest rows retain every authority/readiness dimension
const fn artifact(
    artifact_id: &'static str,
    path: &'static str,
    role: StorageRole,
    format: StorageFormat,
    canonical: bool,
    compatibility_only: bool,
    required_for_canonical_readiness: bool,
    purpose: &'static str,
) -> StorageArtifactDescriptor {
    StorageArtifactDescriptor {
        artifact_id,
        path,
        role,
        format,
        canonical,
        compatibility_only,
        required_for_canonical_readiness,
        purpose,
    }
}

fn all_roles() -> Vec<StorageRole> {
    vec![
        StorageRole::AuthoredRetainedArchitecture,
        StorageRole::WorkingOperationalIntent,
        StorageRole::PersistentStructuralIdentity,
        StorageRole::RegenerableObservedFacts,
        StorageRole::AppendOnlyHistory,
    ]
}

fn validate_manifest(manifest: &StorageManifest) -> Result<(), MachineError> {
    if manifest.roles != all_roles() {
        return Err(invalid(
            "storage manifest does not declare exactly five roles",
        ));
    }
    let mut paths = BTreeSet::new();
    let mut ids = BTreeSet::new();
    for artifact in &manifest.artifacts {
        if !paths.insert(artifact.path) || !ids.insert(artifact.artifact_id) {
            return Err(invalid(
                "storage manifest assigns one artifact more than one authority role",
            ));
        }
        if artifact.canonical && artifact.compatibility_only {
            return Err(invalid(
                "storage artifact cannot be canonical and compatibility-only",
            ));
        }
    }
    for policy in &manifest.local_policies {
        if !paths.insert(policy.path) || !ids.insert(policy.artifact_id) {
            return Err(invalid(
                "local policy artifact must remain distinct from architecture storage",
            ));
        }
    }
    Ok(())
}

fn audit_artifact(
    repository_root: &Path,
    descriptor: &StorageArtifactDescriptor,
) -> Result<StorageArtifactAudit, MachineError> {
    let path = repository_root.join(descriptor.path);
    let bytes = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => {
            return Ok(StorageArtifactAudit {
                artifact_id: descriptor.artifact_id,
                path: descriptor.path,
                role: descriptor.role,
                canonical: descriptor.canonical,
                compatibility_only: descriptor.compatibility_only,
                state: if descriptor.required_for_canonical_readiness {
                    StorageArtifactState::MissingRequired
                } else {
                    StorageArtifactState::MissingOptional
                },
                byte_count: 0,
                record_count: 0,
                exact_content_witness: None,
                annotation_retention: None,
                registry_continuity: None,
                findings: descriptor
                    .required_for_canonical_readiness
                    .then(|| StorageFinding {
                        code: "required_artifact_missing",
                        message: format!(
                            "required canonical artifact {} is missing",
                            descriptor.path
                        ),
                        blocking: true,
                    })
                    .into_iter()
                    .collect(),
            });
        }
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!("read storage artifact {}: {error}", path.display()),
                true,
            ));
        }
    };
    let exact_content_witness = canonical_witness(b"elements.storage-artifact/1\0", &bytes);
    let validation = validate_artifact(descriptor.format, &bytes);
    let (record_count, annotation_retention, registry_continuity) = match validation {
        Ok(value) => value,
        Err(message) => {
            return Ok(StorageArtifactAudit {
                artifact_id: descriptor.artifact_id,
                path: descriptor.path,
                role: descriptor.role,
                canonical: descriptor.canonical,
                compatibility_only: descriptor.compatibility_only,
                state: StorageArtifactState::Invalid,
                byte_count: bytes.len(),
                record_count: 0,
                exact_content_witness: Some(exact_content_witness),
                annotation_retention: None,
                registry_continuity: None,
                findings: vec![StorageFinding {
                    code: "artifact_invalid",
                    message: format!("{}: {message}", descriptor.path),
                    blocking: true,
                }],
            });
        }
    };
    let mut findings = Vec::new();
    if annotation_retention
        .as_ref()
        .is_some_and(|audit| audit.requires_separate_retention)
    {
        findings.push(StorageFinding {
            code: "annotations_retained_separately",
            message: "annotation semantics and source provenance remain exact in the compatibility sidecar until a lossless native mapping is proven".into(),
            blocking: false,
        });
    }
    Ok(StorageArtifactAudit {
        artifact_id: descriptor.artifact_id,
        path: descriptor.path,
        role: descriptor.role,
        canonical: descriptor.canonical,
        compatibility_only: descriptor.compatibility_only,
        state: if descriptor.compatibility_only {
            StorageArtifactState::CompatibilityRetained
        } else {
            StorageArtifactState::Ready
        },
        byte_count: bytes.len(),
        record_count,
        exact_content_witness: Some(exact_content_witness),
        annotation_retention,
        registry_continuity,
        findings,
    })
}

type ArtifactValidation = (
    usize,
    Option<AnnotationRetentionAudit>,
    Option<RegistryContinuityAudit>,
);

#[allow(clippy::too_many_lines)]
fn validate_artifact(format: StorageFormat, bytes: &[u8]) -> Result<ArtifactValidation, String> {
    match format {
        StorageFormat::ProjectMetadata => {
            serde_json::from_slice::<ProjectMetadata>(bytes).map_err(|error| error.to_string())?;
            Ok((1, None, None))
        }
        StorageFormat::NativeV6Jsonl => {
            let lines = json_lines(bytes)?;
            let records = lines
                .iter()
                .map(|line| decode_v6_record(line).map_err(|error| error.to_string()))
                .collect::<Result<Vec<V6Record>, _>>()?;
            let validation = validate_v6_records(&records);
            if let Some(issue) = validation.issues.first() {
                return Err(format!(
                    "{} {}: {}",
                    issue.record_id, issue.field, issue.message
                ));
            }
            Ok((records.len(), None, None))
        }
        StorageFormat::ObservedV6Jsonl => {
            let lines = json_lines(bytes)?;
            let records = lines
                .iter()
                .map(|line| decode_v6_record(line).map_err(|error| error.to_string()))
                .collect::<Result<Vec<V6Record>, _>>()?;
            if let Some(record) = records.iter().find(|record| {
                !matches!(
                    record,
                    V6Record::RelationshipType(_)
                        | V6Record::LensDefinition(_)
                        | V6Record::ObservedElement(_)
                        | V6Record::ObservedRelationship(_)
                        | V6Record::ObservationCoverage(_)
                )
            }) {
                return Err(format!(
                    "{} is not valid in the regenerable observation role",
                    record.record_id()
                ));
            }
            let validation = validate_v6_records(&records);
            if let Some(issue) = validation.issues.first() {
                return Err(format!(
                    "{} {}: {}",
                    issue.record_id, issue.field, issue.message
                ));
            }
            Ok((records.len(), None, None))
        }
        StorageFormat::AnnotationJsonl => validate_annotations(bytes),
        StorageFormat::RegistryJsonl => validate_registry(bytes),
        StorageFormat::ChangeLedgerJsonl => {
            let records = json_lines(bytes)?
                .into_iter()
                .map(|line| serde_json::from_str(&line).map_err(|error| error.to_string()))
                .collect::<Result<Vec<ElementChangeLedgerRecord>, _>>()?;
            ElementChangeLedger::replay(records.iter().cloned())
                .map_err(|error| error.to_string())?;
            Ok((records.len(), None, None))
        }
        StorageFormat::RetainedCheckpointJsonl => {
            let records = json_lines(bytes)?
                .into_iter()
                .map(|line| serde_json::from_str(&line).map_err(|error| error.to_string()))
                .collect::<Result<Vec<RetainedReconciliationCheckpointBatch>, _>>()?;
            let validation = validate_retained_checkpoint_history(&records);
            if let Some(issue) = validation.issues.first() {
                return Err(format!(
                    "{} {}: {}",
                    serde_json::to_value(issue.code)
                        .ok()
                        .and_then(|value| value.as_str().map(str::to_owned))
                        .unwrap_or_else(|| "invalid_checkpoint_history".into()),
                    issue.field,
                    issue.message
                ));
            }
            Ok((records.len(), None, None))
        }
        StorageFormat::WorkingIntentJsonl => {
            if bytes.len() > crate::working_intent::MAX_WORKING_INTENT_STORE_BYTES {
                return Err(format!(
                    "working intent exceeds {} encoded bytes",
                    crate::working_intent::MAX_WORKING_INTENT_STORE_BYTES
                ));
            }
            let lines = json_lines(bytes)?;
            let mut identities = BTreeSet::new();
            for line in &lines {
                if line.len() > crate::working_intent::MAX_WORKING_INTENT_ELEMENT_BYTES {
                    return Err(format!(
                        "working intent element exceeds {} encoded bytes",
                        crate::working_intent::MAX_WORKING_INTENT_ELEMENT_BYTES
                    ));
                }
                let element: V8IntentElement =
                    serde_json::from_str(line).map_err(|error| error.to_string())?;
                if !identities.insert(element.intent_element_id.to_string()) {
                    return Err("working intent contains duplicate identity".into());
                }
                let validation = validate_v8_intent_element(&element);
                if let Some(issue) = validation.issues.first() {
                    return Err(issue.to_string());
                }
            }
            Ok((lines.len(), None, None))
        }
        StorageFormat::PlannedCorrespondenceV7Jsonl => {
            let lines = json_lines(bytes)?;
            let revisions = lines
                .iter()
                .map(|line| {
                    let revision: PlannedCorrespondenceRevision =
                        serde_json::from_str(line).map_err(|error| error.to_string())?;
                    revision.validate()?;
                    Ok(revision)
                })
                .collect::<Result<Vec<_>, String>>()?;
            let mut revision_ids = BTreeSet::new();
            let mut histories = BTreeMap::<String, Vec<&PlannedCorrespondenceRevision>>::new();
            for revision in &revisions {
                if !revision_ids.insert(revision.revision_id.to_string()) {
                    return Err("planned v7 revision identity is duplicated".into());
                }
                histories
                    .entry(revision.planned_correspondence_id.to_string())
                    .or_default()
                    .push(revision);
            }
            for history in histories.values_mut() {
                history.sort_by_key(|revision| revision.revision);
                for (index, revision) in history.iter().enumerate() {
                    let expected = (index + 1) as u64;
                    if revision.revision != expected {
                        return Err("planned v7 correspondence revision gap".into());
                    }
                    if let Some(previous) = index.checked_sub(1).map(|prior| history[prior])
                        && (revision.previous_revision_id.as_ref() != Some(&previous.revision_id)
                            || revision.previous_content_witness.as_ref()
                                != Some(&previous.content_witness))
                    {
                        return Err(
                            "planned v7 correspondence predecessor does not match history".into(),
                        );
                    }
                }
            }
            Ok((revisions.len(), None, None))
        }
        StorageFormat::ScaffoldJsonl | StorageFormat::Jsonl => {
            let lines = json_lines(bytes)?;
            for line in &lines {
                let value: Value = serde_json::from_str(line).map_err(|error| error.to_string())?;
                if !value.is_object() {
                    return Err("JSONL record must be an object".into());
                }
            }
            Ok((lines.len(), None, None))
        }
        StorageFormat::Json => {
            serde_json::from_slice::<Value>(bytes).map_err(|error| error.to_string())?;
            Ok((1, None, None))
        }
        StorageFormat::OpaqueText => {
            std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
            Ok((usize::from(!bytes.is_empty()), None, None))
        }
    }
}

fn validate_annotations(bytes: &[u8]) -> Result<ArtifactValidation, String> {
    let lines = json_lines(bytes)?;
    let mut annotations = Vec::new();
    let mut ids = BTreeSet::new();
    for line in &lines {
        let annotation: Annotation =
            serde_json::from_str(line).map_err(|error| error.to_string())?;
        if annotation.id.trim().is_empty() || !ids.insert(annotation.id.clone()) {
            return Err("annotation IDs must be nonblank and unique".into());
        }
        annotations.push(annotation);
    }
    let semantic_bytes = serde_json::to_vec(&annotations).map_err(|error| error.to_string())?;
    Ok((
        annotations.len(),
        Some(AnnotationRetentionAudit {
            record_count: annotations.len(),
            exact_source_witness: canonical_witness(b"elements.annotation-source/1\0", bytes),
            semantic_content_witness: canonical_witness(
                b"elements.annotation-semantics/1\0",
                &semantic_bytes,
            ),
            // The retained annotation schema does not contain a complete actor
            // and authority envelope; timestamps alone are not provenance.
            explicit_provenance_records: 0,
            requires_separate_retention: !annotations.is_empty(),
        }),
        None,
    ))
}

fn validate_registry(bytes: &[u8]) -> Result<ArtifactValidation, String> {
    Registry::load(bytes).map_err(|error| error.to_string())?;
    let lines = json_lines(bytes)?;
    let mut entries = Vec::new();
    for line in lines.into_iter().skip(1) {
        entries
            .push(serde_json::from_str::<RegistryEntry>(&line).map_err(|error| error.to_string())?);
    }
    let continuity = RegistryContinuityAudit {
        identity_count: entries.len(),
        alias_locator_count: entries.iter().map(|entry| entry.alias_locators.len()).sum(),
        rename_continuity_count: entries
            .iter()
            .filter(|entry| !entry.alias_locators.is_empty())
            .count(),
        fingerprinted_identity_count: entries
            .iter()
            .filter(|entry| !entry.fingerprint.is_empty())
            .count(),
    };
    Ok((entries.len(), None, Some(continuity)))
}

fn json_lines(bytes: &[u8]) -> Result<Vec<String>, String> {
    let text = std::str::from_utf8(bytes).map_err(|error| error.to_string())?;
    Ok(text
        .lines()
        .filter(|line| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//")
        })
        .map(str::to_owned)
        .collect())
}

fn compatibility_archive_candidate(artifact_id: &str) -> bool {
    !matches!(
        artifact_id,
        "authored_annotations" | "authored_layers" | "legacy_assessments"
    )
}

fn verify_consumers(request: &StorageAuditRequest) -> (Vec<String>, Vec<StorageFinding>) {
    let required = request
        .required_consumer_ids
        .iter()
        .filter(|value| !value.trim().is_empty())
        .cloned()
        .collect::<BTreeSet<_>>();
    let all_roles = all_roles().into_iter().collect::<BTreeSet<_>>();
    let mut by_id = BTreeMap::<&str, &StorageConsumerReadinessEvidence>::new();
    let mut findings = Vec::new();
    for evidence in &request.consumer_evidence {
        if by_id
            .insert(evidence.consumer_id.as_str(), evidence)
            .is_some()
        {
            findings.push(StorageFinding {
                code: "consumer_evidence_duplicate",
                message: format!(
                    "consumer {:?} supplied duplicate storage evidence",
                    evidence.consumer_id
                ),
                blocking: true,
            });
        }
    }
    let mut verified = Vec::new();
    for consumer_id in required {
        let Some(evidence) = by_id.get(consumer_id.as_str()) else {
            findings.push(StorageFinding {
                code: "consumer_evidence_missing",
                message: format!("required consumer {consumer_id:?} has no storage evidence"),
                blocking: true,
            });
            continue;
        };
        let roles = evidence
            .readable_roles
            .iter()
            .copied()
            .collect::<BTreeSet<_>>();
        if evidence.manifest_schema_version != STORAGE_MANIFEST_SCHEMA_VERSION
            || roles != all_roles
            || evidence.readable_roles.len() != roles.len()
        {
            findings.push(StorageFinding {
                code: "consumer_evidence_incompatible",
                message: format!(
                    "required consumer {consumer_id:?} does not support the exact five-role manifest"
                ),
                blocking: true,
            });
            continue;
        }
        verified.push(consumer_id);
    }
    (verified, findings)
}

fn repository_state_witness(artifacts: &[StorageArtifactAudit]) -> String {
    let mut digest = Sha256::new();
    digest.update(b"elements.storage-repository-state/1\0");
    for artifact in artifacts {
        digest.update(artifact.path.as_bytes());
        digest.update([0]);
        digest.update(
            artifact
                .exact_content_witness
                .as_deref()
                .unwrap_or("missing")
                .as_bytes(),
        );
        digest.update([0]);
        digest.update(format!("{:?}", artifact.state).as_bytes());
    }
    format!("sha256:{:x}", digest.finalize())
}

fn canonical_witness(domain: &[u8], bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn internal_serialization(error: &serde_json::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("serialize storage manifest: {error}"),
        true,
    )
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false)
}

#[cfg(test)]
mod tests {
    use elements_schema::{
        ApplicabilityContext, PLANNED_CORRESPONDENCE_SCHEMA_VERSION, PlannedCorrespondence,
        PlannedSourceMatch, V6Identity, compute_planned_correspondence_witness,
    };

    use super::*;

    fn write(root: &Path, relative: &str, bytes: &[u8]) {
        let path = root.join(relative);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        fs::write(path, bytes).unwrap();
    }

    fn artifact<'a>(audit: &'a StorageReadinessAudit, id: &str) -> &'a StorageArtifactAudit {
        audit
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_id == id)
            .unwrap()
    }

    fn planned_v7_revision() -> PlannedCorrespondenceRevision {
        let record = PlannedCorrespondence {
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:storage-test")
                .unwrap(),
            planned_assertion_id: V6Identity::new("plan:storage-test").unwrap(),
            lifecycle: None,
            planned_assertion_revision_id: None,
            planned_assertion_witness: None,
            applicability: serde_json::from_value::<ApplicabilityContext>(serde_json::json!({
                "project_id": "project:test"
            }))
            .unwrap(),
            match_expectation: PlannedSourceMatch {
                element_kind: V6Identity::new("file").unwrap(),
                repo_relative_path: V6Identity::new("src/lib.rs").unwrap(),
                language: Some(V6Identity::new("rust").unwrap()),
            },
            selection: None,
            transition: None,
            advisory: None,
        };
        PlannedCorrespondenceRevision {
            record_type: "planned_correspondence_revision".into(),
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            planned_correspondence_id: record.planned_correspondence_id.clone(),
            revision_id: V6Identity::new("planned-correspondence-revision:storage-test:1").unwrap(),
            revision: 1,
            content_witness: compute_planned_correspondence_witness(&record).unwrap(),
            previous_revision_id: None,
            previous_content_witness: None,
            record,
        }
    }

    #[test]
    fn manifest_assigns_every_artifact_exactly_one_of_five_authority_roles() {
        let manifest = storage_manifest();
        assert_eq!(manifest.roles, all_roles());
        assert_eq!(
            manifest
                .artifacts
                .iter()
                .map(|artifact| artifact.path)
                .collect::<BTreeSet<_>>()
                .len(),
            manifest.artifacts.len()
        );
        assert!(manifest.artifacts.iter().all(|artifact| {
            !(artifact.canonical && artifact.compatibility_only)
                && manifest.roles.contains(&artifact.role)
        }));
        assert_eq!(manifest.local_policies.len(), 1);
        assert_eq!(manifest.local_policies[0].artifact_id, "local_gitignore");
        assert_eq!(manifest.local_policies[0].path, ".elements/.gitignore");
        assert!(
            !manifest
                .artifacts
                .iter()
                .any(|artifact| artifact.path == ".elements/.gitignore")
        );
        let discovery = storage_discovery_metadata();
        assert_eq!(discovery.roles, all_roles());
        assert!(
            discovery
                .canonical_artifacts
                .values()
                .flatten()
                .all(|path| !path.contains("intent.v1")
                    && !path.contains("v4-v5")
                    && !path.contains("automation"))
        );
    }

    #[test]
    fn annotation_semantics_and_unmodeled_provenance_remain_losslessly_separate() {
        let root = tempfile::tempdir().unwrap();
        let annotation = br#" { "id":"el:file-api-0123456789ab", "summary":"API boundary", "responsibilities":["route requests"], "ai":{"architectural_layer":"interface","confidence":0.9,"notes":"reviewed manually"}, "tags":["boundary:http"], "owners":["team:api"], "last_analyzed_at":"2026-07-29T18:00:00Z" } "#;
        let mut bytes = annotation.to_vec();
        bytes.push(b'\n');
        write(root.path(), ".elements/elements.annotations.jsonl", &bytes);
        let before = fs::read(root.path().join(".elements/elements.annotations.jsonl")).unwrap();
        let first = audit_storage(root.path(), &StorageAuditRequest::default()).unwrap();
        let second = audit_storage(root.path(), &StorageAuditRequest::default()).unwrap();
        assert_eq!(first, second);
        assert_eq!(
            fs::read(root.path().join(".elements/elements.annotations.jsonl"),).unwrap(),
            before
        );
        let annotation = artifact(&first, "authored_annotations");
        assert_eq!(
            annotation.state,
            StorageArtifactState::CompatibilityRetained
        );
        let retention = annotation.annotation_retention.as_ref().unwrap();
        assert_eq!(retention.record_count, 1);
        assert_eq!(retention.explicit_provenance_records, 0);
        assert!(retention.requires_separate_retention);
        assert_ne!(
            retention.exact_source_witness,
            retention.semantic_content_witness
        );
        assert!(first.annotations_lossless_or_separately_retained);
    }

    #[test]
    fn registry_aliases_prove_identity_continuity_across_rename() {
        let root = tempfile::tempdir().unwrap();
        let registry = br#"{"registry_schema_version":1}
{"id":"el:file-api-0123456789ab","kind":"file","current_locator":{"kind":"file","language":"rust","repo_relative_path":"src/new_api.rs"},"alias_locators":[{"kind":"file","language":"rust","repo_relative_path":"src/api.rs"}],"fingerprint":"sha256:source-shape","minted_at":"2026-07-29T18:00:00Z","updated_at":"2026-07-29T18:01:00Z"}
"#;
        write(root.path(), ".elements/elements.registry.jsonl", registry);
        let audit = audit_storage(root.path(), &StorageAuditRequest::default()).unwrap();
        let registry = artifact(&audit, "identity_registry");
        assert_eq!(registry.state, StorageArtifactState::Ready);
        let continuity = registry.registry_continuity.as_ref().unwrap();
        assert_eq!(continuity.identity_count, 1);
        assert_eq!(continuity.alias_locator_count, 1);
        assert_eq!(continuity.rename_continuity_count, 1);
        assert_eq!(continuity.fingerprinted_identity_count, 1);
        assert_eq!(registry.role, StorageRole::PersistentStructuralIdentity);
    }

    #[test]
    fn planned_v7_storage_is_validated_without_collapsing_ambiguous_history() {
        let revision = planned_v7_revision();
        let line = serde_json::to_string(&revision).unwrap();
        let valid = validate_artifact(
            StorageFormat::PlannedCorrespondenceV7Jsonl,
            format!("{line}\n").as_bytes(),
        )
        .unwrap();
        assert_eq!(valid.0, 1);

        let error = validate_artifact(
            StorageFormat::PlannedCorrespondenceV7Jsonl,
            format!("{line}\n{line}\n").as_bytes(),
        )
        .unwrap_err();
        assert_eq!(error, "planned v7 revision identity is duplicated");
    }

    #[test]
    fn compatibility_archival_requires_exact_four_role_consumer_evidence() {
        let root = tempfile::tempdir().unwrap();
        write(
            root.path(),
            ".elements/elements.project.json",
            br#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:storage-test"}"#,
        );
        write(root.path(), ".elements/elements.v6.jsonl", b"");
        write(
            root.path(),
            ".elements/elements.registry.jsonl",
            b"{\"registry_schema_version\":1}\n",
        );
        write(root.path(), ".elements/elements.scaffold.jsonl", b"");
        write(root.path(), ".elements/elements.observations.jsonl", b"");
        write(
            root.path(),
            ".elements/elements.intent.v1.jsonl",
            b"{\"schema_version\":\"elements.intent/1.0\",\"id\":\"legacy:one\"}\n",
        );
        let missing = audit_storage(
            root.path(),
            &StorageAuditRequest {
                required_consumer_ids: vec!["consumer:viewer".into()],
                consumer_evidence: Vec::new(),
            },
        )
        .unwrap();
        assert!(!missing.legacy_archive_ready);

        let evidence = StorageConsumerReadinessEvidence {
            consumer_id: "consumer:viewer".into(),
            manifest_schema_version: STORAGE_MANIFEST_SCHEMA_VERSION.into(),
            readable_roles: all_roles(),
            capability_witness: ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
        };
        let ready = audit_storage(
            root.path(),
            &StorageAuditRequest {
                required_consumer_ids: vec!["consumer:viewer".into()],
                consumer_evidence: vec![evidence],
            },
        )
        .unwrap();
        assert_eq!(ready.verified_consumer_ids, ["consumer:viewer"]);
        assert!(ready.canonical_ready);
        assert!(ready.legacy_archive_ready);
        assert!(ready.cutover_ready);
    }
}
