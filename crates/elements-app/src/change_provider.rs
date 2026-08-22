//! Read-only capability discovery and exact Element-change resolution snapshots.

use std::{collections::BTreeMap, fs, path::Path};

use elements_core::{
    change_ledger::{EffectiveElementChange, ElementChangeLedger},
    live_planning_lifecycle,
};
use elements_schema::{
    ChangeApplicabilityStatus, ChangeResolutionFreshness, ElementChangeLedgerRecord,
    ElementChangeOutcome, ElementChangeResolutionDocument, ElementId, ElementsCapabilitiesDocument,
    IntentLifecycle, LensDefinition, NonBlankText, ObservationCoverageRecord,
    ObservedElementRecord, ObservedRelationshipRecord, PlannedElementApplicability,
    PlannedElementAvailability, PlannedElementFreshness, PlannedElementRealizationState,
    PlannedElementResolutionDocument, PlannedElementResolutionStatus, ProjectId, ProjectMetadata,
    ProviderOperationAvailability, RelationshipTypeDefinition, ResolvedChangeApplicability,
    ResolvedChangeLifecycle, ResolvedElementChange, ResolvedPlannedElement,
    ResolvedPlannedElementRevision, V5_INTENT_SCHEMA_VERSION, V6_CAPABILITIES_SCHEMA_VERSION,
    V6DecodeError, V6DecodeErrorCode, V6Record, decode_v6_value, v6_schema_manifest,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    DatasetContext, ErrorKind, MachineError, change_ledger,
    operation_registry::{self, OperationDescriptor, Transport},
    robot_plan,
    robot_reconcile::IntentEvaluationOptions,
    v6_migration::MigrationProviderContract,
    workflow_v6::WORKFLOW_SCHEMA_VERSION,
};

/// Default stable project metadata artifact.
pub const DEFAULT_PROJECT_METADATA: &str = ".elements/elements.project.json";
/// Default mixed retained/native v6 architecture record stream.
pub const DEFAULT_V6_RECORDS: &str = ".elements/elements.v6.jsonl";
/// Default canonical regenerable v6 observation projection.
pub const DEFAULT_V6_OBSERVATIONS: &str = crate::scaffold::DEFAULT_OBSERVATIONS_OUTPUT;

/// The native observation role contains only current graph facts. It is
/// decoded by record type directly so active v8 reads do not depend on the
/// retained v6 architecture-record envelope.
#[derive(Clone, Debug, PartialEq)]
pub enum CurrentObservationRecord {
    RelationshipType(RelationshipTypeDefinition),
    LensDefinition(LensDefinition),
    Element(ObservedElementRecord),
    Relationship(ObservedRelationshipRecord),
    Coverage(ObservationCoverageRecord),
}

/// Load the repository-owned current observation projection for native v8
/// operations without decoding retained architecture records.
///
/// # Errors
/// Returns a typed error when the artifact is unavailable, not UTF-8, malformed,
/// or contains a record outside the current observation role.
pub fn load_current_observation_records(
    path: &Path,
) -> Result<Vec<CurrentObservationRecord>, MachineError> {
    let bytes = fs::read(path).map_err(|error| {
        MachineError::new(
            if error.kind() == std::io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else {
                ErrorKind::Internal
            },
            format!("read current observations {}: {error}", path.display()),
            error.kind() != std::io::ErrorKind::InvalidData,
        )
        .with_detail("path", path.display().to_string())
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "current observations {} are not UTF-8: {error}",
                path.display()
            ),
            false,
        )
        .with_detail("path", path.display().to_string())
    })?;
    text.lines()
        .enumerate()
        .filter(|(_, line)| {
            let trimmed = line.trim();
            !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//")
        })
        .map(|(line_index, line)| {
            let value = serde_json::from_str::<Value>(line.trim()).map_err(|error| {
                invalid_current_observation(path, line_index, format!("malformed JSON: {error}"))
            })?;
            let record_type = value
                .get("record_type")
                .and_then(Value::as_str)
                .ok_or_else(|| {
                    invalid_current_observation(path, line_index, "missing record_type")
                })?;
            match record_type {
                "relationship_type_definition" => serde_json::from_value(value)
                    .map(CurrentObservationRecord::RelationshipType)
                    .map_err(|error| {
                        invalid_current_observation(path, line_index, error.to_string())
                    }),
                "lens_definition" => serde_json::from_value(value)
                    .map(CurrentObservationRecord::LensDefinition)
                    .map_err(|error| {
                        invalid_current_observation(path, line_index, error.to_string())
                    }),
                "observed_element" => serde_json::from_value(value)
                    .map(CurrentObservationRecord::Element)
                    .map_err(|error| {
                        invalid_current_observation(path, line_index, error.to_string())
                    }),
                "observed_relationship" => serde_json::from_value(value)
                    .map(CurrentObservationRecord::Relationship)
                    .map_err(|error| {
                        invalid_current_observation(path, line_index, error.to_string())
                    }),
                "observation_coverage" => serde_json::from_value(value)
                    .map(CurrentObservationRecord::Coverage)
                    .map_err(|error| {
                        invalid_current_observation(path, line_index, error.to_string())
                    }),
                _ => Err(invalid_current_observation(
                    path,
                    line_index,
                    format!(
                        "record type {record_type:?} is not valid in the current observation role"
                    ),
                )),
            }
        })
        .collect()
}

fn invalid_current_observation(
    path: &Path,
    line_index: usize,
    message: impl Into<String>,
) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        format!("{}:{}: {}", path.display(), line_index + 1, message.into()),
        false,
    )
    .with_detail("path", path.display().to_string())
    .with_detail("line", (line_index + 1).to_string())
}

/// Provider version witnessed by capability and resolution clients.
pub const PROVIDER_VERSION: &str = concat!("elements-rust/", env!("CARGO_PKG_VERSION"));

/// One independently negotiable Specification 6 capability.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeV6ProviderCapability {
    pub operation: String,
    pub contract_version: String,
    pub availability: ProviderOperationAvailability,
    pub read_only: bool,
    pub append_only: bool,
    pub command: Vec<String>,
    pub authority: String,
}

/// Native v6 provider discovery, intentionally separate from the primary
/// registry capability document returned by the default `capabilities` command.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NativeV6CapabilitiesDocument {
    pub schema_version: &'static str,
    pub system_spec_version: &'static str,
    pub provider: &'static str,
    pub provider_version: String,
    pub project_id: ProjectId,
    pub reference_versions: Vec<&'static str>,
    pub retained_compatibility_versions: Vec<&'static str>,
    pub record_schema_versions: BTreeMap<&'static str, &'static str>,
    pub capabilities: Vec<NativeV6ProviderCapability>,
    pub structural_registry_version: &'static str,
    pub structural_operations: Vec<OperationDescriptor>,
    pub storage: crate::storage_roles::StorageDiscoveryMetadata,
    pub capability_witness: String,
}

/// Owned authoritative inputs for one CLI/session-neutral v6 workflow call.
#[derive(Clone, Debug)]
pub struct LoadedV6WorkflowDataset {
    pub v6_records: Vec<V6Record>,
    pub change_records: Vec<ElementChangeLedgerRecord>,
}

fn provider_version() -> Result<NonBlankText, MachineError> {
    NonBlankText::new(PROVIDER_VERSION).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("invalid compiled provider version: {error}"),
            false,
        )
    })
}

/// Loads strict stable Elements project metadata.
///
/// # Errors
///
/// Returns a typed failure for missing, unreadable, or invalid metadata.
pub fn load_project_metadata(path: &Path) -> Result<ProjectMetadata, MachineError> {
    let bytes = fs::read(path).map_err(|error| {
        MachineError::new(
            if error.kind() == std::io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else {
                ErrorKind::Internal
            },
            format!("read Elements project metadata {}: {error}", path.display()),
            error.kind() != std::io::ErrorKind::InvalidData,
        )
        .with_detail("path", path.display().to_string())
    })?;
    serde_json::from_slice(&bytes).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "invalid Elements project metadata {}: {error}",
                path.display()
            ),
            false,
        )
        .with_detail("path", path.display().to_string())
    })
}

/// Advertises installed read-only provider operations after validating their source.
///
/// # Errors
///
/// Returns a typed failure when project metadata or the durable ledger is invalid.
pub fn capabilities(
    project_metadata_path: &Path,
    ledger_path: &Path,
) -> Result<ElementsCapabilitiesDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    change_ledger::load(ledger_path)?;
    Ok(ElementsCapabilitiesDocument::baseline(
        provider_version()?,
        metadata.project_id().clone(),
    ))
}

/// Advertises native Specification 6 contracts without changing the retained
/// default provider-discovery response.
///
/// # Errors
///
/// Returns a typed failure when project metadata or the durable change ledger
/// is unavailable or invalid.
pub fn native_v6_capabilities(
    project_metadata_path: &Path,
    ledger_path: &Path,
) -> Result<NativeV6CapabilitiesDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    change_ledger::load(ledger_path)?;
    let manifest = v6_schema_manifest();
    let capabilities = native_v6_capability_entries();
    let structural_operations = provider_operation_entries();
    let storage = crate::storage_roles::storage_discovery_metadata();
    let capability_witness =
        native_v6_capability_witness(&capabilities, &structural_operations, &storage)?;
    Ok(NativeV6CapabilitiesDocument {
        schema_version: V6_CAPABILITIES_SCHEMA_VERSION,
        system_spec_version: manifest.system_spec_version,
        provider: "elements",
        provider_version: PROVIDER_VERSION.into(),
        project_id: metadata.project_id().clone(),
        reference_versions: vec!["4.0"],
        retained_compatibility_versions: manifest.retained_compatibility_versions,
        record_schema_versions: v6_record_schema_versions(),
        structural_registry_version: operation_registry::REGISTRY_SCHEMA_VERSION,
        structural_operations,
        storage,
        capability_witness,
        capabilities,
    })
}

/// Exact installed-provider contract consumed by the audited migration CLI.
///
/// # Errors
///
/// Returns an internal typed failure only if the compile-time capability
/// advertisement cannot be serialized.
pub fn native_v6_migration_provider_contract() -> Result<MigrationProviderContract, MachineError> {
    let capabilities = native_v6_capability_entries();
    let structural_operations = provider_operation_entries();
    let storage = crate::storage_roles::storage_discovery_metadata();
    Ok(MigrationProviderContract {
        provider_id: PROVIDER_VERSION.into(),
        system_spec_version: "6.0".into(),
        planned_assertion_schema_version: elements_schema::V6_PLANNED_ASSERTION_SCHEMA_VERSION
            .into(),
        retained_intent_v5_readable: true,
        retained_change_v2_readable: true,
        append_native_v6: true,
        capability_witness: native_v6_capability_witness(
            &capabilities,
            &structural_operations,
            &storage,
        )?,
    })
}

/// Loads a mixed retained/native architecture stream and an immutable change
/// ledger for one read-only v6 workflow execution.
///
/// Retained v5 intent records are left uninterpreted. Unknown record schemas
/// and malformed native v6 records fail deterministically with source location.
///
/// # Errors
///
/// Returns typed I/O, schema, validation, or change-ledger replay failures.
pub fn load_v6_workflow_dataset(
    records_path: &Path,
    change_ledger_path: &Path,
) -> Result<LoadedV6WorkflowDataset, MachineError> {
    let v6_records = read_v6_workflow_records(records_path, "architecture", false)?;
    let ledger = change_ledger::load(change_ledger_path)?;
    Ok(LoadedV6WorkflowDataset {
        v6_records,
        change_records: ledger.records().to_vec(),
    })
}

/// Composes retained architecture, the current regenerable observation
/// projection, and immutable Element changes for conventional repository reads.
///
/// The observation projection is optional: an absent explicit-refresh output
/// remains an honest evidence gap. A present projection is decoded strictly and
/// may contain only regenerable relationship definitions, lenses, observations,
/// and coverage. This read never invokes scaffold or writes provider state.
///
/// # Errors
///
/// Returns typed failures for unreadable retained inputs, malformed present
/// observations, invalid role composition, or change-ledger replay failures.
pub fn load_composed_v6_workflow_dataset(
    records_path: &Path,
    observations_path: &Path,
    change_ledger_path: &Path,
) -> Result<LoadedV6WorkflowDataset, MachineError> {
    let mut v6_records = read_v6_workflow_records(records_path, "architecture", false)?;
    match load_v6_observation_records(observations_path) {
        Ok(mut observations) => v6_records.append(&mut observations),
        Err(error) if error.kind == ErrorKind::NotFound => {}
        Err(error) => return Err(error),
    }
    let ledger = change_ledger::load(change_ledger_path)?;
    Ok(LoadedV6WorkflowDataset {
        v6_records,
        change_records: ledger.records().to_vec(),
    })
}

/// Loads one strict regenerable v6 observation projection without composing it
/// with authored architecture or history.
///
/// # Errors
/// Returns typed failures for missing, unreadable, malformed, or role-invalid input.
pub fn load_v6_observation_records(path: &Path) -> Result<Vec<V6Record>, MachineError> {
    read_v6_workflow_records(path, "observations", true)
}

fn read_v6_workflow_records(
    records_path: &Path,
    artifact_role: &str,
    observations_only: bool,
) -> Result<Vec<V6Record>, MachineError> {
    let bytes = fs::read(records_path).map_err(|error| {
        MachineError::new(
            if error.kind() == std::io::ErrorKind::NotFound {
                ErrorKind::NotFound
            } else {
                ErrorKind::Internal
            },
            format!(
                "read v6 {artifact_role} records {}: {error}",
                records_path.display()
            ),
            error.kind() != std::io::ErrorKind::InvalidData,
        )
        .with_detail("path", records_path.display().to_string())
    })?;
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!(
                "v6 {artifact_role} records {} are not UTF-8: {error}",
                records_path.display()
            ),
            false,
        )
        .with_detail("path", records_path.display().to_string())
    })?;
    let mut v6_records = Vec::new();
    let mut record_index = 0;
    for (line_index, line) in text.lines().enumerate() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
            continue;
        }
        let envelope = serde_json::from_str::<Value>(trimmed).map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!(
                    "{}:{}: malformed architecture JSON: {error}",
                    records_path.display(),
                    line_index + 1
                ),
                false,
            )
        })?;
        if let Some(record) = decode_v6_workflow_architecture_value(
            envelope,
            record_index,
            &format!("{}:{}", records_path.display(), line_index + 1),
        )? {
            if observations_only && !is_regenerable_observation_record(&record) {
                return Err(MachineError::new(
                    ErrorKind::InvalidInput,
                    format!(
                        "{}:{}: record type is not valid in the regenerable observation role",
                        records_path.display(),
                        line_index + 1
                    ),
                    false,
                )
                .with_detail("record_id", record.record_id()));
            }
            v6_records.push(record);
        }
        record_index += 1;
    }
    Ok(v6_records)
}

const fn is_regenerable_observation_record(record: &V6Record) -> bool {
    matches!(
        record,
        V6Record::RelationshipType(_)
            | V6Record::LensDefinition(_)
            | V6Record::ObservedElement(_)
            | V6Record::ObservedRelationship(_)
            | V6Record::ObservationCoverage(_)
    )
}

/// Strictly decodes caller-supplied workflow authority values without reading
/// or persisting provider state.
///
/// Retained v5 intent values remain readable but are not promoted to native v6
/// records. Native v6 records are strictly decoded and validated. Element
/// change values are fully replayed so invalid amendment histories fail before
/// workflow execution.
///
/// # Errors
///
/// Returns `Unsupported` for a well-formed but unsupported architecture schema
/// or record kind, and `InvalidInput` for malformed known schemas or invalid
/// Element-change records and histories.
pub fn decode_v6_workflow_dataset(
    architecture_records: &[Value],
    change_records: &[Value],
) -> Result<LoadedV6WorkflowDataset, MachineError> {
    let v6_records = architecture_records
        .iter()
        .enumerate()
        .map(|(index, value)| {
            decode_v6_workflow_architecture_value(
                value.clone(),
                index,
                &format!("v6_records[{index}]"),
            )
        })
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .flatten()
        .collect();
    let decoded_changes = change_records
        .iter()
        .enumerate()
        .map(|(index, value)| {
            serde_json::from_value::<ElementChangeLedgerRecord>(value.clone()).map_err(|error| {
                MachineError::new(
                    ErrorKind::InvalidInput,
                    format!("change_records[{index}]: invalid Element change record: {error}"),
                    false,
                )
                .with_detail("record_family", "element_change")
                .with_detail("record_index", index.to_string())
            })
        })
        .collect::<Result<Vec<_>, _>>()?;
    let ledger = ElementChangeLedger::replay(decoded_changes).map_err(|error| {
        MachineError::new(
            ErrorKind::InvalidInput,
            format!("invalid Element change ledger: {error}"),
            false,
        )
    })?;
    Ok(LoadedV6WorkflowDataset {
        v6_records,
        change_records: ledger.records().to_vec(),
    })
}

fn decode_v6_workflow_architecture_value(
    value: Value,
    index: usize,
    location: &str,
) -> Result<Option<V6Record>, MachineError> {
    let Some(schema) = value.get("schema_version").and_then(Value::as_str) else {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!("{location}: architecture record requires a string schema_version"),
            false,
        )
        .with_detail("record_family", "architecture")
        .with_detail("record_index", index.to_string()));
    };
    if schema == V5_INTENT_SCHEMA_VERSION {
        return Ok(None);
    }
    let native_schemas = v6_schema_manifest()
        .record_schema_versions
        .into_values()
        .collect::<Vec<_>>();
    if !native_schemas.contains(&schema) {
        return Err(MachineError::new(
            ErrorKind::Unsupported,
            format!("{location}: unsupported architecture schema {schema:?}"),
            false,
        )
        .with_detail("record_family", "architecture")
        .with_detail("record_index", index.to_string())
        .with_detail("schema_version", schema));
    }
    decode_v6_value(value)
        .map(Some)
        .map_err(|error| v6_decode_error(error, index, location))
}

fn v6_decode_error(error: V6DecodeError, index: usize, location: &str) -> MachineError {
    let kind = if error.code == V6DecodeErrorCode::UnsupportedRecordType {
        ErrorKind::Unsupported
    } else {
        ErrorKind::InvalidInput
    };
    let decode_code = serde_json::to_value(error.code)
        .ok()
        .and_then(|value| value.as_str().map(str::to_owned))
        .unwrap_or_else(|| "unknown".into());
    let mut machine = MachineError::new(kind, format!("{location}: {error}"), false)
        .with_detail("record_family", "architecture")
        .with_detail("record_index", index.to_string())
        .with_detail("decode_code", decode_code);
    if let Some(record_type) = error.record_type {
        machine = machine.with_detail("record_type", record_type);
    }
    if let Some(schema_version) = error.schema_version {
        machine = machine.with_detail("schema_version", schema_version);
    }
    machine
}

fn v6_record_schema_versions() -> BTreeMap<&'static str, &'static str> {
    let mut versions = v6_schema_manifest().record_schema_versions;
    versions.insert(
        "change_anchor",
        elements_schema::ELEMENT_CHANGE_V3_SCHEMA_VERSION,
    );
    versions.insert(
        "change_amendment",
        elements_schema::CHANGE_AMENDMENT_SCHEMA_VERSION,
    );
    versions.insert(
        "migration_audit",
        crate::v6_migration::V6_MIGRATION_AUDIT_SCHEMA_VERSION,
    );
    versions.insert(
        "migration_link",
        crate::v6_migration::V6_MIGRATION_LINK_SCHEMA_VERSION,
    );
    versions.insert("workflow", WORKFLOW_SCHEMA_VERSION);
    versions
}

fn native_v6_capability_entries() -> Vec<NativeV6ProviderCapability> {
    let schema_contracts = [
        ("planned_assertion.records", "planned_assertion"),
        ("semantic_graph.records", "observed_graph"),
        ("relationship_registry.records", "relationship_registry"),
        ("observation_coverage.records", "observation_coverage"),
        ("correspondence.records", "correspondence"),
        ("reconciliation.records", "reconciliation"),
        ("lens_registry.records", "lens_registry"),
        ("change_anchor.records", "change_anchor"),
    ];
    let versions = v6_record_schema_versions();
    let mut capabilities = schema_contracts
        .into_iter()
        .map(|(operation, schema)| NativeV6ProviderCapability {
            operation: operation.into(),
            contract_version: versions[schema].into(),
            availability: ProviderOperationAvailability::Available,
            read_only: true,
            append_only: false,
            command: vec![
                "capabilities".into(),
                "--contract-version".into(),
                "6.0".into(),
            ],
            authority: "elements_architecture_records_only".into(),
        })
        .collect::<Vec<_>>();
    capabilities.sort_by(|left, right| left.operation.cmp(&right.operation));
    capabilities
}

fn provider_operation_entries() -> Vec<OperationDescriptor> {
    operation_registry::operations()
        .iter()
        .filter(|operation| {
            operation
                .transports
                .iter()
                .any(|binding| binding.transport == Transport::Provider)
        })
        .copied()
        .collect()
}

fn native_v6_capability_witness(
    capabilities: &[NativeV6ProviderCapability],
    structural_operations: &[OperationDescriptor],
    storage: &crate::storage_roles::StorageDiscoveryMetadata,
) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(&(
        PROVIDER_VERSION,
        v6_record_schema_versions(),
        capabilities,
        operation_registry::REGISTRY_SCHEMA_VERSION,
        structural_operations,
        storage,
        ["4.0"],
    ))
    .map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("serialize native v6 capability witness: {error}"),
            false,
        )
    })?;
    let mut digest = Sha256::new();
    digest.update(b"elements.provider-capabilities.v6/1\0");
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

/// Produces one deterministic immutable Goals-compatible exact-change snapshot.
///
/// This is strictly read-only: it performs no refresh, scaffold generation,
/// metadata mutation, ledger append, or external-provider contact.
///
/// # Errors
///
/// Returns a typed failure for invalid metadata, ledger bytes, or replay state.
pub fn resolution_document(
    project_metadata_path: &Path,
    ledger_path: &Path,
    freshness: ChangeResolutionFreshness,
) -> Result<ElementChangeResolutionDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    let ledger_bytes = match fs::read(ledger_path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!(
                    "read Element change ledger {}: {error}",
                    ledger_path.display()
                ),
                true,
            )
            .with_detail("path", ledger_path.display().to_string()));
        }
    };
    let ledger = change_ledger::load_snapshot(ledger_path, &ledger_bytes)?;
    let mut changes = ledger
        .effective_history()
        .map_err(|error| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("invalid Element change history: {error}"),
                false,
            )
        })?
        .into_iter()
        .map(|change| resolved_change(&change))
        .collect::<Vec<_>>();
    changes.sort_by(|left, right| {
        left.project_id
            .as_ref()
            .map_or("", elements_schema::ProjectId::as_str)
            .cmp(
                right
                    .project_id
                    .as_ref()
                    .map_or("", elements_schema::ProjectId::as_str),
            )
            .then_with(|| left.native_id.cmp(&right.native_id))
    });
    let content_version = NonBlankText::new(format!("sha256:{:x}", Sha256::digest(&ledger_bytes)))
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("invalid ledger content version: {error}"),
                false,
            )
        })?;
    Ok(ElementChangeResolutionDocument::available(
        metadata.project_id().clone(),
        provider_version()?,
        content_version,
        freshness,
        changes,
    ))
}

/// Resolves one stable planned-Element identity to its current retained v5 fact.
///
/// Missing identities and unavailable, malformed, stale, or incompatible
/// authoritative inputs produce deterministic typed resolution states rather
/// than guessed facts. The operation is strictly read-only and never contacts
/// Goals or Beads.
///
/// # Errors
///
/// Returns a typed failure only when stable project metadata cannot be read.
#[allow(clippy::too_many_lines)] // keeps all exact-resolution degradation paths auditable together
pub fn planned_element_resolution_document(
    context: &DatasetContext,
    project_metadata_path: &Path,
    requested_native_id: &str,
    requested_project_id: Option<&ProjectId>,
    evaluation: &IntentEvaluationOptions,
    freshness: PlannedElementFreshness,
) -> Result<PlannedElementResolutionDocument, MachineError> {
    let metadata = load_project_metadata(project_metadata_path)?;
    let version = provider_version()?;
    let project_id = metadata.project_id().clone();
    let degraded = |availability, freshness, resolution| {
        PlannedElementResolutionDocument::new(
            version.clone(),
            project_id.clone(),
            requested_native_id.to_owned(),
            availability,
            freshness,
            resolution,
            None,
        )
    };

    if requested_native_id.trim().is_empty() || requested_native_id.chars().any(char::is_control) {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Malformed,
        ));
    }
    if requested_project_id.is_some_and(|requested| requested != &project_id) {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    }
    if !crate::robot_reconcile::intent_path(context).is_file() {
        return Ok(degraded(
            PlannedElementAvailability::Unavailable,
            PlannedElementFreshness::Indeterminate,
            PlannedElementResolutionStatus::Unavailable,
        ));
    }

    let response = match robot_plan::plan_node(context, evaluation, requested_native_id) {
        Ok(response) => response,
        Err(error) if error.kind == ErrorKind::NotFound => {
            return Ok(degraded(
                PlannedElementAvailability::Available,
                freshness,
                PlannedElementResolutionStatus::Missing,
            ));
        }
        Err(error) if error.kind == ErrorKind::InvalidInput => {
            return Ok(degraded(
                PlannedElementAvailability::Available,
                PlannedElementFreshness::Indeterminate,
                PlannedElementResolutionStatus::Malformed,
            ));
        }
        Err(_) => {
            return Ok(degraded(
                PlannedElementAvailability::Unavailable,
                PlannedElementFreshness::Indeterminate,
                PlannedElementResolutionStatus::Unavailable,
            ));
        }
    };
    let node = response.node;
    if node.schema_version != V5_INTENT_SCHEMA_VERSION {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    }
    let mut realization_state = planned_realization_state(&node, freshness);
    let Some(revision) = node.current_revision else {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    };
    let Some(plan_kind) = node.plan_kind else {
        return Ok(degraded(
            PlannedElementAvailability::Available,
            freshness,
            PlannedElementResolutionStatus::Incompatible,
        ));
    };
    let current_revision = match (
        NonBlankText::new(revision.id),
        NonBlankText::new(revision.content_witness),
    ) {
        (Ok(id), Ok(content_witness)) => ResolvedPlannedElementRevision {
            id,
            revision: revision.revision,
            content_witness,
        },
        _ => {
            return Ok(degraded(
                PlannedElementAvailability::Available,
                PlannedElementFreshness::Indeterminate,
                PlannedElementResolutionStatus::Malformed,
            ));
        }
    };
    let applicability = if node.applicability_state == "not_applicable"
        || matches!(
            node.lifecycle,
            IntentLifecycle::Withdrawn
                | IntentLifecycle::NotApplicable
                | IntentLifecycle::Superseded
        ) {
        PlannedElementApplicability::NotApplicable
    } else if node.applicability_state == "applicable" {
        PlannedElementApplicability::Applicable
    } else {
        PlannedElementApplicability::Indeterminate
    };
    if applicability == PlannedElementApplicability::NotApplicable {
        realization_state = PlannedElementRealizationState::NotApplicable;
    } else if freshness == PlannedElementFreshness::Stale
        && realization_state == PlannedElementRealizationState::Realized
    {
        realization_state = PlannedElementRealizationState::Stale;
    } else if freshness == PlannedElementFreshness::Indeterminate
        && realization_state == PlannedElementRealizationState::Realized
    {
        realization_state = PlannedElementRealizationState::Indeterminate;
    }
    let primary = node.primary_realization;
    let observed_element_id = if realization_state == PlannedElementRealizationState::Realized {
        primary
            .as_ref()
            .and_then(|value| {
                if value.observed_id.is_empty() {
                    value.candidate_ids.first()
                } else {
                    Some(&value.observed_id)
                }
            })
            .map(|value| ElementId::new(value.clone()))
            .transpose()
            .map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("invalid resolved observed Element identity: {error}"),
                    false,
                )
            })?
    } else {
        None
    };
    let realization_binding_revision_id = primary
        .as_ref()
        .filter(|value| !value.binding_revision_id.is_empty())
        .map(|value| NonBlankText::new(value.binding_revision_id.clone()))
        .transpose()
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("invalid realization-binding revision identity: {error}"),
                false,
            )
        })?;
    let planned_element = ResolvedPlannedElement {
        native_id: NonBlankText::new(node.id).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("invalid resolved planned Element identity: {error}"),
                false,
            )
        })?,
        current_revision,
        lifecycle: node.lifecycle,
        applicability,
        plan_kind,
        realization_state,
        observed_element_id,
        realization_binding_revision_id,
    };
    Ok(PlannedElementResolutionDocument::new(
        version,
        project_id,
        requested_native_id.to_owned(),
        PlannedElementAvailability::Available,
        freshness,
        PlannedElementResolutionStatus::Resolved,
        Some(planned_element),
    ))
}

fn planned_realization_state(
    node: &robot_plan::PlannedNodeView,
    freshness: PlannedElementFreshness,
) -> PlannedElementRealizationState {
    if matches!(
        node.lifecycle,
        IntentLifecycle::Withdrawn | IntentLifecycle::NotApplicable | IntentLifecycle::Superseded
    ) {
        return PlannedElementRealizationState::NotApplicable;
    }
    if !live_planning_lifecycle(node.lifecycle) {
        return PlannedElementRealizationState::NotEvaluated;
    }
    match node.resolution_status.as_str() {
        "unmapped" => PlannedElementRealizationState::Unspecified,
        "missing" => PlannedElementRealizationState::Missing,
        "matched" => PlannedElementRealizationState::Realized,
        "ambiguous" => PlannedElementRealizationState::Ambiguous,
        "overlap" => PlannedElementRealizationState::Overlap,
        "composed" => PlannedElementRealizationState::Composed,
        "stale" => PlannedElementRealizationState::Stale,
        "not_applicable" => PlannedElementRealizationState::NotApplicable,
        "indeterminate"
            if node.primary_realization.as_ref().is_some_and(|primary| {
                primary.candidate_ids.len() == 1 && primary.overlap_plan_ids.is_empty()
            }) =>
        {
            match freshness {
                PlannedElementFreshness::Current => PlannedElementRealizationState::Realized,
                PlannedElementFreshness::Stale => PlannedElementRealizationState::Stale,
                PlannedElementFreshness::Indeterminate => {
                    PlannedElementRealizationState::Indeterminate
                }
            }
        }
        _ => PlannedElementRealizationState::Indeterminate,
    }
}

fn resolved_change(change: &EffectiveElementChange) -> ResolvedElementChange {
    let outcome = change.effective.outcome();
    let lifecycle = if change.invalidated
        || !change.superseded_by.is_empty()
        || matches!(
            outcome,
            ElementChangeOutcome::Reverted
                | ElementChangeOutcome::Superseded
                | ElementChangeOutcome::NoLongerCurrent
        ) {
        ResolvedChangeLifecycle::Tombstoned
    } else {
        ResolvedChangeLifecycle::Resolved
    };
    let applicability = if change.invalidated {
        None
    } else if let Some(status) = change.effective.applicability().status {
        Some(match status {
            ChangeApplicabilityStatus::Applicable => ResolvedChangeApplicability::Applicable,
            ChangeApplicabilityStatus::Inapplicable => ResolvedChangeApplicability::Inapplicable,
            ChangeApplicabilityStatus::Indeterminate => ResolvedChangeApplicability::Indeterminate,
        })
    } else {
        Some(match outcome {
            ElementChangeOutcome::Completed | ElementChangeOutcome::Partial => {
                ResolvedChangeApplicability::Applicable
            }
            ElementChangeOutcome::Reverted
            | ElementChangeOutcome::Superseded
            | ElementChangeOutcome::NoLongerCurrent => ResolvedChangeApplicability::Inapplicable,
            ElementChangeOutcome::Contradicted => ResolvedChangeApplicability::Indeterminate,
        })
    };
    ResolvedElementChange {
        native_id: change.original.change_id().clone(),
        project_id: change.effective.applicability().project_id.clone(),
        lifecycle,
        applicability,
    }
}

#[cfg(test)]
mod tests {
    use std::io::Write as _;

    use super::*;

    fn jsonl_values(input: &str) -> Vec<Value> {
        input
            .lines()
            .map(str::trim)
            .filter(|line| !line.is_empty() && !line.starts_with('#') && !line.starts_with("//"))
            .map(|line| serde_json::from_str(line).unwrap())
            .collect()
    }

    fn assert_error_parity(
        file_error: &MachineError,
        inline_error: &MachineError,
        expected_kind: ErrorKind,
    ) {
        assert_eq!(file_error.kind, expected_kind);
        assert_eq!(inline_error.kind, expected_kind);
        assert_eq!(file_error.code, inline_error.code);
        assert_eq!(file_error.recoverable, inline_error.recoverable);
        assert_eq!(file_error.details, inline_error.details);
    }

    fn fixture() -> (tempfile::TempDir, std::path::PathBuf, std::path::PathBuf) {
        let root = tempfile::tempdir().unwrap();
        let metadata = root.path().join("elements.project.json");
        let ledger = root.path().join("elements.changes.jsonl");
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:current"}"#,
        )
        .unwrap();
        fs::write(
            &ledger,
            concat!(
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:active\",\"revision\":1,\"action\":\"modify\",\"reason\":\"active fixture\",\"element_ids\":[\"el:active\"],\"provenance\":\"imported\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{},\"outcome\":\"completed\"}\n",
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:tombstone\",\"revision\":1,\"action\":\"modify\",\"reason\":\"old fixture\",\"element_ids\":[\"el:old\"],\"provenance\":\"imported\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{},\"outcome\":\"superseded\"}\n",
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:other\",\"revision\":1,\"action\":\"modify\",\"reason\":\"cross project fixture\",\"element_ids\":[\"el:other\"],\"provenance\":\"external\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{\"status\":\"inapplicable\",\"project_id\":\"project:other\"},\"outcome\":\"completed\"}\n",
                "{\"schema_version\":\"elements.change/1.0\",\"record_type\":\"element_change\",\"change_id\":\"element-change:uncertain\",\"revision\":1,\"action\":\"modify\",\"reason\":\"indeterminate fixture\",\"element_ids\":[\"el:uncertain\"],\"provenance\":\"external\",\"producer\":\"test\",\"recorded_at\":\"2026-07-20T00:00:00Z\",\"applicability\":{\"status\":\"indeterminate\"},\"outcome\":\"contradicted\"}\n",
            ),
        )
        .unwrap();
        (root, metadata, ledger)
    }

    fn planned_fixture() -> (tempfile::TempDir, std::path::PathBuf, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        let metadata = root.path().join("elements.project.json");
        let scaffold = root.path().join("elements.scaffold.jsonl");
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":"project:current"}"#,
        )
        .unwrap();
        fs::write(
            &scaffold,
            "{\"record_type\":\"element\",\"id\":\"el:api\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/api.rs\"}}\n",
        )
        .unwrap();
        fs::write(
            root.path().join("elements.intent.jsonl"),
            concat!(
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:1\",\"planned_element_id\":\"plan:api\",\"revision\":1,\"content_witness\":\"sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa\",\"recorded_at\":\"2026-07-23T00:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:current\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"proposed\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"el:api\"},\"realization_binding_revision_id\":\"binding:api:1\"}\n",
                "{\"schema_version\":\"elements.intent/3.0\",\"record_type\":\"planned_element\",\"id\":\"plan-revision:api:2\",\"planned_element_id\":\"plan:api\",\"revision\":2,\"content_witness\":\"sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb\",\"recorded_at\":\"2026-07-23T01:00:00Z\",\"provenance\":\"declared\",\"project_id\":\"project:current\",\"name\":\"API\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"plan_kind\":\"concrete\",\"realization\":\"expected\",\"primary_realization\":{\"mechanism\":\"element_id\",\"element_id\":\"el:api\"},\"realization_binding_revision_id\":\"binding:api:2\"}\n",
                "{\"schema_version\":\"elements.intent/2.0\",\"record_type\":\"planned_element\",\"id\":\"plan:legacy\",\"provenance\":\"declared\",\"project_id\":\"project:current\",\"name\":\"Legacy\",\"specificity\":\"file\",\"lifecycle\":\"accepted\",\"realization\":\"expected\",\"mappings\":[{\"id\":\"legacy\",\"element_ids\":[\"el:api\"]}]}\n",
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, metadata, context)
    }

    #[test]
    fn exact_document_matches_goals_contract_and_is_byte_stable() {
        let (_root, metadata, ledger) = fixture();
        let first =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).unwrap();
        let second =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).unwrap();
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
        assert_eq!(first.project_id().as_str(), "project:current");
        assert_eq!(
            first.changes()[0].native_id.as_str(),
            "element-change:active"
        );
        assert_eq!(
            first.changes()[1].native_id.as_str(),
            "element-change:tombstone"
        );
        assert_eq!(
            first.changes()[1].lifecycle,
            ResolvedChangeLifecycle::Tombstoned
        );
        assert_eq!(
            first.changes()[2].applicability,
            Some(ResolvedChangeApplicability::Indeterminate)
        );
        assert_eq!(
            first.changes()[3].project_id.as_ref().unwrap().as_str(),
            "project:other"
        );
        assert_eq!(
            first.changes()[3].lifecycle,
            ResolvedChangeLifecycle::Resolved
        );
        assert_eq!(
            first.changes()[3].applicability,
            Some(ResolvedChangeApplicability::Inapplicable)
        );
        assert!(
            first
                .changes()
                .iter()
                .all(|fact| fact.native_id.as_str() != "element-change:absent")
        );
        let goals_shape: serde_json::Value =
            serde_json::from_slice(&serde_json::to_vec(&first).unwrap()).unwrap();
        assert_eq!(
            goals_shape["contract_version"],
            "elements.change-resolution/1.0"
        );
        assert_eq!(goals_shape["capability"], "available");
    }

    #[test]
    fn stale_and_indeterminate_freshness_are_explicit_and_content_digest_changes() {
        let (_root, metadata, ledger) = fixture();
        let stale =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Stale).unwrap();
        assert_eq!(stale.freshness(), ChangeResolutionFreshness::Stale);
        let before = serde_json::to_value(&stale).unwrap()["content_version"].clone();
        let mut file = fs::OpenOptions::new().append(true).open(&ledger).unwrap();
        file.write_all(b"\n").unwrap();
        let after =
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Indeterminate)
                .unwrap();
        assert_eq!(after.freshness(), ChangeResolutionFreshness::Indeterminate);
        assert_ne!(
            serde_json::to_value(after).unwrap()["content_version"],
            before
        );
    }

    #[test]
    fn capabilities_validate_sources_and_advertise_only_read_operations() {
        let (_root, metadata, ledger) = fixture();
        let document = capabilities(&metadata, &ledger).unwrap();
        assert_eq!(document.capabilities().len(), 1);
        assert!(document.capabilities().iter().all(|item| item.read_only));
        assert_eq!(
            document.capabilities()[0].contract_version.as_str(),
            "elements.change-resolution/1.0"
        );
        fs::write(&ledger, "{broken\n").unwrap();
        assert!(capabilities(&metadata, &ledger).is_err());
    }

    #[test]
    #[allow(clippy::too_many_lines)]
    fn native_v6_capabilities_are_independent_versioned_and_witnessed() {
        let (_root, metadata, ledger) = fixture();
        let legacy = serde_json::to_value(capabilities(&metadata, &ledger).unwrap()).unwrap();
        let native = native_v6_capabilities(&metadata, &ledger).unwrap();
        assert_eq!(legacy["schema_version"], "elements.capabilities/1.0");
        assert_eq!(native.schema_version, V6_CAPABILITIES_SCHEMA_VERSION);
        assert_eq!(native.reference_versions, ["4.0"]);
        assert_eq!(
            native.record_schema_versions["planned_assertion"],
            "elements.intent/4.0"
        );
        assert_eq!(
            native.record_schema_versions["change_anchor"],
            "elements.change/3.0"
        );
        assert_eq!(
            native.structural_registry_version,
            operation_registry::REGISTRY_SCHEMA_VERSION
        );
        assert_eq!(native.storage.roles.len(), 5);
        assert!(
            native
                .storage
                .canonical_artifacts
                .values()
                .flatten()
                .all(|path| !path.contains("legacy") && !path.contains("v4-v5-source"))
        );
        assert!(!native.structural_operations.is_empty());
        assert!(
            native
                .structural_operations
                .windows(2)
                .all(|pair| pair[0].id.as_str() < pair[1].id.as_str())
        );
        for operation in &native.structural_operations {
            assert!(
                operation
                    .transports
                    .iter()
                    .any(|binding| binding.transport == Transport::Provider)
            );
            let id = operation.id.as_str();
            assert!(!id.contains("context") && !id.contains("task") && !id.contains("automation"));
        }
        for operation in [
            "structural.node",
            "structural.graph",
            "structural.impact",
            "architecture.assertion.list",
            "architecture.reconcile",
            "change.inspect",
        ] {
            assert!(
                native
                    .structural_operations
                    .iter()
                    .any(|candidate| candidate.id.as_str() == operation)
            );
        }
        for operation in [
            "planned_assertion.records",
            "semantic_graph.records",
            "relationship_registry.records",
            "observation_coverage.records",
            "correspondence.records",
            "reconciliation.records",
            "change_anchor.records",
            "lens_registry.records",
        ] {
            assert!(
                native
                    .capabilities
                    .iter()
                    .any(|capability| capability.operation == operation),
                "missing independent capability {operation}"
            );
        }
        for retired in [
            "legacy.planned_element.resolve",
            "migration.audit",
            "migration.apply",
            "workflow.orient",
            "workflow.propose_architecture",
            "workflow.review_architecture_proposal",
            "workflow.get_change_contract",
            "workflow.check_proposed_change",
            "workflow.reconcile",
            "workflow.explain_violation",
            "workflow.show_lens",
        ] {
            assert!(
                native
                    .capabilities
                    .iter()
                    .all(|capability| capability.operation != retired),
                "retired provider operation remains advertised: {retired}"
            );
        }
        assert!(native.capability_witness.starts_with("sha256:"));
        assert_eq!(
            native.capability_witness,
            native_v6_migration_provider_contract()
                .unwrap()
                .capability_witness
        );
    }

    #[test]
    fn workflow_loader_reads_native_and_retained_inputs_without_writes() {
        let root = tempfile::tempdir().unwrap();
        let records = root.path().join("elements.v6.jsonl");
        let changes = root.path().join("elements.changes.jsonl");
        let retained = include_str!("../../../testdata/specification-v6/migration-v5-intent.jsonl");
        let native = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
        fs::write(&records, format!("{retained}{native}")).unwrap();
        fs::write(
            &changes,
            include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl"),
        )
        .unwrap();
        let before_records = fs::read(&records).unwrap();
        let before_changes = fs::read(&changes).unwrap();
        let loaded = load_v6_workflow_dataset(&records, &changes).unwrap();
        assert!(!loaded.v6_records.is_empty());
        assert!(!loaded.change_records.is_empty());
        assert_eq!(fs::read(records).unwrap(), before_records);
        assert_eq!(fs::read(changes).unwrap(), before_changes);
    }

    #[test]
    fn conventional_loader_composes_roles_without_refreshing_missing_observations() {
        let root = tempfile::tempdir().unwrap();
        let records = root.path().join("elements.v6.jsonl");
        let observations = root.path().join("elements.observations.jsonl");
        let missing = root.path().join("missing-observations.jsonl");
        let changes = root.path().join("elements.changes.jsonl");
        let values = jsonl_values(include_str!(
            "../../../testdata/specification-v6/wire-contracts.jsonl"
        ));
        let is_observation = |value: &Value| {
            matches!(
                value["record_type"].as_str(),
                Some(
                    "relationship_type_definition"
                        | "lens_definition"
                        | "observed_element"
                        | "observed_relationship"
                        | "observation_coverage"
                )
            )
        };
        let retained = values
            .iter()
            .filter(|value| !is_observation(value))
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        let observed = values
            .iter()
            .filter(|value| is_observation(value))
            .map(Value::to_string)
            .collect::<Vec<_>>()
            .join("\n");
        fs::write(&records, format!("{retained}\n")).unwrap();
        fs::write(&observations, format!("{observed}\n")).unwrap();
        fs::write(
            &changes,
            include_bytes!("../../../testdata/specification-v6/change-anchors.jsonl"),
        )
        .unwrap();

        let composed =
            load_composed_v6_workflow_dataset(&records, &observations, &changes).unwrap();
        assert!(composed.v6_records.len() > values.len() / 2);
        assert!(
            composed
                .v6_records
                .iter()
                .any(|record| matches!(record, V6Record::PlannedAssertion(_)))
        );
        assert!(
            composed
                .v6_records
                .iter()
                .any(|record| matches!(record, V6Record::ObservedElement(_)))
        );

        let without_observations =
            load_composed_v6_workflow_dataset(&records, &missing, &changes).unwrap();
        assert!(
            without_observations
                .v6_records
                .iter()
                .all(|record| !matches!(record, V6Record::ObservedElement(_)))
        );
        assert!(
            !missing.exists(),
            "read must not refresh missing observations"
        );

        let authored = values
            .iter()
            .find(|value| value["record_type"] == "planned_architecture_assertion")
            .unwrap();
        fs::write(&observations, format!("{authored}\n")).unwrap();
        let error =
            load_composed_v6_workflow_dataset(&records, &observations, &changes).unwrap_err();
        assert_eq!(error.kind, ErrorKind::InvalidInput);
        assert!(error.message.contains("regenerable observation role"));
    }

    #[test]
    fn workflow_inline_decoder_matches_file_loader_for_valid_mixed_authorities() {
        let root = tempfile::tempdir().unwrap();
        let records_path = root.path().join("elements.v6.jsonl");
        let changes_path = root.path().join("elements.changes.jsonl");
        let retained = include_str!("../../../testdata/specification-v6/migration-v5-intent.jsonl");
        let native = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");
        let changes = include_str!("../../../testdata/specification-v6/change-anchors.jsonl");
        fs::write(&records_path, format!("{retained}{native}")).unwrap();
        fs::write(&changes_path, changes).unwrap();

        let file = load_v6_workflow_dataset(&records_path, &changes_path).unwrap();
        let mut architecture_values = jsonl_values(retained);
        architecture_values.extend(jsonl_values(native));
        let inline =
            decode_v6_workflow_dataset(&architecture_values, &jsonl_values(changes)).unwrap();

        assert_eq!(
            format!("{:?}", file.v6_records),
            format!("{:?}", inline.v6_records)
        );
        assert_eq!(file.change_records, inline.change_records);
    }

    #[test]
    fn workflow_decoders_classify_unknown_schema_as_unsupported_with_parity() {
        let root = tempfile::tempdir().unwrap();
        let records_path = root.path().join("elements.v6.jsonl");
        let changes_path = root.path().join("elements.changes.jsonl");
        let value = serde_json::json!({
            "schema_version": "elements.future/1.0",
            "record_type": "future_architecture"
        });
        fs::write(&records_path, format!("{value}\n")).unwrap();

        let file_error = load_v6_workflow_dataset(&records_path, &changes_path).unwrap_err();
        let inline_error = decode_v6_workflow_dataset(&[value], &[]).unwrap_err();

        assert_error_parity(&file_error, &inline_error, ErrorKind::Unsupported);
        assert_eq!(
            inline_error
                .details
                .get("schema_version")
                .map(String::as_str),
            Some("elements.future/1.0")
        );
    }

    #[test]
    fn workflow_decoders_classify_malformed_native_record_as_invalid_with_parity() {
        let root = tempfile::tempdir().unwrap();
        let records_path = root.path().join("elements.v6.jsonl");
        let changes_path = root.path().join("elements.changes.jsonl");
        let value = serde_json::json!({
            "schema_version": elements_schema::V6_PLANNED_ASSERTION_SCHEMA_VERSION,
            "record_type": "planned_architecture_assertion"
        });
        fs::write(&records_path, format!("{value}\n")).unwrap();

        let file_error = load_v6_workflow_dataset(&records_path, &changes_path).unwrap_err();
        let inline_error = decode_v6_workflow_dataset(&[value], &[]).unwrap_err();

        assert_error_parity(&file_error, &inline_error, ErrorKind::InvalidInput);
        assert_eq!(
            inline_error.details.get("decode_code").map(String::as_str),
            Some("malformed_core_record")
        );
    }

    #[test]
    fn workflow_decoders_reject_invalid_change_history_with_parity() {
        let root = tempfile::tempdir().unwrap();
        let records_path = root.path().join("elements.v6.jsonl");
        let changes_path = root.path().join("elements.changes.jsonl");
        fs::write(&records_path, "").unwrap();
        let amendment = serde_json::json!({
            "schema_version": elements_schema::CHANGE_AMENDMENT_SCHEMA_VERSION,
            "record_type": "change_amendment",
            "amendment_id": "amendment:orphan",
            "target_change_id": "change:missing",
            "revision": 1,
            "action": {"kind": "invalidation"},
            "reason": "orphan history fixture",
            "producer": "test",
            "recorded_at": "2026-07-28T00:00:00Z"
        });
        fs::write(&changes_path, format!("{amendment}\n")).unwrap();

        let file_error = load_v6_workflow_dataset(&records_path, &changes_path).unwrap_err();
        let inline_error = decode_v6_workflow_dataset(&[], &[amendment]).unwrap_err();

        assert_error_parity(&file_error, &inline_error, ErrorKind::InvalidInput);
    }

    #[test]
    fn planned_element_resolution_returns_current_revision_and_singular_realization() {
        let (_root, metadata, context) = planned_fixture();
        let document = planned_element_resolution_document(
            &context,
            &metadata,
            "plan:api",
            Some(&ProjectId::new("project:current").unwrap()),
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            document.resolution(),
            PlannedElementResolutionStatus::Resolved
        );
        assert_eq!(
            document.availability(),
            PlannedElementAvailability::Available
        );
        let fact = document.planned_element().unwrap();
        assert_eq!(fact.native_id.as_str(), "plan:api");
        assert_eq!(fact.current_revision.id.as_str(), "plan-revision:api:2");
        assert_eq!(fact.current_revision.revision, 2);
        assert_eq!(
            fact.current_revision.content_witness.as_str(),
            "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb"
        );
        assert_eq!(fact.lifecycle, IntentLifecycle::Accepted);
        assert_eq!(fact.applicability, PlannedElementApplicability::Applicable);
        assert_eq!(
            fact.realization_state,
            PlannedElementRealizationState::Realized
        );
        assert_eq!(
            fact.observed_element_id.as_ref().unwrap().as_str(),
            "el:api"
        );
        assert_eq!(
            fact.realization_binding_revision_id
                .as_ref()
                .unwrap()
                .as_str(),
            "binding:api:2"
        );
    }

    #[test]
    fn planned_element_resolution_degrades_deterministically() {
        let (_root, metadata, context) = planned_fixture();
        let cases = [
            (
                "plan:missing",
                None,
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Missing,
            ),
            (
                "",
                None,
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Malformed,
            ),
            (
                "plan:legacy",
                None,
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Incompatible,
            ),
            (
                "plan:api",
                Some(ProjectId::new("project:other").unwrap()),
                PlannedElementFreshness::Current,
                PlannedElementResolutionStatus::Incompatible,
            ),
        ];
        for (id, requested_project, freshness, expected) in cases {
            let document = planned_element_resolution_document(
                &context,
                &metadata,
                id,
                requested_project.as_ref(),
                &IntentEvaluationOptions::default(),
                freshness,
            )
            .unwrap();
            assert_eq!(document.resolution(), expected, "id={id:?}");
            assert!(document.planned_element().is_none());
        }

        let stale = planned_element_resolution_document(
            &context,
            &metadata,
            "plan:api",
            None,
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Stale,
        )
        .unwrap();
        assert_eq!(
            stale.planned_element().unwrap().realization_state,
            PlannedElementRealizationState::Stale
        );
        assert!(
            stale
                .planned_element()
                .unwrap()
                .observed_element_id
                .is_none()
        );
    }

    #[test]
    fn unavailable_and_malformed_intent_do_not_become_missing_plans() {
        let (root, metadata, context) = planned_fixture();
        let unavailable_root = tempfile::tempdir().unwrap();
        let unavailable_scaffold = unavailable_root.path().join("elements.scaffold.jsonl");
        fs::write(&unavailable_scaffold, "").unwrap();
        let unavailable_context =
            DatasetContext::load(Some(&unavailable_scaffold), unavailable_root.path()).unwrap();
        let unavailable = planned_element_resolution_document(
            &unavailable_context,
            &metadata,
            "plan:api",
            None,
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            unavailable.resolution(),
            PlannedElementResolutionStatus::Unavailable
        );
        assert_eq!(
            unavailable.availability(),
            PlannedElementAvailability::Unavailable
        );

        fs::write(root.path().join("elements.intent.jsonl"), "{broken\n").unwrap();
        let malformed = planned_element_resolution_document(
            &context,
            &metadata,
            "plan:api",
            None,
            &IntentEvaluationOptions::default(),
            PlannedElementFreshness::Current,
        )
        .unwrap();
        assert_eq!(
            malformed.resolution(),
            PlannedElementResolutionStatus::Malformed
        );
        assert_eq!(
            malformed.availability(),
            PlannedElementAvailability::Available
        );
    }

    #[test]
    fn missing_or_invalid_project_metadata_never_infers_identity_from_path() {
        let (root, metadata, ledger) = fixture();
        let missing = root.path().join("missing.project.json");
        assert!(
            resolution_document(&missing, &ledger, ChangeResolutionFreshness::Current).is_err()
        );
        fs::write(
            &metadata,
            r#"{"schema_version":"elements.project/1.0","provider":"elements","project_id":""}"#,
        )
        .unwrap();
        assert!(
            resolution_document(&metadata, &ledger, ChangeResolutionFreshness::Current).is_err()
        );
    }
}
