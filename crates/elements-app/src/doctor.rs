//! Read-only integrity audit for canonical Elements authorities.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{Cursor, Read},
    path::{Path, PathBuf},
};

use elements_core::{
    intent_view::{IntentStructureFindingKind, RootBindingConfidence},
    jsonl,
    planned_assertions::assertion_lifecycle_policy,
};
use elements_schema::{
    AssertionEndpoint, AssertionLifecycle, AssertionLifecycleDecisionKind, ElementKind,
    PlannedAssertionTarget, PlannedCorrespondenceRevision, V6Identity, V6Record, V6ValidationCode,
    V8IntentElement, WorkingIntentLifecycle, decode_v6_record, validate_v6_records,
    validate_v8_intent_element,
};
use serde::Serialize;
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

pub const DOCTOR_SCHEMA_VERSION: &str = "elements.doctor/1.0";
pub const DEFAULT_MAX_FINDINGS: usize = 256;
pub const MAX_FINDINGS: usize = 2_048;
pub const DOCTOR_DETECTOR_CODES: &[&str] = &[
    "authority.invalid_utf8",
    "authority.missing",
    "chunked_intent.audit_error",
    "chunked_intent.containment.cycle",
    "chunked_intent.correspondence.dangling_intent",
    "chunked_intent.correspondence.pinned_revision_mismatch",
    "chunked_intent.correspondence.schema_error",
    "chunked_intent.identity.duplicate_revision",
    "chunked_intent.parent.dangling",
    "chunked_intent.root.multiple_explicit",
    "chunked_intent.root.parent_conflict",
    "authority.project_identity_changed",
    "correspondence.dangling_assertion_endpoint",
    "correspondence.dangling_element_endpoint",
    "correspondence.duplicate_predecessor",
    "correspondence.malformed_replacement_link",
    "correspondence.retained_validation",
    "correspondence.revision_gap",
    "identity.scaffold_registry_mismatch",
    "observations.foreign_record",
    "observed_relationship.dangling_element_endpoint",
    "planned_assertion.dangling_endpoint",
    "planned_assertion.illegal_lifecycle_transition",
    "planned_assertion.malformed_lifecycle_decision",
    "planned_assertion.malformed_replacement_link",
    "planned_assertion.project_identity_changed",
    "planned_assertion.retained_validation",
    "planned_assertion.target_identity_changed",
    "planned_assertion.terminal_reopened",
    "planned_correspondence_v7.ambiguous_revision",
    "planned_correspondence_v7.dangling_intent",
    "planned_correspondence_v7.decode_error",
    "planned_correspondence_v7.invalid_utf8",
    "planned_correspondence_v7.pin_not_accepted",
    "planned_correspondence_v7.pinned_version_mismatch",
    "planned_correspondence_v7.pinned_version_unavailable",
    "planned_correspondence_v7.predecessor_mismatch",
    "planned_correspondence_v7.revision_gap",
    "planned_correspondence_v7.schema_error",
    "project_metadata.decode_error",
    "registry.decode_error",
    "registry.duplicate_identity",
    "registry.validation_error",
    "scaffold.schema_error",
    "v6.content_witness",
    "v6.dangling_reference",
    "v6.decode_error",
    "v6.duplicate_revision_identity",
    "v6.revision_gap",
    "v6.schema_error",
    "working_intent.decode_error",
    "working_intent.duplicate_identity",
    "working_intent.bound_exceeded",
    "working_intent.schema_error",
    "consistency.scope.selection_mismatch",
    "consistency.hierarchy.duplicate_identity",
    "consistency.hierarchy.primary_parent_mismatch",
    "consistency.pagination.duplicate_identity",
    "consistency.pagination.skipped_identity",
    "consistency.pagination.count_mismatch",
    "consistency.pagination.continuation_mismatch",
    "consistency.reconciliation.root_mismatch",
    "consistency.reconciliation.count_mismatch",
];

const CONSISTENCY_EXAMPLE_LIMIT: usize = 8;

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorHealth {
    Healthy,
    Findings,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Ord, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorSeverity {
    Error,
    Warning,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DoctorFinding {
    pub finding_id: String,
    pub code: String,
    pub severity: DoctorSeverity,
    pub message: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_path: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub line: Option<usize>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub record_id: Option<String>,
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    pub evidence: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorContinuation {
    pub offset: usize,
    pub limit: usize,
    pub total: usize,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct DoctorReport {
    pub schema_version: &'static str,
    pub ok: bool,
    pub health: DoctorHealth,
    pub scanned_counts: BTreeMap<String, usize>,
    pub findings: Vec<DoctorFinding>,
    pub total_findings: usize,
    pub truncated: bool,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<DoctorContinuation>,
}

#[derive(Clone, Debug)]
pub struct DoctorOptions {
    pub max_findings: usize,
    pub offset: usize,
    /// Run bounded cross-operation architecture consistency checks.
    pub deep: bool,
}

impl Default for DoctorOptions {
    fn default() -> Self {
        Self {
            max_findings: DEFAULT_MAX_FINDINGS,
            offset: 0,
            deep: false,
        }
    }
}

#[derive(Clone, Debug)]
struct LocatedRecord {
    record: V6Record,
    source_path: PathBuf,
    line: usize,
}

#[derive(Clone, Debug)]
struct LocatedV7Revision {
    record: PlannedCorrespondenceRevision,
    source_path: PathBuf,
    line: usize,
}

#[derive(Clone, Debug)]
struct FindingDraft {
    finding: DoctorFinding,
    sort_key: String,
}

#[cfg(test)]
#[derive(Clone, Debug)]
struct ProgressivePageAudit {
    input_continuation: Option<String>,
    ids: Vec<String>,
    total: usize,
    returned: usize,
    truncated: bool,
    continuation: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
struct ConsistencyProblem {
    code: &'static str,
    message: &'static str,
    ids: Vec<String>,
}

#[derive(Clone, Debug)]
struct HierarchyAuditRow {
    id: String,
    projected_parent: Option<String>,
    canonical_primary_parent: Option<String>,
    contextual_alias: bool,
}

#[derive(Clone, Debug)]
struct ReconciliationAudit {
    explicit_roots: usize,
    root_binding: RootBindingConfidence,
    binding_count: usize,
    has_indeterminate_finding: bool,
    total: usize,
    returned: usize,
    detail_count: usize,
    finding_count: usize,
    pinned: usize,
    unpinned: usize,
    has_more: bool,
    has_continuation: bool,
}

/// Audit every configured canonical authority without writing any repository state.
///
/// # Errors
///
/// Returns a typed command error for invalid bounds, a missing repository authority
/// directory, or a hard I/O failure that prevents the audit from completing.
pub fn audit(
    repository_root: &Path,
    options: &DoctorOptions,
) -> Result<DoctorReport, MachineError> {
    if !(1..=MAX_FINDINGS).contains(&options.max_findings) {
        return Err(MachineError::new(
            ErrorKind::InvalidInput,
            format!("max_findings must be between 1 and {MAX_FINDINGS}"),
            false,
        ));
    }
    let elements = repository_root.join(".elements");
    if !elements.is_dir() {
        return Err(MachineError::new(
            ErrorKind::NotFound,
            format!(
                "Elements authority directory is missing: {}",
                elements.display()
            ),
            true,
        ));
    }

    let mut audit = Audit::new(repository_root);
    audit.scan_project_metadata(&elements.join("elements.project.json"))?;
    audit.scan_registry(&elements.join("elements.registry.jsonl"))?;
    audit.scan_scaffold(&elements.join("elements.scaffold.jsonl"))?;
    audit.scan_v6_file(
        &elements.join("elements.observations.jsonl"),
        "observations",
        true,
    )?;
    audit.scan_v6_file(&elements.join("elements.v6.jsonl"), "authority", false)?;
    audit.scan_working_intent(
        &repository_root.join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE),
    )?;
    audit.scan_planned_correspondence_v7(
        &repository_root
            .join(crate::planned_correspondence_gate::DEFAULT_PLANNED_CORRESPONDENCE_STORE),
    )?;
    if options.deep {
        audit.scan_chunked_intent(
            &repository_root.join(crate::chunked_snapshot_store::DEFAULT_CHUNKED_SNAPSHOT_STORE),
        );
    }
    audit.cross_validate();
    if options.deep {
        audit.cross_operation_validate();
    }

    let mut findings = audit.findings;
    findings.sort_by(|left, right| left.sort_key.cmp(&right.sort_key));
    let total_findings = findings.len();
    let limit = options.max_findings;
    let offset = options.offset.min(total_findings);
    let end = offset.saturating_add(limit).min(total_findings);
    let page = findings[offset..end]
        .iter()
        .map(|draft| draft.finding.clone())
        .collect::<Vec<_>>();
    let truncated = end < total_findings;
    Ok(DoctorReport {
        schema_version: DOCTOR_SCHEMA_VERSION,
        ok: total_findings == 0,
        health: if total_findings == 0 {
            DoctorHealth::Healthy
        } else {
            DoctorHealth::Findings
        },
        scanned_counts: audit.scanned_counts,
        findings: page,
        total_findings,
        truncated,
        continuation: truncated.then_some(DoctorContinuation {
            offset: end,
            limit,
            total: total_findings,
        }),
    })
}

struct Audit<'a> {
    repository_root: &'a Path,
    findings: Vec<FindingDraft>,
    scanned_counts: BTreeMap<String, usize>,
    v6_records: Vec<LocatedRecord>,
    assertion_records: Vec<LocatedRecord>,
    correspondence_records: Vec<LocatedRecord>,
    planned_v7_records: Vec<LocatedV7Revision>,
    working_intent_ids: BTreeSet<String>,
    observed_element_ids: BTreeSet<String>,
    scaffold_ids: BTreeSet<String>,
    scaffold_element_ids: BTreeSet<String>,
    registry_ids: BTreeSet<String>,
    scaffold_locations: BTreeMap<String, (PathBuf, usize)>,
    project_id: Option<String>,
}

impl<'a> Audit<'a> {
    fn new(repository_root: &'a Path) -> Self {
        Self {
            repository_root,
            findings: Vec::new(),
            scanned_counts: BTreeMap::new(),
            v6_records: Vec::new(),
            assertion_records: Vec::new(),
            correspondence_records: Vec::new(),
            planned_v7_records: Vec::new(),
            working_intent_ids: BTreeSet::new(),
            observed_element_ids: BTreeSet::new(),
            scaffold_ids: BTreeSet::new(),
            scaffold_element_ids: BTreeSet::new(),
            registry_ids: BTreeSet::new(),
            scaffold_locations: BTreeMap::new(),
            project_id: None,
        }
    }

    fn count(&mut self, key: &str, amount: usize) {
        *self.scanned_counts.entry(key.to_owned()).or_default() += amount;
    }

    fn source(&self, path: &Path) -> String {
        path.strip_prefix(self.repository_root)
            .unwrap_or(path)
            .display()
            .to_string()
    }

    #[allow(clippy::too_many_arguments)] // Finding identity, location, and evidence remain explicit.
    fn add(
        &mut self,
        code: impl Into<String>,
        severity: DoctorSeverity,
        message: impl Into<String>,
        path: Option<&Path>,
        line: Option<usize>,
        record_id: Option<String>,
        evidence: BTreeMap<String, Value>,
    ) {
        let code = code.into();
        let source_path = path.map(|value| self.source(value));
        let message = message.into();
        let sort_key = format!(
            "{}\0{}\0{:010}\0{}\0{}",
            code,
            source_path.as_deref().unwrap_or_default(),
            line.unwrap_or_default(),
            record_id.as_deref().unwrap_or_default(),
            message
        );
        let finding_id = doctor_finding_id(
            &code,
            source_path.as_deref(),
            line,
            record_id.as_deref(),
            &evidence,
        );
        self.findings.push(FindingDraft {
            sort_key,
            finding: DoctorFinding {
                finding_id,
                code,
                severity,
                message,
                source_path,
                line,
                record_id,
                evidence,
            },
        });
    }

    fn missing(&mut self, path: &Path, family: &str) {
        self.add(
            "authority.missing",
            DoctorSeverity::Error,
            format!("configured {family} authority is missing"),
            Some(path),
            None,
            None,
            BTreeMap::from([(String::from("authority"), Value::String(family.into()))]),
        );
    }

    fn read(&mut self, path: &Path, family: &str) -> Result<Option<String>, MachineError> {
        match fs::read(path) {
            Ok(bytes) => match String::from_utf8(bytes) {
                Ok(text) => Ok(Some(text)),
                Err(error) => {
                    self.add(
                        "authority.invalid_utf8",
                        DoctorSeverity::Error,
                        format!("{family} authority is not valid UTF-8"),
                        Some(path),
                        None,
                        None,
                        BTreeMap::from([(
                            String::from("valid_up_to"),
                            (error.utf8_error().valid_up_to()).into(),
                        )]),
                    );
                    Ok(None)
                }
            },
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => {
                self.missing(path, family);
                Ok(None)
            }
            Err(error) => Err(MachineError::new(
                ErrorKind::Internal,
                format!("read {family} authority {}: {error}", path.display()),
                true,
            )),
        }
    }

    fn scan_project_metadata(&mut self, path: &Path) -> Result<(), MachineError> {
        let Some(text) = self.read(path, "project metadata")? else {
            return Ok(());
        };
        self.count("project_metadata", 1);
        match serde_json::from_str::<elements_schema::ProjectMetadata>(&text) {
            Ok(metadata) => self.project_id = Some(metadata.project_id().as_str().to_owned()),
            Err(error) => self.add(
                "project_metadata.decode_error",
                DoctorSeverity::Error,
                format!("project metadata is malformed: {error}"),
                Some(path),
                None,
                None,
                BTreeMap::new(),
            ),
        }
        Ok(())
    }

    fn scan_registry(&mut self, path: &Path) -> Result<(), MachineError> {
        let Some(text) = self.read(path, "registry")? else {
            return Ok(());
        };
        let mut ids = BTreeMap::<String, usize>::new();
        for (line_index, line) in text.lines().enumerate() {
            let line_number = line_index + 1;
            if line.trim().is_empty() || line.trim_start().starts_with(['#', '/']) {
                continue;
            }
            self.count("registry", 1);
            let value = match serde_json::from_str::<Value>(line) {
                Ok(value) => value,
                Err(error) => {
                    self.add(
                        "registry.decode_error",
                        DoctorSeverity::Error,
                        format!("registry line is malformed: {error}"),
                        Some(path),
                        Some(line_number),
                        None,
                        BTreeMap::new(),
                    );
                    continue;
                }
            };
            if let Some(id) = value.get("id").and_then(Value::as_str) {
                self.registry_ids.insert(id.to_owned());
                if let Some(previous) = ids.insert(id.to_owned(), line_number) {
                    self.add(
                        "registry.duplicate_identity",
                        DoctorSeverity::Error,
                        "registry contains a duplicate stable Element identity",
                        Some(path),
                        Some(line_number),
                        Some(id.to_owned()),
                        BTreeMap::from([(String::from("previous_line"), json_usize(previous))]),
                    );
                }
            }
        }
        if let Err(error) = elements_core::registry::Registry::load(Cursor::new(text.as_bytes())) {
            self.add(
                "registry.validation_error",
                DoctorSeverity::Error,
                format!("registry validation failed: {error}"),
                Some(path),
                None,
                None,
                BTreeMap::new(),
            );
        }
        Ok(())
    }

    fn scan_scaffold(&mut self, path: &Path) -> Result<(), MachineError> {
        let Some(text) = self.read(path, "scaffold")? else {
            return Ok(());
        };
        self.count(
            "scaffold",
            text.lines()
                .filter(|line| {
                    let trimmed = line.trim();
                    !trimmed.is_empty() && !trimmed.starts_with('#') && !trimmed.starts_with("//")
                })
                .count(),
        );
        for (line_index, line) in text.lines().enumerate() {
            let Ok(value) = serde_json::from_str::<Value>(line) else {
                continue;
            };
            if let Some(id) = value.get("id").and_then(Value::as_str) {
                self.scaffold_locations
                    .entry(id.to_owned())
                    .or_insert_with(|| (path.to_path_buf(), line_index + 1));
            }
        }
        let report = jsonl::read_file(path).map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("read scaffold {}: {error}", path.display()),
                true,
            )
        })?;
        for diagnostic in report.diagnostics {
            self.add(
                "scaffold.schema_error",
                DoctorSeverity::Error,
                diagnostic.message,
                Some(path),
                Some(diagnostic.line),
                None,
                BTreeMap::new(),
            );
        }
        for record in report.records {
            let value = serde_json::to_value(&record).unwrap_or_default();
            if let Some(id) = value.get("id").and_then(Value::as_str) {
                self.scaffold_ids.insert(id.to_owned());
                if value.get("record_type").and_then(Value::as_str) == Some("element") {
                    self.scaffold_element_ids.insert(id.to_owned());
                }
            }
        }
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // One pass must count, decode, classify, and retain every line.
    fn scan_v6_file(
        &mut self,
        path: &Path,
        family: &str,
        observations_only: bool,
    ) -> Result<(), MachineError> {
        let Some(text) = self.read(path, family)? else {
            return Ok(());
        };
        let mut valid = Vec::new();
        for (line_index, line) in text.lines().enumerate() {
            let line_number = line_index + 1;
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') || trimmed.starts_with("//") {
                continue;
            }
            self.count(family, 1);
            let raw = serde_json::from_str::<Value>(trimmed).ok();
            if let Some(record_type) = raw
                .as_ref()
                .and_then(|value| value.get("record_type"))
                .and_then(Value::as_str)
            {
                let count_key = match record_type {
                    "planned_architecture_assertion" => Some("planned_assertion_revisions"),
                    "correspondence_revision" => Some("correspondence_revisions"),
                    "observed_element" => Some("observed_elements"),
                    "observed_relationship" => Some("observed_relationships"),
                    "observation_coverage" => Some("observation_coverage"),
                    "relationship_type_definition" => Some("relationship_type_definitions"),
                    "lens_definition" => Some("lens_definitions"),
                    "reconciliation" => Some("reconciliations"),
                    _ => None,
                };
                if let Some(count_key) = count_key {
                    self.count(count_key, 1);
                }
            }
            match decode_v6_record(trimmed) {
                Ok(record) => {
                    if observations_only
                        && !matches!(
                            record,
                            V6Record::RelationshipType(_)
                                | V6Record::LensDefinition(_)
                                | V6Record::ObservedElement(_)
                                | V6Record::ObservedRelationship(_)
                                | V6Record::ObservationCoverage(_)
                        )
                    {
                        self.add(
                            "observations.foreign_record",
                            DoctorSeverity::Error,
                            "observation authority contains a retained architecture record",
                            Some(path),
                            Some(line_number),
                            Some(record.record_id().to_owned()),
                            BTreeMap::new(),
                        );
                        continue;
                    }
                    if let V6Record::ObservedElement(value) = &record {
                        self.observed_element_ids.insert(value.id.to_string());
                    }
                    let located = LocatedRecord {
                        record,
                        source_path: path.to_path_buf(),
                        line: line_number,
                    };
                    if matches!(located.record, V6Record::PlannedAssertion(_)) {
                        self.assertion_records.push(located.clone());
                    }
                    if matches!(located.record, V6Record::Correspondence(_)) {
                        self.correspondence_records.push(located.clone());
                    }
                    valid.push(located);
                }
                Err(error) => {
                    let raw_record_id = raw
                        .as_ref()
                        .and_then(|value| value.get("id").or_else(|| value.get("revision_id")))
                        .and_then(Value::as_str)
                        .map(ToOwned::to_owned);
                    if error.issues.is_empty() {
                        self.add(
                            "v6.decode_error",
                            DoctorSeverity::Error,
                            format!("{family} record is invalid: {error}"),
                            Some(path),
                            Some(line_number),
                            raw_record_id,
                            BTreeMap::from([
                                (String::from("record_type"), error.record_type.into()),
                                (String::from("schema_version"), error.schema_version.into()),
                            ]),
                        );
                    } else {
                        for issue in error.issues {
                            let code = match issue.code {
                                V6ValidationCode::InvalidContentWitness => "v6.content_witness",
                                V6ValidationCode::InvalidLifecycleDecision
                                    if issue.field
                                        == "lifecycle_decision.replacement_assertion_id" =>
                                {
                                    "planned_assertion.malformed_replacement_link"
                                }
                                V6ValidationCode::InvalidLifecycleDecision => {
                                    "planned_assertion.malformed_lifecycle_decision"
                                }
                                _ => "v6.schema_error",
                            };
                            self.add(
                                code,
                                DoctorSeverity::Error,
                                issue.message,
                                Some(path),
                                Some(line_number),
                                issue.revision_id.or(Some(issue.record_id)),
                                BTreeMap::from([
                                    (String::from("field"), issue.field.into()),
                                    (
                                        String::from("record_type"),
                                        error.record_type.clone().into(),
                                    ),
                                    (
                                        String::from("schema_version"),
                                        error.schema_version.clone().into(),
                                    ),
                                    (
                                        String::from("validation_code"),
                                        format!("{:?}", issue.code).into(),
                                    ),
                                ]),
                            );
                        }
                    }
                }
            }
        }
        self.v6_records.extend(valid);
        Ok(())
    }

    #[allow(clippy::too_many_lines)] // Keep bounded decoding and detector-specific findings together.
    fn scan_working_intent(&mut self, path: &Path) -> Result<(), MachineError> {
        let file = match fs::File::open(path) {
            Ok(file) => file,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(MachineError::new(
                    ErrorKind::Internal,
                    format!("read working intent {}: {error}", path.display()),
                    true,
                ));
            }
        };
        let mut bytes = Vec::new();
        file.take((crate::working_intent::MAX_WORKING_INTENT_STORE_BYTES + 1) as u64)
            .read_to_end(&mut bytes)
            .map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("read working intent {}: {error}", path.display()),
                    true,
                )
            })?;
        if bytes.len() > crate::working_intent::MAX_WORKING_INTENT_STORE_BYTES {
            self.add(
                "working_intent.bound_exceeded",
                DoctorSeverity::Error,
                format!(
                    "working intent exceeds {} encoded bytes",
                    crate::working_intent::MAX_WORKING_INTENT_STORE_BYTES
                ),
                Some(path),
                None,
                None,
                BTreeMap::new(),
            );
            return Ok(());
        }
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(error) => {
                self.add(
                    "working_intent.decode_error",
                    DoctorSeverity::Error,
                    format!("working intent is not UTF-8: {error}"),
                    Some(path),
                    None,
                    None,
                    BTreeMap::new(),
                );
                return Ok(());
            }
        };
        let mut identities = BTreeSet::new();
        for (line_index, line) in text.lines().enumerate() {
            if line.trim().is_empty() {
                continue;
            }
            self.count("working_intent", 1);
            if line.len() > crate::working_intent::MAX_WORKING_INTENT_ELEMENT_BYTES {
                self.add(
                    "working_intent.bound_exceeded",
                    DoctorSeverity::Error,
                    format!(
                        "working intent element exceeds {} encoded bytes",
                        crate::working_intent::MAX_WORKING_INTENT_ELEMENT_BYTES
                    ),
                    Some(path),
                    Some(line_index + 1),
                    None,
                    BTreeMap::new(),
                );
                continue;
            }
            let element = match serde_json::from_str::<V8IntentElement>(line) {
                Ok(element) => element,
                Err(error) => {
                    self.add(
                        "working_intent.decode_error",
                        DoctorSeverity::Error,
                        format!("working intent line is malformed: {error}"),
                        Some(path),
                        Some(line_index + 1),
                        None,
                        BTreeMap::new(),
                    );
                    continue;
                }
            };
            if !identities.insert(element.intent_element_id.to_string()) {
                self.add(
                    "working_intent.duplicate_identity",
                    DoctorSeverity::Error,
                    "working intent contains a duplicate stable identity",
                    Some(path),
                    Some(line_index + 1),
                    Some(element.intent_element_id.to_string()),
                    BTreeMap::new(),
                );
            }
            if !element.tombstone
                && !matches!(
                    element.lifecycle,
                    WorkingIntentLifecycle::Retired | WorkingIntentLifecycle::Superseded
                )
            {
                self.working_intent_ids
                    .insert(element.intent_element_id.to_string());
            }
            if let Some(issue) = validate_v8_intent_element(&element).issues.first() {
                self.add(
                    "working_intent.schema_error",
                    DoctorSeverity::Error,
                    issue.to_string(),
                    Some(path),
                    Some(line_index + 1),
                    Some(element.intent_element_id.to_string()),
                    BTreeMap::new(),
                );
            }
        }
        Ok(())
    }

    fn scan_planned_correspondence_v7(&mut self, path: &Path) -> Result<(), MachineError> {
        let bytes = match fs::read(path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == std::io::ErrorKind::NotFound => return Ok(()),
            Err(error) => {
                return Err(MachineError::new(
                    ErrorKind::Internal,
                    format!("read planned v7 correspondence {}: {error}", path.display()),
                    true,
                ));
            }
        };
        let text = match std::str::from_utf8(&bytes) {
            Ok(text) => text,
            Err(error) => {
                self.add(
                    "planned_correspondence_v7.invalid_utf8",
                    DoctorSeverity::Error,
                    format!("planned v7 correspondence is not UTF-8: {error}"),
                    Some(path),
                    None,
                    None,
                    BTreeMap::new(),
                );
                return Ok(());
            }
        };
        let mut exact_revisions = BTreeMap::<String, (u64, String)>::new();
        for (line_index, line) in text.lines().enumerate() {
            let line_number = line_index + 1;
            if line.trim().is_empty() {
                continue;
            }
            self.count("planned_correspondence_v7", 1);
            let revision = match serde_json::from_str::<PlannedCorrespondenceRevision>(line) {
                Ok(revision) => revision,
                Err(error) => {
                    self.add(
                        "planned_correspondence_v7.decode_error",
                        DoctorSeverity::Error,
                        format!("planned v7 correspondence line is malformed: {error}"),
                        Some(path),
                        Some(line_number),
                        None,
                        BTreeMap::new(),
                    );
                    continue;
                }
            };
            if let Err(error) = revision.validate() {
                self.add(
                    "planned_correspondence_v7.schema_error",
                    DoctorSeverity::Error,
                    error,
                    Some(path),
                    Some(line_number),
                    Some(revision.revision_id.to_string()),
                    BTreeMap::new(),
                );
                continue;
            }
            let stable_id = revision.planned_correspondence_id.to_string();
            if let Some((_previous_revision, _previous_witness)) = exact_revisions.insert(
                revision.revision_id.to_string(),
                (revision.revision, revision.content_witness.to_string()),
            ) {
                self.add(
                    "planned_correspondence_v7.ambiguous_revision",
                    DoctorSeverity::Error,
                    "planned v7 revision identity is duplicated",
                    Some(path),
                    Some(line_number),
                    Some(revision.revision_id.to_string()),
                    BTreeMap::from([("planned_correspondence_id".into(), stable_id.into())]),
                );
                continue;
            }
            self.planned_v7_records.push(LocatedV7Revision {
                record: revision,
                source_path: path.to_path_buf(),
                line: line_number,
            });
        }
        Ok(())
    }

    fn scan_chunked_intent(&mut self, path: &Path) {
        if !path.is_dir() {
            return;
        }
        self.count("chunked_intent_snapshots", 1);
        let store = match crate::chunked_intent_store::ChunkedIntentStore::open(path) {
            Ok(store) => store,
            Err(error) => {
                self.add(
                    "chunked_intent.audit_error",
                    DoctorSeverity::Error,
                    format!("could not open chunked intent store: {}", error.message),
                    Some(path),
                    None,
                    None,
                    BTreeMap::new(),
                );
                return;
            }
        };
        let report = match store.audit_selected() {
            Ok(report) => report,
            Err(error) => {
                self.add(
                    "chunked_intent.audit_error",
                    DoctorSeverity::Error,
                    format!("could not audit chunked intent store: {}", error.message),
                    Some(&path.join("intent/selected.json")),
                    None,
                    None,
                    BTreeMap::from([
                        ("error_kind".into(), format!("{:?}", error.kind).into()),
                        ("error_code".into(), error.code.into()),
                    ]),
                );
                return;
            }
        };
        let Some(report) = report else {
            return;
        };
        self.count(
            "chunked_intent_chunks",
            usize::try_from(report.scanned_chunks).unwrap_or(usize::MAX),
        );
        self.count(
            "chunked_intent_items",
            usize::try_from(report.scanned_items).unwrap_or(usize::MAX),
        );
        let selected_path = path.join("intent/selected.json");
        for finding in report.findings {
            let code = format!("chunked_intent.{}", finding.code);
            let evidence = serde_json::to_value(&finding).unwrap_or(Value::Null);
            self.add(
                code,
                match finding.severity {
                    crate::chunked_intent_store::IntentValidationSeverity::Error => {
                        DoctorSeverity::Error
                    }
                    crate::chunked_intent_store::IntentValidationSeverity::Warning => {
                        DoctorSeverity::Warning
                    }
                },
                finding.message.clone(),
                Some(&selected_path),
                None,
                Some(finding.affected_snapshot_id.clone()),
                BTreeMap::from([
                    (String::from("validation"), evidence),
                    (String::from("count"), finding.count.into()),
                ]),
            );
        }
    }

    fn cross_validate(&mut self) {
        let records = self
            .v6_records
            .iter()
            .map(|located| located.record.clone())
            .collect::<Vec<_>>();
        self.schema_validate(&records);
        self.assertion_validate();
        self.correspondence_validate();
        self.planned_correspondence_v7_validate();
        self.reference_validate();
        let assertions = self
            .assertion_records
            .iter()
            .filter_map(|located| match &located.record {
                V6Record::PlannedAssertion(record) => Some(record.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        if !assertions.is_empty()
            && let Err(error) =
                elements_core::planned_assertions::RetainedAssertions::try_from_records(assertions)
        {
            let message = error.to_string();
            let location = related_location(&self.assertion_records, &message);
            let record_id = location.as_ref().map(|(_, _, record_id)| record_id.clone());
            self.add(
                "planned_assertion.retained_validation",
                DoctorSeverity::Error,
                format!("retained planned-assertion validation failed: {message}"),
                location.as_ref().map(|(path, _, _)| path.as_path()),
                location.as_ref().map(|(_, line, _)| *line),
                record_id,
                BTreeMap::new(),
            );
        }
        if !self.correspondence_records.is_empty()
            && let Err(error) = elements_core::correspondence::RetainedCorrespondences::try_from_records_allow_stale_compatible(records)
        {
            let message = error.to_string();
            let location = related_location(&self.correspondence_records, &message);
            let record_id = location
                .as_ref()
                .map(|(_, _, record_id)| record_id.clone());
            self.add(
                "correspondence.retained_validation",
                DoctorSeverity::Error,
                format!("retained correspondence validation failed: {message}"),
                location.as_ref().map(|(path, _, _)| path.as_path()),
                location.as_ref().map(|(_, line, _)| *line),
                record_id,
                BTreeMap::new(),
            );
        }
    }

    /// Cross-check public architectural interpretations after their underlying
    /// authorities have passed the ordinary record-level scan. The checks are
    /// deliberately single-pass and reuse one loaded structural model; doctor
    /// must never recursively invoke paginated CLI operations.
    fn cross_operation_validate(&mut self) {
        if self.scaffold_element_ids.is_empty() || self.observed_element_ids.is_empty() {
            return;
        }
        if self.findings.iter().any(|draft| {
            draft.finding.code.starts_with("scaffold.")
                || draft.finding.code.starts_with("v6.")
                || draft.finding.code.starts_with("observed_relationship.")
        }) {
            return;
        }
        let scaffold_path = self.repository_root.join(crate::DEFAULT_SCAFFOLD);
        let Ok(context) = crate::DatasetContext::load(Some(&scaffold_path), self.repository_root)
        else {
            // The record-level detector already owns malformed or unavailable
            // authority diagnostics. Avoid emitting a misleading second cause.
            return;
        };
        self.count(
            "consistency_structural_elements",
            context.model.elements().count(),
        );
        self.scope_parity_validate(&context);
        self.hierarchy_identity_validate(&context);
        self.reconciliation_validate();
    }

    fn scope_parity_validate(&mut self, context: &crate::DatasetContext) {
        let kinds = ["directory", "file", "package"];
        let structural = crate::robot_read::filtered_ids(
            context,
            &crate::robot_read::RobotFilter {
                scope: "production".into(),
                kinds: kinds.iter().map(|kind| (*kind).to_owned()).collect(),
                ..crate::robot_read::RobotFilter::default()
            },
        );
        let observations = self
            .v6_records
            .iter()
            .filter_map(|located| match &located.record {
                V6Record::ObservedElement(record) => Some(record.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let relationships = self
            .v6_records
            .iter()
            .filter_map(|located| match &located.record {
                V6Record::ObservedRelationship(record) => Some(record.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let request = crate::as_built_working::AsBuiltWorkingDerivationRequest {
            schema_version: crate::as_built_working::AS_BUILT_WORKING_DERIVATION_SCHEMA_VERSION
                .into(),
            derivation_id: V6Identity::new("derivation:doctor-production-parity")
                .expect("static doctor derivation identity"),
            policy: serde_json::from_value(serde_json::json!({
                "policy_id": "policy:doctor-production-parity",
                "policy_version": "policy:doctor-production-parity:1",
                "source_scope": {
                    "scope_id": "scope:production",
                    "production_sources": "include",
                    "tests": "exclude",
                    "generated_code": "exclude",
                    "third_party_code": "exclude",
                    "unsupported_languages": "omit"
                }
            }))
            .expect("static doctor derivation policy"),
            include_element_kinds: kinds
                .iter()
                .map(|kind| V6Identity::new(*kind).expect("static element kind"))
                .collect(),
            max_elements: elements_schema::MAX_V8_ELEMENTS,
        };
        let Ok(plan) = crate::as_built_working::plan_from_observations(
            &observations,
            &relationships,
            &request,
        ) else {
            return;
        };
        let derived = plan
            .elements
            .iter()
            .filter_map(|element| {
                element.extensions["source_observed_element_id"]
                    .as_str()
                    .map(ToOwned::to_owned)
            })
            .filter(|id| {
                observations.iter().any(|element| {
                    element.id.as_str() == id && kinds.contains(&element.element_kind.as_str())
                })
            })
            .collect::<BTreeSet<_>>();
        self.count("consistency_scope_structural", structural.len());
        self.count("consistency_scope_working_intent", derived.len());
        let (missing, extra) = selection_differences(&structural, &derived);
        if !missing.is_empty() || !extra.is_empty() {
            self.add(
                "consistency.scope.selection_mismatch",
                DoctorSeverity::Error,
                "production structural selection disagrees with working-intent derivation",
                None,
                None,
                None,
                consistency_evidence(
                    "architecture.summary,architecture.intent.derive",
                    &missing,
                    &extra,
                    "refresh the scaffold and observations from one snapshot, then align source-scope classification",
                ),
            );
        }
    }

    fn hierarchy_identity_validate(&mut self, context: &crate::DatasetContext) {
        let hierarchy_ids = context
            .model
            .elements()
            .filter(|element| {
                matches!(
                    element.kind,
                    ElementKind::Codebase
                        | ElementKind::Directory
                        | ElementKind::Package
                        | ElementKind::File
                )
            })
            .map(|element| element.common.id.clone())
            .collect::<Vec<_>>();
        self.count("consistency_hierarchy_identities", hierarchy_ids.len());
        let hierarchy_pages = crate::robot_read::hierarchy_audit_pages(
            context,
            &crate::robot_read::RobotFilter::default(),
            1,
            128,
        )
        .unwrap_or_default();
        for problem in
            hierarchy_page_problems(&hierarchy_ids.iter().cloned().collect(), &hierarchy_pages)
        {
            self.add(
                problem.code,
                DoctorSeverity::Error,
                problem.message,
                None,
                None,
                problem.ids.first().cloned(),
                consistency_evidence(
                    "view/hierarchy",
                    &problem.ids,
                    &[],
                    "repair progressive page ordering, accounting, and continuation binding",
                ),
            );
        }
        let mut hierarchy_rows = Vec::new();
        let mut parent_mismatches = Vec::new();
        for id in &hierarchy_ids {
            let primary = context
                .model
                .containments_of_child(id)
                .into_iter()
                .filter(|containment| containment.is_primary)
                .collect::<Vec<_>>();
            let is_root = context
                .model
                .element(id)
                .is_some_and(|element| element.kind == ElementKind::Codebase);
            if (is_root && !primary.is_empty()) || (!is_root && primary.len() != 1) {
                parent_mismatches.push(id.clone());
            } else {
                let projected_parent = primary.first().map(|parent| parent.parent.clone());
                hierarchy_rows.push(HierarchyAuditRow {
                    id: id.clone(),
                    projected_parent,
                    canonical_primary_parent: context
                        .model
                        .primary_parent(id)
                        .map(|parent| parent.parent.clone()),
                    contextual_alias: false,
                });
            }
        }
        for problem in hierarchy_projection_problems(&hierarchy_rows) {
            self.add(
                problem.code,
                DoctorSeverity::Error,
                problem.message,
                None,
                None,
                problem.ids.first().cloned(),
                consistency_evidence(
                    "view/hierarchy,architecture.node",
                    &problem.ids,
                    &[],
                    "retain one canonical occurrence with its primary parent and mark contextual aliases explicitly",
                ),
            );
        }
        if !parent_mismatches.is_empty() {
            self.add(
                "consistency.hierarchy.primary_parent_mismatch",
                DoctorSeverity::Error,
                "canonical hierarchy identity does not have exactly one consistent primary parent",
                None,
                None,
                parent_mismatches.first().cloned(),
                consistency_evidence(
                    "view/hierarchy,architecture.node",
                    &parent_mismatches,
                    &[],
                    "repair primary containment so hierarchy and node projections name the same parent",
                ),
            );
        }
    }

    fn reconciliation_validate(&mut self) {
        let working_path = self
            .repository_root
            .join(crate::working_intent::DEFAULT_WORKING_INTENT_STORE);
        if !working_path.is_file()
            || self
                .findings
                .iter()
                .any(|draft| draft.finding.code.starts_with("working_intent."))
        {
            return;
        }
        let Some(project_id) = self.project_id.as_deref() else {
            return;
        };
        let Ok(applicability) = serde_json::from_value(serde_json::json!({
            "project_id": project_id
        })) else {
            return;
        };
        let request = crate::working_intent_workflow::WorkingIntentReconcileRequest {
            applicability,
            observed: None,
            observation: Some(
                crate::working_intent_workflow::WorkingIntentObservationSelector {
                    source: crate::working_intent_workflow::WorkingIntentObservationSource::RepositoryCurrent,
                },
            ),
            options: elements_core::V8ResolutionOptions::default(),
            page: crate::v8_reconciliation::V8BatchPageRequest {
                continuation: None,
                limit: crate::v8_reconciliation::MAX_V8_BATCH_PAGE,
            },
            root_bindings: elements_core::intent_view::RootBindingInput::default(),
            view: crate::working_intent_workflow::WorkingIntentViewRequest::default(),
        };
        let Ok(response) =
            crate::working_intent_workflow::reconcile(self.repository_root, &request)
        else {
            return;
        };
        self.count(
            "consistency_reconciliation_elements",
            response.report.batch.counts.total,
        );
        let structure = &response.report.structure;
        let explicit_roots = structure
            .roots
            .iter()
            .filter(|root| root.origin == elements_schema::RootOrigin::Explicit)
            .count();
        let has_indeterminate_finding = structure
            .findings
            .iter()
            .any(|finding| finding.kind == IntentStructureFindingKind::IndeterminateRootBinding);
        let batch = &response.report.batch;
        let finding_total = batch.counts.by_finding.values().sum::<usize>();
        let reconciliation = ReconciliationAudit {
            explicit_roots,
            root_binding: structure.root_binding,
            binding_count: structure.root_bindings.len(),
            has_indeterminate_finding,
            total: batch.counts.total,
            returned: batch.returned,
            detail_count: batch.results.len(),
            finding_count: finding_total,
            pinned: batch.counts.pinned,
            unpinned: batch.counts.unpinned,
            has_more: batch.has_more,
            has_continuation: batch.continuation.is_some(),
        };
        for problem in reconciliation_projection_problems(&reconciliation) {
            self.add(
                problem.code,
                DoctorSeverity::Error,
                problem.message,
                None,
                None,
                structure.roots.first().map(|root| root.root_id.clone()),
                BTreeMap::from([
                    ("affected_operations".into(), Value::String("architecture.intent.reconcile".into())),
                    ("total".into(), batch.counts.total.into()),
                    ("returned".into(), batch.returned.into()),
                    ("detail_count".into(), batch.results.len().into()),
                    ("finding_count".into(), finding_total.into()),
                    ("explicit_root_count".into(), explicit_roots.into()),
                    ("binding_count".into(), structure.root_bindings.len().into()),
                    ("structural_finding_count".into(), structure.total_findings.into()),
                    ("next_step".into(), Value::String("repair batch accounting and regenerate continuation state from the authoritative result offset".into())),
                ]),
            );
        }
        // An all-working, unpinned view deliberately produces no doctor
        // lifecycle finding. Acceptance is governance state, not integrity.
    }

    #[allow(clippy::too_many_lines)] // Pin and history diagnostics retain exact source locations.
    fn planned_correspondence_v7_validate(&mut self) {
        let assertion_by_revision = self
            .assertion_records
            .iter()
            .filter_map(|located| match &located.record {
                V6Record::PlannedAssertion(assertion) => {
                    Some((assertion.id.to_string(), assertion.clone()))
                }
                _ => None,
            })
            .collect::<BTreeMap<_, _>>();
        let assertion_ids = assertion_by_revision
            .values()
            .fold(
                BTreeMap::<String, &elements_schema::PlannedArchitectureAssertion>::new(),
                |mut current, assertion| {
                    current
                        .entry(assertion.assertion_id.to_string())
                        .and_modify(|selected| {
                            if assertion.revision > selected.revision {
                                *selected = assertion;
                            }
                        })
                        .or_insert(assertion);
                    current
                },
            )
            .into_values()
            .filter(|assertion| {
                matches!(assertion.target, PlannedAssertionTarget::Node { .. })
                    && matches!(
                        assertion.lifecycle,
                        AssertionLifecycle::Proposed
                            | AssertionLifecycle::Accepted
                            | AssertionLifecycle::Deferred
                    )
            })
            .map(|assertion| assertion.assertion_id.to_string())
            .chain(self.working_intent_ids.iter().cloned())
            .collect::<BTreeSet<_>>();
        let records = self.planned_v7_records.clone();
        let mut histories = BTreeMap::<String, Vec<LocatedV7Revision>>::new();
        for located in records {
            histories
                .entry(located.record.planned_correspondence_id.to_string())
                .or_default()
                .push(located);
        }
        for (stable_id, mut history) in histories {
            history.sort_by_key(|located| located.record.revision);
            for (expected, located) in (1_u64..).zip(&history) {
                if located.record.revision != expected {
                    self.add(
                        "planned_correspondence_v7.revision_gap",
                        DoctorSeverity::Error,
                        "planned v7 correspondence revisions are not contiguous",
                        Some(&located.source_path),
                        Some(located.line),
                        Some(located.record.revision_id.to_string()),
                        BTreeMap::from([("expected_revision".into(), json_u64(expected))]),
                    );
                }
            }
            for pair in history.windows(2) {
                let previous = &pair[0].record;
                let current = &pair[1];
                if current.record.previous_revision_id.as_ref() != Some(&previous.revision_id)
                    || current.record.previous_content_witness.as_ref()
                        != Some(&previous.content_witness)
                {
                    self.add(
                        "planned_correspondence_v7.predecessor_mismatch",
                        DoctorSeverity::Error,
                        "planned v7 correspondence predecessor does not match retained history",
                        Some(&current.source_path),
                        Some(current.line),
                        Some(current.record.revision_id.to_string()),
                        BTreeMap::new(),
                    );
                }
            }
            let Some(current) = history.last() else {
                continue;
            };
            let planned = &current.record.record;
            if planned.planned_assertion_revision_id.is_none()
                && !assertion_ids.contains(planned.planned_assertion_id.as_str())
            {
                self.add(
                    "planned_correspondence_v7.dangling_intent",
                    DoctorSeverity::Error,
                    "planned v7 correspondence points to unavailable v6/v8 intent",
                    Some(&current.source_path),
                    Some(current.line),
                    Some(stable_id.clone()),
                    BTreeMap::from([(
                        "planned_assertion_id".into(),
                        planned.planned_assertion_id.to_string().into(),
                    )]),
                );
            }
            if let (Some(revision_id), Some(witness)) = (
                &planned.planned_assertion_revision_id,
                &planned.planned_assertion_witness,
            ) {
                match assertion_by_revision.get(revision_id.as_str()) {
                    None => self.add(
                        "planned_correspondence_v7.pinned_version_unavailable",
                        DoctorSeverity::Error,
                        "planned v7 correspondence pins an unavailable assertion revision",
                        Some(&current.source_path),
                        Some(current.line),
                        Some(stable_id.clone()),
                        BTreeMap::from([("revision_id".into(), revision_id.to_string().into())]),
                    ),
                    Some(assertion)
                        if assertion.assertion_id != planned.planned_assertion_id
                            || assertion.content_witness != *witness =>
                    {
                        self.add(
                            "planned_correspondence_v7.pinned_version_mismatch",
                            DoctorSeverity::Error,
                            "planned v7 correspondence assertion pin does not match retained content",
                            Some(&current.source_path),
                            Some(current.line),
                            Some(stable_id.clone()),
                            BTreeMap::from([("revision_id".into(), revision_id.to_string().into())]),
                        );
                    }
                    Some(assertion) if assertion.lifecycle != AssertionLifecycle::Accepted => {
                        self.add(
                            "planned_correspondence_v7.pin_not_accepted",
                            DoctorSeverity::Error,
                            "exact v7 assertion pins retain accepted-authority semantics",
                            Some(&current.source_path),
                            Some(current.line),
                            Some(stable_id.clone()),
                            BTreeMap::from([(
                                "revision_id".into(),
                                revision_id.to_string().into(),
                            )]),
                        );
                    }
                    Some(_) => {}
                }
            }
        }
    }

    fn schema_validate(&mut self, records: &[V6Record]) {
        let locations = self
            .v6_records
            .iter()
            .flat_map(|located| {
                let location = (located.source_path.clone(), located.line);
                let mut keys = vec![(located.record.record_id().to_owned(), location.clone())];
                if let Some(revision_id) = located.record.revision_id() {
                    keys.push((revision_id.to_owned(), location));
                }
                keys
            })
            .collect::<BTreeMap<_, _>>();
        for issue in validate_v6_records(records).issues {
            let code = match issue.code {
                V6ValidationCode::DuplicateIdentity => "v6.duplicate_revision_identity",
                V6ValidationCode::RevisionGap => "v6.revision_gap",
                V6ValidationCode::BrokenReference => "v6.dangling_reference",
                _ => "v6.schema_error",
            };
            let location = issue
                .revision_id
                .as_ref()
                .and_then(|revision_id| locations.get(revision_id))
                .or_else(|| locations.get(&issue.record_id));
            self.add(
                code,
                DoctorSeverity::Error,
                issue.message,
                location.map(|(path, _)| path.as_path()),
                location.map(|(_, line)| *line),
                issue.revision_id.or(Some(issue.record_id)),
                BTreeMap::from([
                    (String::from("field"), issue.field.into()),
                    (
                        String::from("validation_code"),
                        format!("{:?}", issue.code).into(),
                    ),
                ]),
            );
        }
    }

    #[allow(clippy::too_many_lines)] // Keeps every cross-revision lifecycle check in one pass.
    fn assertion_validate(&mut self) {
        let mut histories = BTreeMap::<String, Vec<LocatedRecord>>::new();
        for located in &self.assertion_records {
            if let V6Record::PlannedAssertion(record) = &located.record {
                histories
                    .entry(record.assertion_id.to_string())
                    .or_default()
                    .push(located.clone());
            }
        }
        for (assertion_id, mut history) in histories {
            history.sort_by_key(|located| match &located.record {
                V6Record::PlannedAssertion(record) => record.revision,
                _ => 0,
            });
            for pair in history.windows(2) {
                let (V6Record::PlannedAssertion(previous), V6Record::PlannedAssertion(current)) =
                    (&pair[0].record, &pair[1].record)
                else {
                    continue;
                };
                if previous.lifecycle == AssertionLifecycle::Superseded
                    || previous.lifecycle == AssertionLifecycle::Withdrawn
                    || previous.lifecycle == AssertionLifecycle::NotApplicable
                {
                    let replacement = previous
                        .lifecycle_decision
                        .as_ref()
                        .and_then(|decision| decision.replacement_assertion_id.as_ref())
                        .map(ToString::to_string);
                    self.add(
                        "planned_assertion.terminal_reopened",
                        DoctorSeverity::Error,
                        "a terminal planned-assertion revision is followed by another revision",
                        Some(&pair[1].source_path),
                        Some(pair[1].line),
                        Some(assertion_id.clone()),
                        BTreeMap::from([
                            (
                                String::from("stable_assertion_id"),
                                assertion_id.clone().into(),
                            ),
                            (String::from("prior_revision"), json_u64(previous.revision)),
                            (String::from("current_revision"), json_u64(current.revision)),
                            (
                                String::from("prior_revision_id"),
                                previous.id.to_string().into(),
                            ),
                            (
                                String::from("current_revision_id"),
                                current.id.to_string().into(),
                            ),
                            (
                                String::from("prior_lifecycle"),
                                serde_json::to_value(previous.lifecycle).unwrap(),
                            ),
                            (
                                String::from("current_lifecycle"),
                                serde_json::to_value(current.lifecycle).unwrap(),
                            ),
                            (
                                String::from("related_replacement_id"),
                                replacement.map_or(Value::Null, Into::into),
                            ),
                        ]),
                    );
                }
                if previous.project_id != current.project_id {
                    self.add(
                        "planned_assertion.project_identity_changed",
                        DoctorSeverity::Error,
                        "planned-assertion history changes project identity",
                        Some(&pair[1].source_path),
                        Some(pair[1].line),
                        Some(assertion_id.clone()),
                        BTreeMap::from([
                            (
                                String::from("prior_project_id"),
                                previous.project_id.to_string().into(),
                            ),
                            (
                                String::from("current_project_id"),
                                current.project_id.to_string().into(),
                            ),
                        ]),
                    );
                }
                let previous_target_kind = serde_json::to_value(&previous.target)
                    .ok()
                    .and_then(|value| value.get("kind").cloned());
                let current_target_kind = serde_json::to_value(&current.target)
                    .ok()
                    .and_then(|value| value.get("kind").cloned());
                if previous_target_kind != current_target_kind {
                    self.add(
                        "planned_assertion.target_identity_changed",
                        DoctorSeverity::Error,
                        "planned-assertion history changes target kind",
                        Some(&pair[1].source_path),
                        Some(pair[1].line),
                        Some(assertion_id.clone()),
                        BTreeMap::from([
                            (
                                String::from("prior_target_kind"),
                                previous_target_kind.unwrap_or(Value::Null),
                            ),
                            (
                                String::from("current_target_kind"),
                                current_target_kind.unwrap_or(Value::Null),
                            ),
                        ]),
                    );
                }
                let legal = elements_core::planned_assertions::ASSERTION_LIFECYCLE_COMMANDS
                    .iter()
                    .any(|command| {
                        assertion_lifecycle_policy(previous.lifecycle, *command)
                            .is_ok_and(|policy| policy.next_lifecycle == current.lifecycle)
                    });
                if !legal {
                    self.add(
                        "planned_assertion.illegal_lifecycle_transition",
                        DoctorSeverity::Error,
                        "planned-assertion history contains an illegal lifecycle transition",
                        Some(&pair[1].source_path),
                        Some(pair[1].line),
                        Some(assertion_id.clone()),
                        BTreeMap::from([
                            (
                                String::from("prior_lifecycle"),
                                serde_json::to_value(previous.lifecycle).unwrap(),
                            ),
                            (
                                String::from("current_lifecycle"),
                                serde_json::to_value(current.lifecycle).unwrap(),
                            ),
                        ]),
                    );
                }
            }
            for located in history {
                if let V6Record::PlannedAssertion(record) = &located.record {
                    self.validate_assertion_decision(record, &located);
                }
            }
        }
    }

    fn validate_assertion_decision(
        &mut self,
        record: &elements_schema::PlannedArchitectureAssertion,
        located: &LocatedRecord,
    ) {
        let expected = match record.lifecycle {
            AssertionLifecycle::Accepted => Some(AssertionLifecycleDecisionKind::Acceptance),
            AssertionLifecycle::Withdrawn
            | AssertionLifecycle::Proposed
            | AssertionLifecycle::Deferred => None,
            AssertionLifecycle::NotApplicable => {
                Some(AssertionLifecycleDecisionKind::NotApplicable)
            }
            AssertionLifecycle::Superseded => Some(AssertionLifecycleDecisionKind::Supersession),
        };
        let valid = match (&record.lifecycle_decision, expected) {
            (None, None) => true,
            (Some(decision), Some(kind)) => decision.kind == kind,
            (Some(decision), None) => matches!(
                (record.lifecycle, decision.kind),
                (
                    AssertionLifecycle::Withdrawn,
                    AssertionLifecycleDecisionKind::Withdrawal
                        | AssertionLifecycleDecisionKind::Replacement
                )
            ),
            (None, Some(_)) => false,
        };
        if !valid {
            self.add(
                "planned_assertion.malformed_lifecycle_decision",
                DoctorSeverity::Error,
                "planned-assertion lifecycle and decision do not agree",
                Some(&located.source_path),
                Some(located.line),
                Some(record.id.to_string()),
                BTreeMap::from([
                    (
                        String::from("lifecycle"),
                        serde_json::to_value(record.lifecycle).unwrap(),
                    ),
                    (
                        String::from("decision"),
                        record
                            .lifecycle_decision
                            .as_ref()
                            .map_or(Value::Null, |value| {
                                serde_json::to_value(value.kind).unwrap()
                            }),
                    ),
                ]),
            );
        }
        if record.lifecycle_decision.as_ref().is_some_and(|decision| {
            matches!(
                decision.kind,
                AssertionLifecycleDecisionKind::Replacement
                    | AssertionLifecycleDecisionKind::Supersession
            ) != decision.replacement_assertion_id.is_some()
        }) {
            self.add(
                "planned_assertion.malformed_replacement_link",
                DoctorSeverity::Error,
                "replacement or supersession decision has an invalid replacement identity",
                Some(&located.source_path),
                Some(located.line),
                Some(record.id.to_string()),
                BTreeMap::new(),
            );
        }
    }

    fn correspondence_validate(&mut self) {
        let mut histories = BTreeMap::<String, Vec<LocatedRecord>>::new();
        let correspondence_records = self.correspondence_records.clone();
        for located in &correspondence_records {
            if let V6Record::Correspondence(record) = &located.record {
                histories
                    .entry(record.correspondence_id.to_string())
                    .or_default()
                    .push(located.clone());
            }
        }
        for (stable_id, history) in histories {
            let mut revisions = history;
            revisions.sort_by_key(|located| match &located.record {
                V6Record::Correspondence(record) => record.revision,
                _ => 0,
            });
            for (expected, located) in (1_u64..).zip(revisions.iter()) {
                let V6Record::Correspondence(record) = &located.record else {
                    continue;
                };
                if record.revision != expected {
                    self.add(
                        "correspondence.revision_gap",
                        DoctorSeverity::Error,
                        "correspondence revisions are not contiguous",
                        Some(&located.source_path),
                        Some(located.line),
                        Some(record.revision_id.to_string()),
                        BTreeMap::from([(String::from("expected_revision"), json_u64(expected))]),
                    );
                }
            }
            let by_revision_id = revisions
                .iter()
                .filter_map(|located| match &located.record {
                    V6Record::Correspondence(record) => {
                        Some((record.revision_id.to_string(), located))
                    }
                    _ => None,
                })
                .collect::<BTreeMap<_, _>>();
            let mut superseded = BTreeSet::new();
            for located in &revisions {
                let V6Record::Correspondence(record) = &located.record else {
                    continue;
                };
                if let Some(anchor) = &record.supersedes {
                    let predecessor = by_revision_id.get(anchor.predecessor_revision_id.as_str());
                    let valid = predecessor.is_some_and(|predecessor| {
                        let V6Record::Correspondence(predecessor) = &predecessor.record else {
                            return false;
                        };
                        predecessor.correspondence_id == record.correspondence_id
                            && predecessor.revision < record.revision
                            && predecessor.content_witness == anchor.predecessor_content_witness
                    });
                    if !valid {
                        self.add(
                            "correspondence.malformed_replacement_link",
                            DoctorSeverity::Error,
                            "correspondence supersession does not identify its exact predecessor",
                            Some(&located.source_path),
                            Some(located.line),
                            Some(record.revision_id.to_string()),
                            BTreeMap::from([(
                                String::from("stable_correspondence_id"),
                                stable_id.clone().into(),
                            )]),
                        );
                    }
                    if !superseded.insert(anchor.predecessor_revision_id.to_string()) {
                        self.add(
                            "correspondence.duplicate_predecessor",
                            DoctorSeverity::Error,
                            "a correspondence revision is superseded more than once",
                            Some(&located.source_path),
                            Some(located.line),
                            Some(record.revision_id.to_string()),
                            BTreeMap::new(),
                        );
                    }
                }
            }
        }
    }

    #[allow(clippy::too_many_lines)] // Cross-authority endpoint checks share one resolved identity set.
    fn reference_validate(&mut self) {
        let assertion_ids = self
            .assertion_records
            .iter()
            .filter_map(|located| match &located.record {
                V6Record::PlannedAssertion(record) => Some(record.assertion_id.to_string()),
                _ => None,
            })
            .collect::<BTreeSet<_>>();
        let correspondence_records = self.correspondence_records.clone();
        for located in &correspondence_records {
            let V6Record::Correspondence(record) = &located.record else {
                continue;
            };
            if !assertion_ids.contains(record.planned_assertion_id.as_str()) {
                self.add(
                    "correspondence.dangling_assertion_endpoint",
                    DoctorSeverity::Error,
                    "correspondence points to an unknown planned assertion",
                    Some(&located.source_path),
                    Some(located.line),
                    Some(record.revision_id.to_string()),
                    BTreeMap::from([(
                        String::from("planned_assertion_id"),
                        record.planned_assertion_id.to_string().into(),
                    )]),
                );
            }
            let mut element_ids = record
                .candidates
                .iter()
                .map(|candidate| candidate.observed_element_id.to_string())
                .collect::<Vec<_>>();
            if let Some(selected) = &record.selected_primary_element_id {
                element_ids.push(selected.to_string());
            }
            for element_id in element_ids {
                if !self.observed_element_ids.contains(&element_id)
                    && !self.scaffold_ids.contains(&element_id)
                    && !self.registry_ids.contains(&element_id)
                {
                    self.add(
                        "correspondence.dangling_element_endpoint",
                        DoctorSeverity::Error,
                        "correspondence points to an unknown observed Element",
                        Some(&located.source_path),
                        Some(located.line),
                        Some(record.revision_id.to_string()),
                        BTreeMap::from([(String::from("element_id"), element_id.into())]),
                    );
                }
            }
        }
        if let Some(project_id) = self.project_id.clone() {
            let v6_records = self.v6_records.clone();
            for located in &v6_records {
                let applicability_project = match &located.record {
                    V6Record::PlannedAssertion(record) => Some(record.project_id.as_str()),
                    V6Record::ObservedElement(record) => {
                        Some(record.applicability.project_id.as_str())
                    }
                    V6Record::ObservedRelationship(record) => {
                        Some(record.applicability.project_id.as_str())
                    }
                    V6Record::Correspondence(record) => {
                        Some(record.applicability.project_id.as_str())
                    }
                    V6Record::ObservationCoverage(record) => {
                        Some(record.applicability.project_id.as_str())
                    }
                    V6Record::RelationshipType(record) => {
                        Some(record.compatibility_version.as_str())
                    }
                    V6Record::LensDefinition(record) => Some(record.compatibility_version.as_str()),
                    V6Record::Reconciliation(record) => {
                        Some(record.applicability.project_id.as_str())
                    }
                };
                if let Some(value) = applicability_project {
                    let is_project_field = !matches!(
                        located.record,
                        V6Record::RelationshipType(_) | V6Record::LensDefinition(_)
                    );
                    if is_project_field && value != project_id {
                        self.add(
                            "authority.project_identity_changed",
                            DoctorSeverity::Error,
                            "record applicability project identity differs from project metadata",
                            Some(&located.source_path),
                            Some(located.line),
                            Some(located.record.record_id().to_owned()),
                            BTreeMap::from([
                                (
                                    String::from("metadata_project_id"),
                                    project_id.clone().into(),
                                ),
                                (String::from("record_project_id"), value.into()),
                            ]),
                        );
                    }
                }
            }
        }
        self.assertion_endpoint_validate(&assertion_ids);
        let observed_relationships = self
            .v6_records
            .iter()
            .filter_map(|located| match &located.record {
                V6Record::ObservedRelationship(_) => Some(located.clone()),
                _ => None,
            })
            .collect::<Vec<_>>();
        let observed_element_ids = self.observed_element_ids.clone();
        for located in observed_relationships {
            let V6Record::ObservedRelationship(relationship) = &located.record else {
                continue;
            };
            for element_id in [
                relationship.source_element_id.to_string(),
                relationship.target_element_id.to_string(),
            ] {
                if !observed_element_ids.contains(&element_id) {
                    self.add(
                        "observed_relationship.dangling_element_endpoint",
                        DoctorSeverity::Error,
                        "observed relationship points to an unknown observed Element",
                        Some(&located.source_path),
                        Some(located.line),
                        Some(relationship.revision_id.to_string()),
                        BTreeMap::from([(String::from("element_id"), element_id.into())]),
                    );
                }
            }
        }
        let scaffold_element_ids = self.scaffold_element_ids.clone();
        let registry_ids = self.registry_ids.clone();
        for element_id in scaffold_element_ids.difference(&registry_ids) {
            let location = self.scaffold_locations.get(element_id).cloned();
            self.add(
                "identity.scaffold_registry_mismatch",
                DoctorSeverity::Error,
                "scaffold Element identity is absent from the persistent registry",
                location.as_ref().map(|(path, _)| path.as_path()),
                location.as_ref().map(|(_, line)| *line),
                Some(element_id.clone()),
                BTreeMap::new(),
            );
        }
    }

    fn assertion_endpoint_validate(&mut self, assertion_ids: &BTreeSet<String>) {
        let assertion_records = self.assertion_records.clone();
        for located in &assertion_records {
            let V6Record::PlannedAssertion(record) = &located.record else {
                continue;
            };
            let endpoints = match &record.target {
                PlannedAssertionTarget::Relationship { source, target, .. } => vec![source, target],
                PlannedAssertionTarget::Placement {
                    ancestor,
                    descendant,
                    ..
                } => vec![ancestor, descendant],
                PlannedAssertionTarget::Cardinality { subject, .. } => vec![subject],
                PlannedAssertionTarget::Node { .. } => Vec::new(),
            };
            for endpoint in endpoints {
                if let AssertionEndpoint::PlannedElement(value) = endpoint
                    && !assertion_ids.contains(value.planned_element_id.as_str())
                {
                    self.add(
                        "planned_assertion.dangling_endpoint",
                        DoctorSeverity::Error,
                        "planned assertion endpoint references an unknown planned assertion",
                        Some(&located.source_path),
                        Some(located.line),
                        Some(record.id.to_string()),
                        BTreeMap::from([(
                            String::from("planned_assertion_id"),
                            value.planned_element_id.to_string().into(),
                        )]),
                    );
                }
            }
        }
    }
}

fn json_usize(value: usize) -> Value {
    Value::Number((value as u64).into())
}

fn json_u64(value: u64) -> Value {
    Value::Number(value.into())
}

fn consistency_evidence(
    affected_operations: &str,
    missing: &[String],
    extra: &[String],
    next_step: &str,
) -> BTreeMap<String, Value> {
    let bounded = |values: &[String]| {
        Value::Array(
            values
                .iter()
                .take(CONSISTENCY_EXAMPLE_LIMIT)
                .cloned()
                .map(Value::String)
                .collect(),
        )
    };
    BTreeMap::from([
        (
            "affected_operations".into(),
            Value::String(affected_operations.into()),
        ),
        ("missing_examples".into(), bounded(missing)),
        ("missing_total".into(), missing.len().into()),
        (
            "missing_omitted".into(),
            missing
                .len()
                .saturating_sub(CONSISTENCY_EXAMPLE_LIMIT)
                .into(),
        ),
        ("extra_examples".into(), bounded(extra)),
        ("extra_total".into(), extra.len().into()),
        (
            "extra_omitted".into(),
            extra.len().saturating_sub(CONSISTENCY_EXAMPLE_LIMIT).into(),
        ),
        ("next_step".into(), Value::String(next_step.into())),
    ])
}

fn selection_differences(
    structural: &BTreeSet<String>,
    derived: &BTreeSet<String>,
) -> (Vec<String>, Vec<String>) {
    (
        structural.difference(derived).cloned().collect(),
        derived.difference(structural).cloned().collect(),
    )
}

#[cfg(test)]
fn progressive_pages(ids: &[String], limit: usize) -> Vec<ProgressivePageAudit> {
    if ids.is_empty() {
        return vec![ProgressivePageAudit {
            input_continuation: None,
            ids: Vec::new(),
            total: 0,
            returned: 0,
            truncated: false,
            continuation: None,
        }];
    }
    let mut pages = Vec::new();
    let mut offset = 0;
    let mut input_continuation = None;
    while offset < ids.len() {
        let end = offset.saturating_add(limit).min(ids.len());
        let continuation = (end < ids.len()).then(|| format!("doctor-page:{end}"));
        pages.push(ProgressivePageAudit {
            input_continuation: input_continuation.clone(),
            ids: ids[offset..end].to_vec(),
            total: ids.len(),
            returned: end - offset,
            truncated: continuation.is_some(),
            continuation: continuation.clone(),
        });
        input_continuation = continuation;
        offset = end;
    }
    pages
}

fn hierarchy_projection_problems(rows: &[HierarchyAuditRow]) -> Vec<ConsistencyProblem> {
    let mut canonical_occurrences = BTreeMap::<String, usize>::new();
    let mut parent_mismatches = BTreeSet::new();
    for row in rows {
        if !row.contextual_alias {
            *canonical_occurrences.entry(row.id.clone()).or_default() += 1;
            if row.projected_parent != row.canonical_primary_parent {
                parent_mismatches.insert(row.id.clone());
            }
        }
    }
    let duplicates = canonical_occurrences
        .into_iter()
        .filter_map(|(id, count)| (count > 1).then_some(id))
        .collect::<Vec<_>>();
    let mut problems = Vec::new();
    if !duplicates.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.hierarchy.duplicate_identity",
            message: "canonical hierarchy contains an identity more than once",
            ids: duplicates,
        });
    }
    if !parent_mismatches.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.hierarchy.primary_parent_mismatch",
            message: "hierarchy projection disagrees with the canonical primary parent",
            ids: parent_mismatches.into_iter().collect(),
        });
    }
    problems
}

fn hierarchy_page_problems(
    expected: &BTreeSet<String>,
    pages: &[crate::robot_read::ViewerHierarchyAuditPage],
) -> Vec<ConsistencyProblem> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    let mut announced_children = BTreeMap::<String, usize>::new();
    let mut returned_by_parent = BTreeMap::<Option<String>, usize>::new();
    let mut expected_token_by_parent = BTreeMap::<Option<String>, Option<String>>::new();
    let mut continuation_mismatch = false;
    for page in pages {
        let expected_token = expected_token_by_parent
            .entry(page.parent_id.clone())
            .or_default();
        if &page.input_page_token != expected_token
            || page.page.truncated != page.page.next_page_token.is_some()
        {
            continuation_mismatch = true;
        }
        expected_token.clone_from(&page.page.next_page_token);
        *returned_by_parent
            .entry(page.parent_id.clone())
            .or_default() += page.page.items.len();
        for item in &page.page.items {
            if !seen.insert(item.id.clone()) {
                duplicates.insert(item.id.clone());
            }
            announced_children.insert(item.id.clone(), item.total_children);
        }
    }
    if expected_token_by_parent.values().any(Option::is_some) {
        continuation_mismatch = true;
    }
    if !duplicates.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.duplicate_identity",
            message: "progressive hierarchy repeats an identity across continuations",
            ids: duplicates.into_iter().collect(),
        });
    }
    let skipped = expected.difference(&seen).cloned().collect::<Vec<_>>();
    if !skipped.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.skipped_identity",
            message: "progressive hierarchy skips an authoritative identity",
            ids: skipped,
        });
    }
    let count_mismatches = announced_children
        .into_iter()
        .filter_map(|(parent, announced)| {
            (returned_by_parent
                .get(&Some(parent.clone()))
                .copied()
                .unwrap_or_default()
                != announced)
                .then_some(parent)
        })
        .collect::<Vec<_>>();
    if !count_mismatches.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.count_mismatch",
            message: "progressive hierarchy child counts are not conserved across pages",
            ids: count_mismatches,
        });
    }
    if continuation_mismatch {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.continuation_mismatch",
            message: "progressive hierarchy continuation is stale, parent-mismatched, or inconsistent with truncation",
            ids: Vec::new(),
        });
    }
    problems
}

fn reconciliation_projection_problems(audit: &ReconciliationAudit) -> Vec<ConsistencyProblem> {
    let mut problems = Vec::new();
    let root_mismatch = (audit.explicit_roots > 0
        && audit.root_binding == RootBindingConfidence::Indeterminate
        && audit.binding_count == 0
        && !audit.has_indeterminate_finding)
        || (audit.root_binding != RootBindingConfidence::Indeterminate && audit.binding_count == 0);
    if root_mismatch {
        problems.push(ConsistencyProblem {
            code: "consistency.reconciliation.root_mismatch",
            message: "reconciliation root status, bindings, and structural findings disagree",
            ids: Vec::new(),
        });
    }
    if audit.returned != audit.detail_count
        || audit.finding_count != audit.total
        || audit.pinned.saturating_add(audit.unpinned) != audit.total
        || audit.returned > audit.total
        || audit.has_more != audit.has_continuation
    {
        problems.push(ConsistencyProblem {
            code: "consistency.reconciliation.count_mismatch",
            message: "reconciliation totals, returned details, and continuation state are not conserved",
            ids: Vec::new(),
        });
    }
    problems
}

#[cfg(test)]
fn progressive_projection_problems(
    expected: &BTreeSet<String>,
    pages: &[ProgressivePageAudit],
) -> Vec<ConsistencyProblem> {
    let mut problems = Vec::new();
    let mut seen = BTreeSet::new();
    let mut duplicates = BTreeSet::new();
    let mut expected_input = None;
    let mut count_mismatch = false;
    let mut continuation_mismatch = false;
    for (index, page) in pages.iter().enumerate() {
        if page.input_continuation != expected_input {
            continuation_mismatch = true;
        }
        if page.total != expected.len() || page.returned != page.ids.len() {
            count_mismatch = true;
        }
        let should_continue = index + 1 < pages.len();
        if page.truncated != should_continue || page.continuation.is_some() != should_continue {
            continuation_mismatch = true;
        }
        for id in &page.ids {
            if !seen.insert(id.clone()) {
                duplicates.insert(id.clone());
            }
        }
        expected_input.clone_from(&page.continuation);
    }
    if !duplicates.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.duplicate_identity",
            message: "progressive projection repeats an identity across continuations",
            ids: duplicates.into_iter().collect(),
        });
    }
    let skipped = expected.difference(&seen).cloned().collect::<Vec<_>>();
    if !skipped.is_empty() {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.skipped_identity",
            message: "progressive projection skips an authoritative identity",
            ids: skipped,
        });
    }
    if count_mismatch {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.count_mismatch",
            message: "progressive projection total and returned counts are not conserved",
            ids: Vec::new(),
        });
    }
    if continuation_mismatch || expected_input.is_some() {
        problems.push(ConsistencyProblem {
            code: "consistency.pagination.continuation_mismatch",
            message: "progressive projection continuation is stale, mismatched, or inconsistent with truncation",
            ids: Vec::new(),
        });
    }
    problems
}

fn doctor_finding_id(
    code: &str,
    source_path: Option<&str>,
    line: Option<usize>,
    record_id: Option<&str>,
    evidence: &BTreeMap<String, Value>,
) -> String {
    let encoded = serde_json::to_vec(&(code, source_path, line, record_id, evidence))
        .expect("doctor finding identity projection is serializable");
    let mut digest = Sha256::new();
    digest.update(b"elements.doctor.finding/1\0");
    digest.update(encoded);
    format!("doctor-finding:sha256:{:x}", digest.finalize())
}

fn related_location(records: &[LocatedRecord], message: &str) -> Option<(PathBuf, usize, String)> {
    records
        .iter()
        .find(|located| {
            message.contains(located.record.record_id())
                || located
                    .record
                    .revision_id()
                    .is_some_and(|revision_id| message.contains(revision_id))
        })
        .or_else(|| records.first())
        .map(|located| {
            (
                located.source_path.clone(),
                located.line,
                located
                    .record
                    .revision_id()
                    .unwrap_or_else(|| located.record.record_id())
                    .to_owned(),
            )
        })
}

#[cfg(test)]
mod tests {
    use std::fs;

    use elements_schema::{
        ApplicabilityContext, ContentWitness, PLANNED_CORRESPONDENCE_SCHEMA_VERSION,
        PlannedCorrespondence, PlannedSourceMatch, V6Identity,
        compute_planned_correspondence_witness,
    };
    use serde_json::json;

    use super::*;

    const V6_WIRE_CONTRACTS: &str =
        include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir(&elements).unwrap();
        fs::write(
            elements.join("elements.project.json"),
            b"{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n",
        )
        .unwrap();
        fs::write(
            elements.join("elements.registry.jsonl"),
            b"{\"registry_schema_version\":1}\n",
        )
        .unwrap();
        fs::write(elements.join("elements.scaffold.jsonl"), b"").unwrap();
        fs::write(elements.join("elements.observations.jsonl"), b"").unwrap();
        fs::write(elements.join("elements.v6.jsonl"), b"").unwrap();
        root
    }

    fn authority(root: &Path, file_name: &str) -> PathBuf {
        root.join(".elements").join(file_name)
    }

    fn wire_record(record_type: &str) -> &'static str {
        V6_WIRE_CONTRACTS
            .lines()
            .find(|line| {
                serde_json::from_str::<Value>(line).is_ok_and(|value| {
                    value.get("record_type").and_then(Value::as_str) == Some(record_type)
                })
            })
            .unwrap_or_else(|| panic!("missing wire record {record_type}"))
    }

    fn write_records(path: &Path, records: &[&str]) {
        fs::write(path, format!("{}\n", records.join("\n"))).unwrap();
    }

    fn report(root: &Path) -> DoctorReport {
        audit(root, &DoctorOptions::default()).unwrap()
    }

    fn codes(report: &DoctorReport) -> BTreeSet<&str> {
        report
            .findings
            .iter()
            .map(|finding| finding.code.as_str())
            .collect()
    }

    fn pinned_v7_revision(assertion_witness: &str) -> PlannedCorrespondenceRevision {
        let record = PlannedCorrespondence {
            schema_version: PLANNED_CORRESPONDENCE_SCHEMA_VERSION.into(),
            record_type: "planned_correspondence".into(),
            planned_correspondence_id: V6Identity::new("planned-correspondence:doctor-test")
                .unwrap(),
            planned_assertion_id: V6Identity::new("plan:system").unwrap(),
            lifecycle: None,
            planned_assertion_revision_id: Some(
                V6Identity::new("assertion-revision:system:1").unwrap(),
            ),
            planned_assertion_witness: Some(ContentWitness::new(assertion_witness).unwrap()),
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
            revision_id: V6Identity::new("planned-correspondence-revision:doctor-test:1").unwrap(),
            revision: 1,
            content_witness: compute_planned_correspondence_witness(&record).unwrap(),
            previous_revision_id: None,
            previous_content_witness: None,
            record,
        }
    }

    #[test]
    fn healthy_non_empty_authorities_report_complete_record_family_counts() {
        let root = fixture();
        write_records(
            &authority(root.path(), "elements.observations.jsonl"),
            &[
                wire_record("relationship_type_definition"),
                wire_record("observed_element"),
                wire_record("observation_coverage"),
            ],
        );
        write_records(
            &authority(root.path(), "elements.v6.jsonl"),
            &[
                wire_record("planned_architecture_assertion"),
                wire_record("correspondence_revision"),
                wire_record("reconciliation"),
            ],
        );

        let report = report(root.path());
        assert!(report.ok, "unexpected findings: {:?}", report.findings);
        assert_eq!(report.scanned_counts["project_metadata"], 1);
        assert_eq!(report.scanned_counts["registry"], 1);
        assert_eq!(report.scanned_counts["observations"], 3);
        assert_eq!(report.scanned_counts["authority"], 3);
        assert_eq!(report.scanned_counts["planned_assertion_revisions"], 1);
        assert_eq!(report.scanned_counts["correspondence_revisions"], 1);
        assert_eq!(report.scanned_counts["observed_elements"], 1);
        assert_eq!(report.scanned_counts["observation_coverage"], 1);
        assert_eq!(report.scanned_counts["relationship_type_definitions"], 1);
        assert_eq!(report.scanned_counts["reconciliations"], 1);
    }

    #[test]
    fn mixed_v6_v7_audit_preserves_bytes_and_reports_exact_pin_mismatch() {
        const ACCEPTED_WITNESS: &str =
            "sha256:acae41cc4d20efe1fddcee6ce4c980eba327c5d73da9920e8dc16c2de98b3f22";
        let root = fixture();
        let v6_path = authority(root.path(), "elements.v6.jsonl");
        let v7_path = authority(root.path(), "elements.planned-correspondence.jsonl");
        write_records(&v6_path, &[wire_record("planned_architecture_assertion")]);
        fs::write(
            &v7_path,
            format!(
                "{}\n",
                serde_json::to_string(&pinned_v7_revision(ACCEPTED_WITNESS)).unwrap()
            ),
        )
        .unwrap();
        let v6_before = fs::read(&v6_path).unwrap();
        let v7_before = fs::read(&v7_path).unwrap();

        let healthy = report(root.path());
        assert!(healthy.ok, "unexpected findings: {:?}", healthy.findings);
        assert_eq!(healthy.scanned_counts["planned_correspondence_v7"], 1);
        assert_eq!(fs::read(&v6_path).unwrap(), v6_before);
        assert_eq!(fs::read(&v7_path).unwrap(), v7_before);

        fs::write(
            &v7_path,
            format!(
                "{}\n",
                serde_json::to_string(&pinned_v7_revision(&format!("sha256:{}", "0".repeat(64))))
                    .unwrap()
            ),
        )
        .unwrap();
        let mismatched_before = fs::read(&v7_path).unwrap();
        let mismatched = report(root.path());
        assert!(codes(&mismatched).contains("planned_correspondence_v7.pinned_version_mismatch"));
        assert_eq!(fs::read(&v7_path).unwrap(), mismatched_before);
    }

    #[test]
    #[allow(clippy::too_many_lines)] // Table setup keeps every advertised detector family visible.
    fn malformed_fixtures_cover_every_detector_family() {
        enum Malformation {
            Authority,
            ProjectMetadata,
            Registry,
            Scaffold,
            V6,
            Observations,
            PlannedAssertion,
            Correspondence,
            ObservedRelationship,
            Identity,
        }

        let cases = [
            (
                "authority",
                Malformation::Authority,
                "authority.invalid_utf8",
            ),
            (
                "project metadata",
                Malformation::ProjectMetadata,
                "project_metadata.decode_error",
            ),
            ("registry", Malformation::Registry, "registry.decode_error"),
            ("scaffold", Malformation::Scaffold, "scaffold.schema_error"),
            ("v6", Malformation::V6, "v6.content_witness"),
            (
                "observations",
                Malformation::Observations,
                "observations.foreign_record",
            ),
            (
                "planned assertion",
                Malformation::PlannedAssertion,
                "planned_assertion.malformed_lifecycle_decision",
            ),
            (
                "correspondence",
                Malformation::Correspondence,
                "correspondence.dangling_assertion_endpoint",
            ),
            (
                "observed relationship",
                Malformation::ObservedRelationship,
                "observed_relationship.dangling_element_endpoint",
            ),
            (
                "canonical identity",
                Malformation::Identity,
                "identity.scaffold_registry_mismatch",
            ),
        ];

        for (name, malformation, expected_code) in cases {
            let root = fixture();
            match malformation {
                Malformation::Authority => fs::write(
                    authority(root.path(), "elements.observations.jsonl"),
                    [0xff, 0xfe],
                )
                .unwrap(),
                Malformation::ProjectMetadata => fs::write(
                    authority(root.path(), "elements.project.json"),
                    b"not-json\n",
                )
                .unwrap(),
                Malformation::Registry => fs::write(
                    authority(root.path(), "elements.registry.jsonl"),
                    b"not-json\n",
                )
                .unwrap(),
                Malformation::Scaffold => fs::write(
                    authority(root.path(), "elements.scaffold.jsonl"),
                    b"not-json\n",
                )
                .unwrap(),
                Malformation::V6 => {
                    let mut value: Value =
                        serde_json::from_str(wire_record("planned_architecture_assertion"))
                            .unwrap();
                    value["content_witness"] = json!(
                        "sha256:0000000000000000000000000000000000000000000000000000000000000000"
                    );
                    write_records(
                        &authority(root.path(), "elements.v6.jsonl"),
                        &[&serde_json::to_string(&value).unwrap()],
                    );
                }
                Malformation::Observations => write_records(
                    &authority(root.path(), "elements.observations.jsonl"),
                    &[wire_record("planned_architecture_assertion")],
                ),
                Malformation::PlannedAssertion => {
                    let mut value: Value =
                        serde_json::from_str(wire_record("planned_architecture_assertion"))
                            .unwrap();
                    value["lifecycle_decision"]["kind"] = json!("withdrawal");
                    write_records(
                        &authority(root.path(), "elements.v6.jsonl"),
                        &[&serde_json::to_string(&value).unwrap()],
                    );
                }
                Malformation::Correspondence => write_records(
                    &authority(root.path(), "elements.v6.jsonl"),
                    &[wire_record("correspondence_revision")],
                ),
                Malformation::ObservedRelationship => write_records(
                    &authority(root.path(), "elements.observations.jsonl"),
                    &[wire_record("observed_relationship")],
                ),
                Malformation::Identity => fs::write(
                    authority(root.path(), "elements.scaffold.jsonl"),
                    b"{\"record_type\":\"element\",\"id\":\"el:orphan\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/orphan.rs\"},\"provenance\":\"extracted\"}\n",
                )
                .unwrap(),
            }

            let actual = report(root.path());
            assert!(
                codes(&actual).contains(expected_code),
                "{name} fixture did not emit {expected_code}: {:?}",
                actual.findings
            );
        }
    }

    #[test]
    fn malformed_lifecycle_wire_records_keep_detector_specific_codes() {
        let cases = [
            (
                "withdrawal",
                None,
                "planned_assertion.malformed_lifecycle_decision",
            ),
            (
                "supersession",
                None,
                "planned_assertion.malformed_replacement_link",
            ),
        ];
        for (decision_kind, replacement_id, expected_code) in cases {
            let root = fixture();
            let mut value: Value =
                serde_json::from_str(wire_record("planned_architecture_assertion")).unwrap();
            value["lifecycle_decision"]["kind"] = json!(decision_kind);
            value["lifecycle_decision"]["replacement_assertion_id"] =
                replacement_id.map_or(Value::Null, Value::String);
            write_records(
                &authority(root.path(), "elements.v6.jsonl"),
                &[&serde_json::to_string(&value).unwrap()],
            );

            let actual = report(root.path());
            assert!(
                codes(&actual).contains(expected_code),
                "{decision_kind} fixture did not emit {expected_code}: {:?}",
                actual.findings
            );
        }
    }

    #[test]
    fn aggregate_cross_record_findings_retain_a_source_location() {
        let root = fixture();
        write_records(
            &authority(root.path(), "elements.v6.jsonl"),
            &[wire_record("correspondence_revision")],
        );

        let report = report(root.path());
        let finding = report
            .findings
            .iter()
            .find(|finding| finding.code == "correspondence.retained_validation")
            .expect("aggregate correspondence finding");
        assert_eq!(
            finding.source_path.as_deref(),
            Some(".elements/elements.v6.jsonl")
        );
        assert_eq!(finding.line, Some(1));
        assert_eq!(
            finding.record_id.as_deref(),
            Some("correspondence-revision:system:1")
        );
    }

    #[test]
    fn hierarchy_projection_checks_duplicates_parents_and_explicit_aliases() {
        let healthy = vec![
            HierarchyAuditRow {
                id: "root".into(),
                projected_parent: None,
                canonical_primary_parent: None,
                contextual_alias: false,
            },
            HierarchyAuditRow {
                id: "child".into(),
                projected_parent: Some("root".into()),
                canonical_primary_parent: Some("root".into()),
                contextual_alias: false,
            },
            HierarchyAuditRow {
                id: "child".into(),
                projected_parent: Some("context".into()),
                canonical_primary_parent: Some("root".into()),
                contextual_alias: true,
            },
        ];
        assert!(hierarchy_projection_problems(&healthy).is_empty());

        let mut duplicate = healthy.clone();
        duplicate[2].contextual_alias = false;
        assert_eq!(
            hierarchy_projection_problems(&duplicate)
                .into_iter()
                .map(|problem| problem.code)
                .collect::<Vec<_>>(),
            [
                "consistency.hierarchy.duplicate_identity",
                "consistency.hierarchy.primary_parent_mismatch"
            ]
        );

        let mut wrong_parent = healthy[..2].to_vec();
        wrong_parent[1].projected_parent = Some("other".into());
        assert_eq!(
            hierarchy_projection_problems(&wrong_parent)[0].code,
            "consistency.hierarchy.primary_parent_mismatch"
        );
    }

    #[test]
    fn scope_parity_reports_sorted_bounded_missing_and_extra_identities() {
        let structural = ["a", "b", "c"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        let derived = ["b", "d"]
            .into_iter()
            .map(str::to_owned)
            .collect::<BTreeSet<_>>();
        let (missing, extra) = selection_differences(&structural, &derived);
        assert_eq!(missing, ["a", "c"]);
        assert_eq!(extra, ["d"]);
        let evidence = consistency_evidence("summary,derive", &missing, &extra, "repair");
        assert_eq!(evidence["missing_total"], 2);
        assert_eq!(evidence["missing_omitted"], 0);
        assert_eq!(evidence["extra_total"], 1);
        assert_eq!(evidence["extra_omitted"], 0);

        let many = (0..CONSISTENCY_EXAMPLE_LIMIT + 3)
            .map(|index| format!("id:{index:02}"))
            .collect::<Vec<_>>();
        let bounded = consistency_evidence("summary,derive", &many, &[], "repair");
        assert_eq!(
            bounded["missing_examples"].as_array().unwrap().len(),
            CONSISTENCY_EXAMPLE_LIMIT
        );
        assert_eq!(bounded["missing_omitted"], 3);
    }

    #[test]
    fn pagination_checks_duplicates_skips_counts_and_continuation_binding() {
        let expected = ["a".to_owned(), "b".to_owned()]
            .into_iter()
            .collect::<BTreeSet<_>>();
        assert!(
            progressive_projection_problems(
                &expected,
                &progressive_pages(&expected.iter().cloned().collect::<Vec<_>>(), 1)
            )
            .is_empty()
        );

        let duplicate = vec![
            ProgressivePageAudit {
                input_continuation: None,
                ids: vec!["a".into()],
                total: 2,
                returned: 1,
                truncated: true,
                continuation: Some("next".into()),
            },
            ProgressivePageAudit {
                input_continuation: Some("next".into()),
                ids: vec!["a".into(), "b".into()],
                total: 2,
                returned: 2,
                truncated: false,
                continuation: None,
            },
        ];
        assert_eq!(
            progressive_projection_problems(&expected, &duplicate)[0].code,
            "consistency.pagination.duplicate_identity"
        );

        let skipped = vec![ProgressivePageAudit {
            input_continuation: None,
            ids: vec!["a".into()],
            total: 2,
            returned: 1,
            truncated: false,
            continuation: None,
        }];
        assert_eq!(
            progressive_projection_problems(&expected, &skipped)[0].code,
            "consistency.pagination.skipped_identity"
        );

        let mut bad_count = progressive_pages(&expected.iter().cloned().collect::<Vec<_>>(), 2);
        bad_count[0].total = 3;
        assert_eq!(
            progressive_projection_problems(&expected, &bad_count)[0].code,
            "consistency.pagination.count_mismatch"
        );

        let mut stale = progressive_pages(&expected.iter().cloned().collect::<Vec<_>>(), 1);
        stale[1].input_continuation = Some("stale".into());
        assert_eq!(
            progressive_projection_problems(&expected, &stale)[0].code,
            "consistency.pagination.continuation_mismatch"
        );
    }

    #[test]
    fn reconciliation_checks_silent_roots_and_conservation_but_not_acceptance() {
        let healthy_working_unpinned = ReconciliationAudit {
            explicit_roots: 1,
            root_binding: RootBindingConfidence::Indeterminate,
            binding_count: 0,
            has_indeterminate_finding: true,
            total: 2,
            returned: 2,
            detail_count: 2,
            finding_count: 2,
            pinned: 0,
            unpinned: 2,
            has_more: false,
            has_continuation: false,
        };
        assert!(reconciliation_projection_problems(&healthy_working_unpinned).is_empty());

        let mut silent_root = healthy_working_unpinned.clone();
        silent_root.has_indeterminate_finding = false;
        assert_eq!(
            reconciliation_projection_problems(&silent_root)[0].code,
            "consistency.reconciliation.root_mismatch"
        );

        let mut nonconserving = healthy_working_unpinned;
        nonconserving.returned = 1;
        assert_eq!(
            reconciliation_projection_problems(&nonconserving)[0].code,
            "consistency.reconciliation.count_mismatch"
        );
    }
}
