//! Explicit, transaction-provenance-bound repair for doctor findings.
//!
//! Repair never edits an individual assertion in isolation. The supported fixer
//! identifies the exact reviewed transaction that introduced a terminal reopen,
//! removes that transaction's complete authority and basis append, preserves the
//! immutable transaction ledger, and commits a verbatim pre-state backup only
//! after the repaired repository passes every postcondition.

use std::{
    collections::BTreeSet,
    fs, io,
    path::{Path, PathBuf},
};

use elements_core::{
    correspondence::RetainedCorrespondences, planned_assertions::RetainedAssertions,
};
use elements_schema::{
    ContentWitness, INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION,
    INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS, INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS,
    INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS,
    INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES, INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES,
    INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES, INTENT_SET_TRANSACTION_PLAN_SCHEMA_VERSION,
    IntentSetDecisionDisposition, IntentSetEffectOperation, IntentSetTransactionDecision,
    IntentSetTransactionLedgerRecord, IntentSetTransactionPlan, IntentSetTransactionReceipt,
    V6Record, decode_v6_record,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use tempfile::Builder;

use crate::{ErrorKind, MachineError, assertion_basis_store, doctor, intent_set_transaction_gate};

pub const DOCTOR_REPAIR_SCHEMA_VERSION: &str = "elements.doctor.repair/1.0";
pub const DOCTOR_REPAIR_MANIFEST_SCHEMA_VERSION: &str = "elements.doctor.repair_manifest/1.0";
pub const TERMINAL_REOPEN_FIXER_ID: &str = "planned_assertion.rollback_invalid_transaction/1.0";
pub const TERMINAL_REOPEN_FINDING_CODE: &str = "planned_assertion.terminal_reopened";
const REPAIR_DIRECTORY_PREFIX: &str = "doctor-repair-";
const LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION: &str = "elements.intent_set_transaction_plan/1.0";
const LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION: &str = "elements.intent_set_transaction_ledger/1.0";

const PROJECT_METADATA: &str = ".elements/elements.project.json";
const REGISTRY: &str = ".elements/elements.registry.jsonl";
const SCAFFOLD: &str = ".elements/elements.scaffold.jsonl";
const OBSERVATIONS: &str = ".elements/elements.observations.jsonl";
const AUTHORITY: &str = intent_set_transaction_gate::DEFAULT_V6_AUTHORITY;
const BASIS: &str = assertion_basis_store::DEFAULT_ASSERTION_BASIS_STORE;
const LEDGER: &str = intent_set_transaction_gate::DEFAULT_INTENT_SET_TRANSACTION_LEDGER;

#[cfg(test)]
thread_local! {
    static SIMULATED_FAILURE_BOUNDARY: std::cell::Cell<usize> = const { std::cell::Cell::new(0) };
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DoctorFixerCapability {
    pub fixer_id: &'static str,
    pub addressed_finding_codes: Vec<&'static str>,
    pub request_schema: &'static str,
    pub response_schema: &'static str,
    pub mutating: bool,
    pub dry_run_default: bool,
    pub write_scopes: Vec<&'static str>,
    pub required_apply_options: Vec<&'static str>,
}

#[must_use]
pub fn fixer_capabilities() -> Vec<DoctorFixerCapability> {
    vec![DoctorFixerCapability {
        fixer_id: TERMINAL_REOPEN_FIXER_ID,
        addressed_finding_codes: vec![TERMINAL_REOPEN_FINDING_CODE],
        request_schema: "elements.doctor.repair.request/1.0",
        response_schema: DOCTOR_REPAIR_SCHEMA_VERSION,
        mutating: true,
        dry_run_default: true,
        write_scopes: vec![AUTHORITY, BASIS, ".elements/doctor-repair-<plan-witness>/"],
        required_apply_options: vec![
            "--apply",
            "--plan-witness",
            "--actor",
            "--reason",
            "--applied-at",
        ],
    }]
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct DoctorRepairSelector {
    pub finding_id: Option<String>,
    pub stable_assertion_id: Option<String>,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DoctorRepairApplyInput {
    pub fixer_id: String,
    pub selector: DoctorRepairSelector,
    pub plan_witness: String,
    pub actor: String,
    pub reason: String,
    pub applied_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DoctorRepairSourceWitness {
    pub artifact_id: String,
    pub path: String,
    pub existed: bool,
    pub byte_count: usize,
    pub content_witness: String,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum DoctorRepairAction {
    RewriteWithoutTransactionAppend,
    RetainImmutableProvenance,
    VerifyOnly,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DoctorRepairOperation {
    pub artifact_id: String,
    pub path: String,
    pub action: DoctorRepairAction,
    pub before_witness: String,
    pub after_witness: String,
    pub before_bytes: usize,
    pub after_bytes: usize,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub affected_record_ids: Vec<String>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DoctorRepairPlan {
    pub schema_version: String,
    pub fixer_id: String,
    pub finding_id: String,
    pub finding_code: String,
    pub stable_assertion_id: String,
    pub transaction_plan_digest: String,
    pub transaction_decision_witness: String,
    pub transaction_receipt_witness: String,
    pub source_witnesses: Vec<DoctorRepairSourceWitness>,
    pub operations: Vec<DoctorRepairOperation>,
    pub backup_directory: String,
    pub prospective_health: String,
    pub plan_witness: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DoctorRepairAuthorization {
    pub actor: String,
    pub reason: String,
    pub applied_at: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DoctorRepairManifest {
    pub schema_version: String,
    pub plan: DoctorRepairPlan,
    pub authorization: DoctorRepairAuthorization,
    pub backup_files: Vec<DoctorRepairBackupFile>,
    pub post_repair_health: String,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct DoctorRepairBackupFile {
    pub artifact_id: String,
    pub source_path: String,
    pub backup_path: String,
    pub byte_count: usize,
    pub content_witness: String,
}

#[derive(Clone, Debug, Serialize)]
pub struct DoctorRepairResponse {
    pub schema_version: &'static str,
    pub status: &'static str,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub plan: Option<DoctorRepairPlan>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub backup_directory: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub post_repair_report: Option<doctor::DoctorReport>,
}

#[derive(Clone, Copy)]
struct SourceSpec {
    artifact_id: &'static str,
    path: &'static str,
    required: bool,
}

const SOURCE_SPECS: &[SourceSpec] = &[
    SourceSpec {
        artifact_id: "project_metadata",
        path: PROJECT_METADATA,
        required: true,
    },
    SourceSpec {
        artifact_id: "registry",
        path: REGISTRY,
        required: true,
    },
    SourceSpec {
        artifact_id: "scaffold",
        path: SCAFFOLD,
        required: true,
    },
    SourceSpec {
        artifact_id: "observations",
        path: OBSERVATIONS,
        required: true,
    },
    SourceSpec {
        artifact_id: "native_authority",
        path: AUTHORITY,
        required: true,
    },
    SourceSpec {
        artifact_id: "assertion_bases",
        path: BASIS,
        required: false,
    },
    SourceSpec {
        artifact_id: "intent_set_transaction_ledger",
        path: LEDGER,
        required: true,
    },
];

#[derive(Clone)]
struct SourceSnapshot {
    spec: SourceSpec,
    bytes: Vec<u8>,
    existed: bool,
}

struct PreparedRepair {
    plan: DoctorRepairPlan,
    sources: Vec<SourceSnapshot>,
    authority_after: Vec<u8>,
    basis_after: Vec<u8>,
    rewrites_basis: bool,
}

/// Produce a deterministic, repository-read-only repair plan.
///
/// A stable assertion selector with no matching terminal-reopen finding is a
/// valid no-op. An exact finding selector must resolve to one fixable finding.
///
/// # Errors
/// Returns a typed refusal for ambiguous/non-fixable findings, incomplete
/// transaction provenance, unsafe paths, or a candidate that does not validate.
pub fn dry_run(
    repository_root: &Path,
    fixer_id: &str,
    selector: &DoctorRepairSelector,
) -> Result<DoctorRepairResponse, MachineError> {
    validate_fixer(fixer_id)?;
    validate_selector(selector)?;
    if let Some(manifest) = find_existing_manifest(repository_root, selector, None)? {
        return Ok(DoctorRepairResponse {
            schema_version: DOCTOR_REPAIR_SCHEMA_VERSION,
            status: "already_applied",
            backup_directory: Some(manifest.plan.backup_directory.clone()),
            plan: Some(manifest.plan),
            post_repair_report: None,
        });
    }
    let Some(prepared) = prepare(repository_root, fixer_id, selector)? else {
        return Ok(DoctorRepairResponse {
            schema_version: DOCTOR_REPAIR_SCHEMA_VERSION,
            status: "not_needed",
            plan: None,
            backup_directory: None,
            post_repair_report: None,
        });
    };
    Ok(DoctorRepairResponse {
        schema_version: DOCTOR_REPAIR_SCHEMA_VERSION,
        status: "planned",
        plan: Some(prepared.plan),
        backup_directory: None,
        post_repair_report: None,
    })
}

/// Apply one exact dry-run plan under source locks and retain verified backups.
///
/// # Errors
/// Refuses altered plans, stale sources, incomplete authorization, concurrent
/// changes, unsafe paths, failed postconditions, or any persistence failure.
#[allow(clippy::too_many_lines)] // The mutation, rollback, validation, and backup commit stay adjacent.
pub fn apply(
    repository_root: &Path,
    input: &DoctorRepairApplyInput,
) -> Result<DoctorRepairResponse, MachineError> {
    validate_fixer(&input.fixer_id)?;
    validate_selector(&input.selector)?;
    validate_authorization(input)?;
    if let Some(manifest) =
        find_existing_manifest(repository_root, &input.selector, Some(&input.plan_witness))?
    {
        return Ok(DoctorRepairResponse {
            schema_version: DOCTOR_REPAIR_SCHEMA_VERSION,
            status: "already_applied",
            backup_directory: Some(manifest.plan.backup_directory.clone()),
            plan: Some(manifest.plan),
            post_repair_report: Some(full_audit(repository_root)?),
        });
    }
    let prepared = prepare(repository_root, &input.fixer_id, &input.selector)?
        .ok_or_else(|| stale("selected repair is no longer needed"))?;
    if prepared.plan.plan_witness != input.plan_witness {
        return Err(stale("doctor repair plan witness is stale"));
    }

    let _authority_lock =
        intent_set_transaction_gate::acquire_lock(&repository_root.join(AUTHORITY))?;
    let _basis_lock = intent_set_transaction_gate::acquire_lock(&repository_root.join(BASIS))?;
    let _ledger_lock = intent_set_transaction_gate::acquire_lock(&repository_root.join(LEDGER))?;

    let locked = prepare(repository_root, &input.fixer_id, &input.selector)?
        .ok_or_else(|| stale("selected repair changed while acquiring locks"))?;
    if locked.plan != prepared.plan || locked.plan.plan_witness != input.plan_witness {
        return Err(stale("doctor repair sources changed while acquiring locks"));
    }

    let elements = checked_elements_directory(repository_root)?;
    let backup_name = backup_directory_name(&locked.plan.plan_witness)?;
    let backup_path = elements.join(&backup_name);
    if backup_path.exists() {
        return Err(conflict("doctor repair backup destination already exists"));
    }
    let staging = Builder::new()
        .prefix(".doctor-repair-stage-")
        .tempdir_in(&elements)
        .map_err(|error| io_error("create doctor repair staging directory", &elements, &error))?;
    let authorization = DoctorRepairAuthorization {
        actor: input.actor.clone(),
        reason: input.reason.clone(),
        applied_at: input.applied_at.clone(),
    };
    let _manifest = stage_backups(staging.path(), &locked, authorization)?;

    let authority_path = repository_root.join(AUTHORITY);
    let basis_path = repository_root.join(BASIS);
    let authority_before = source(&locked.sources, "native_authority")?.bytes.clone();
    let basis_before = source(&locked.sources, "assertion_bases")?.bytes.clone();
    let mut backup_committed = false;
    let mutation: Result<doctor::DoctorReport, MachineError> = (|| {
        crate::merge::write_file(&authority_path, &locked.authority_after)?;
        simulated_failure(1)?;
        if locked.rewrites_basis {
            crate::merge::write_file(&basis_path, &locked.basis_after)?;
        }
        simulated_failure(2)?;
        let report = validate_post_repair(repository_root)?;
        simulated_failure(3)?;
        fs::rename(staging.path(), &backup_path)
            .map_err(|error| io_error("commit doctor repair backup", &backup_path, &error))?;
        backup_committed = true;
        simulated_failure(4)?;
        sync_directory(&elements)?;
        Ok(report)
    })();

    let report = match mutation {
        Ok(report) => report,
        Err(error) => {
            let backup_restore = if backup_committed {
                fs::rename(&backup_path, staging.path()).map_err(|restore_error| {
                    io_error(
                        "restore doctor repair backup staging directory",
                        &backup_path,
                        &restore_error,
                    )
                })
            } else {
                Ok(())
            };
            let authority_restore = crate::merge::write_file(&authority_path, &authority_before);
            let basis_restore = if locked.rewrites_basis {
                crate::merge::write_file(&basis_path, &basis_before)
            } else {
                Ok(())
            };
            if let Err(restore_error) = backup_restore.and(authority_restore).and(basis_restore) {
                return Err(internal(format!(
                    "doctor repair failed and rollback also failed: {}; rollback: {}",
                    error.message, restore_error.message
                )));
            }
            return Err(error);
        }
    };
    Ok(DoctorRepairResponse {
        schema_version: DOCTOR_REPAIR_SCHEMA_VERSION,
        status: "applied",
        plan: Some(locked.plan),
        backup_directory: Some(relative(repository_root, &backup_path)),
        post_repair_report: Some(report),
    })
}

#[allow(clippy::too_many_lines)] // Source binding and effect enumeration form one deterministic plan.
fn prepare(
    repository_root: &Path,
    fixer_id: &str,
    selector: &DoctorRepairSelector,
) -> Result<Option<PreparedRepair>, MachineError> {
    checked_elements_directory(repository_root)?;
    let audit = full_audit(repository_root)?;
    let Some(finding) = select_finding(&audit.findings, selector)? else {
        return Ok(None);
    };
    if finding.code != TERMINAL_REOPEN_FINDING_CODE {
        return Err(invalid(format!(
            "doctor finding {} is not fixable by {fixer_id}",
            finding.finding_id
        )));
    }
    let stable_assertion_id = evidence_string(finding, "stable_assertion_id")?;
    let current_revision_id = evidence_string(finding, "current_revision_id")?;
    let transaction_audit = repair_transaction_audit(repository_root).map_err(|error| {
        invalid(format!(
            "intent-set transaction provenance is incomplete: {}",
            error.message
        ))
    })?;
    let (transaction, decision, receipt) =
        select_transaction(&transaction_audit.records, &current_revision_id)?;
    let sources = read_sources(repository_root)?;
    let authority_before = &source(&sources, "native_authority")?.bytes;
    let removal = remove_transaction_append(
        authority_before,
        transaction.append_jsonl.as_bytes(),
        transaction.source_content_witness.as_str(),
    )?;
    if bytes_witness(&removal.applied_after) != receipt.source_content_witness_after.as_str() {
        return Err(conflict(
            "transaction receipt does not witness the located authority append",
        ));
    }
    let basis_before = &source(&sources, "assertion_bases")?.bytes;
    let (basis_after, rewrites_basis) = if transaction.basis_append_jsonl.is_empty() {
        (basis_before.clone(), false)
    } else {
        let expected = transaction
            .basis_source_content_witness
            .as_ref()
            .ok_or_else(|| invalid("transaction basis provenance is incomplete"))?;
        (
            remove_transaction_append(
                basis_before,
                transaction.basis_append_jsonl.as_bytes(),
                expected.as_str(),
            )?
            .after,
            true,
        )
    };

    validate_candidate(repository_root, &sources, &removal.after, &basis_after)?;
    let source_witnesses = sources
        .iter()
        .map(|snapshot| DoctorRepairSourceWitness {
            artifact_id: snapshot.spec.artifact_id.into(),
            path: snapshot.spec.path.into(),
            existed: snapshot.existed,
            byte_count: snapshot.bytes.len(),
            content_witness: bytes_witness(&snapshot.bytes),
        })
        .collect::<Vec<_>>();
    let affected_record_ids = transaction
        .affected_revision_ids
        .iter()
        .map(ToString::to_string)
        .collect::<Vec<_>>();
    let mut operations = vec![DoctorRepairOperation {
        artifact_id: "native_authority".into(),
        path: AUTHORITY.into(),
        action: DoctorRepairAction::RewriteWithoutTransactionAppend,
        before_witness: bytes_witness(authority_before),
        after_witness: bytes_witness(&removal.after),
        before_bytes: authority_before.len(),
        after_bytes: removal.after.len(),
        affected_record_ids: affected_record_ids.clone(),
    }];
    if rewrites_basis {
        operations.push(DoctorRepairOperation {
            artifact_id: "assertion_bases".into(),
            path: BASIS.into(),
            action: DoctorRepairAction::RewriteWithoutTransactionAppend,
            before_witness: bytes_witness(basis_before),
            after_witness: bytes_witness(&basis_after),
            before_bytes: basis_before.len(),
            after_bytes: basis_after.len(),
            affected_record_ids: basis_record_ids(&transaction.basis_append_jsonl)?,
        });
    }
    let ledger = source(&sources, "intent_set_transaction_ledger")?;
    operations.push(DoctorRepairOperation {
        artifact_id: "intent_set_transaction_ledger".into(),
        path: LEDGER.into(),
        action: DoctorRepairAction::RetainImmutableProvenance,
        before_witness: bytes_witness(&ledger.bytes),
        after_witness: bytes_witness(&ledger.bytes),
        before_bytes: ledger.bytes.len(),
        after_bytes: ledger.bytes.len(),
        affected_record_ids: vec![
            transaction.plan_digest.to_string(),
            decision.record_witness.to_string(),
            receipt.record_witness.to_string(),
        ],
    });
    for snapshot in &sources {
        if operations
            .iter()
            .any(|operation| operation.artifact_id == snapshot.spec.artifact_id)
        {
            continue;
        }
        operations.push(DoctorRepairOperation {
            artifact_id: snapshot.spec.artifact_id.into(),
            path: snapshot.spec.path.into(),
            action: DoctorRepairAction::VerifyOnly,
            before_witness: bytes_witness(&snapshot.bytes),
            after_witness: bytes_witness(&snapshot.bytes),
            before_bytes: snapshot.bytes.len(),
            after_bytes: snapshot.bytes.len(),
            affected_record_ids: Vec::new(),
        });
    }
    operations.sort_by(|left, right| left.path.cmp(&right.path));

    let mut plan = DoctorRepairPlan {
        schema_version: DOCTOR_REPAIR_SCHEMA_VERSION.into(),
        fixer_id: fixer_id.into(),
        finding_id: finding.finding_id.clone(),
        finding_code: finding.code.clone(),
        stable_assertion_id,
        transaction_plan_digest: transaction.plan_digest.to_string(),
        transaction_decision_witness: decision.record_witness.to_string(),
        transaction_receipt_witness: receipt.record_witness.to_string(),
        source_witnesses,
        operations,
        backup_directory: String::new(),
        prospective_health: "healthy".into(),
        plan_witness: String::new(),
    };
    plan.plan_witness = repair_plan_witness(&plan)?;
    plan.backup_directory = format!(".elements/{}", backup_directory_name(&plan.plan_witness)?);
    plan.plan_witness = repair_plan_witness(&plan)?;
    Ok(Some(PreparedRepair {
        plan,
        sources,
        authority_after: removal.after,
        basis_after,
        rewrites_basis,
    }))
}

fn select_finding<'a>(
    findings: &'a [doctor::DoctorFinding],
    selector: &DoctorRepairSelector,
) -> Result<Option<&'a doctor::DoctorFinding>, MachineError> {
    if let Some(finding_id) = &selector.finding_id {
        return findings
            .iter()
            .find(|finding| finding.finding_id == *finding_id)
            .map(Some)
            .ok_or_else(|| not_found("doctor finding identity was not found"));
    }
    let assertion_id = selector
        .stable_assertion_id
        .as_deref()
        .ok_or_else(|| invalid("doctor repair requires one exact selector"))?;
    let matches = findings
        .iter()
        .filter(|finding| {
            finding.code == TERMINAL_REOPEN_FINDING_CODE
                && finding
                    .evidence
                    .get("stable_assertion_id")
                    .and_then(serde_json::Value::as_str)
                    == Some(assertion_id)
        })
        .collect::<Vec<_>>();
    match matches.as_slice() {
        [] => Ok(None),
        [finding] => Ok(Some(*finding)),
        _ => Err(conflict(
            "stable assertion selector is ambiguous; use an exact finding identity",
        )),
    }
}

fn select_transaction(
    records: &[IntentSetTransactionLedgerRecord],
    revision_id: &str,
) -> Result<
    (
        IntentSetTransactionPlan,
        IntentSetTransactionDecision,
        IntentSetTransactionReceipt,
    ),
    MachineError,
> {
    let plans = records
        .iter()
        .filter_map(|record| match record {
            IntentSetTransactionLedgerRecord::Plan(plan)
                if plan
                    .affected_revision_ids
                    .iter()
                    .any(|id| id.as_str() == revision_id) =>
            {
                Some(plan.as_ref())
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let [plan] = plans.as_slice() else {
        return Err(conflict(
            "reopened revision does not resolve to exactly one retained transaction plan",
        ));
    };
    let decisions = records
        .iter()
        .filter_map(|record| match record {
            IntentSetTransactionLedgerRecord::Decision(decision)
                if decision.plan_digest == plan.plan_digest
                    && decision.decision == IntentSetDecisionDisposition::Accept =>
            {
                Some(decision)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let receipts = records
        .iter()
        .filter_map(|record| match record {
            IntentSetTransactionLedgerRecord::Receipt(receipt)
                if receipt.plan_digest == plan.plan_digest
                    && receipt
                        .affected_revision_ids
                        .iter()
                        .any(|id| id.as_str() == revision_id) =>
            {
                Some(receipt)
            }
            _ => None,
        })
        .collect::<Vec<_>>();
    let ([decision], [receipt]) = (decisions.as_slice(), receipts.as_slice()) else {
        return Err(conflict(
            "reopened revision lacks one exact accepted decision and application receipt",
        ));
    };
    if receipt.decision_witness != decision.record_witness
        || receipt.source_content_witness_before != plan.source_content_witness
    {
        return Err(conflict(
            "transaction plan, decision, and receipt provenance do not agree",
        ));
    }
    Ok(((*plan).clone(), (*decision).clone(), (*receipt).clone()))
}

fn repair_transaction_audit(
    repository_root: &Path,
) -> Result<intent_set_transaction_gate::IntentSetTransactionAudit, MachineError> {
    let path = repository_root.join(LEDGER);
    let bytes = fs::read(&path)
        .map_err(|error| io_error("read doctor repair transaction ledger", &path, &error))?;
    let text = std::str::from_utf8(&bytes).map_err(|error| {
        invalid(format!(
            "doctor repair transaction ledger is not UTF-8: {error}"
        ))
    })?;
    let records = text
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(decode_repair_ledger_record)
        .collect::<Result<Vec<_>, _>>()?;
    intent_set_transaction_gate::audit_records(records)
}

fn decode_repair_ledger_record(
    line: &str,
) -> Result<IntentSetTransactionLedgerRecord, MachineError> {
    if line.len() > INTENT_SET_TRANSACTION_MAX_LEDGER_RECORD_BYTES {
        return Err(invalid(
            "doctor repair transaction ledger record is oversized",
        ));
    }
    let raw: serde_json::Value = serde_json::from_str(line)
        .map_err(|error| invalid(format!("decode doctor repair transaction ledger: {error}")))?;
    let object = raw
        .as_object()
        .ok_or_else(|| invalid("doctor repair transaction ledger record is not an object"))?;
    let record_type = object
        .get("record_type")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("doctor repair transaction record_type is missing"))?;
    let schema_version = object
        .get("schema_version")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("doctor repair transaction schema_version is missing"))?;
    let current_schema = match record_type {
        "plan" => INTENT_SET_TRANSACTION_PLAN_SCHEMA_VERSION,
        "decision" | "receipt" => INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION,
        _ => return Err(invalid("unknown doctor repair transaction record type")),
    };
    if schema_version == current_schema {
        let record = serde_json::from_value(raw).map_err(|error| {
            invalid(format!(
                "decode current doctor repair transaction ledger: {error}"
            ))
        })?;
        intent_set_transaction_gate::validate_ledger_record(&record)?;
        return Ok(record);
    }
    match (record_type, schema_version) {
        ("plan", LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION) => decode_legacy_plan(raw),
        ("decision", LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION) => {
            let record: IntentSetTransactionLedgerRecord = serde_json::from_value(raw)
                .map_err(|error| invalid(format!("decode legacy transaction decision: {error}")))?;
            let IntentSetTransactionLedgerRecord::Decision(decision) = &record else {
                unreachable!()
            };
            validate_legacy_decision(decision)?;
            Ok(record)
        }
        ("receipt", LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION) => {
            let record: IntentSetTransactionLedgerRecord = serde_json::from_value(raw)
                .map_err(|error| invalid(format!("decode legacy transaction receipt: {error}")))?;
            let IntentSetTransactionLedgerRecord::Receipt(receipt) = &record else {
                unreachable!()
            };
            validate_legacy_receipt(receipt)?;
            Ok(record)
        }
        _ => Err(invalid(format!(
            "unsupported doctor repair transaction schema {schema_version}"
        ))),
    }
}

fn decode_legacy_plan(
    mut raw: serde_json::Value,
) -> Result<IntentSetTransactionLedgerRecord, MachineError> {
    validate_raw_record_witness(
        &raw,
        "plan_digest",
        b"elements.intent-set-transaction-plan/1\0",
        true,
    )?;
    let original_digest = raw
        .get("plan_digest")
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid("legacy transaction plan digest is missing"))?;
    let original_digest = ContentWitness::new(original_digest)
        .map_err(|error| invalid(format!("legacy transaction plan digest: {error}")))?;
    let object = raw
        .as_object_mut()
        .expect("legacy transaction plan was already checked as an object");
    object.insert(
        "schema_version".into(),
        serde_json::Value::String(INTENT_SET_TRANSACTION_PLAN_SCHEMA_VERSION.into()),
    );
    normalize_legacy_effects(object, "assertion_effects")?;
    normalize_legacy_effects(object, "correspondence_effects")?;
    let record: IntentSetTransactionLedgerRecord = serde_json::from_value(raw)
        .map_err(|error| invalid(format!("decode legacy transaction plan: {error}")))?;
    let IntentSetTransactionLedgerRecord::Plan(mut plan) = record else {
        unreachable!()
    };
    plan.schema_version = LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION.into();
    plan.plan_digest = original_digest;
    validate_legacy_plan(&plan)?;
    Ok(IntentSetTransactionLedgerRecord::Plan(plan))
}

fn normalize_legacy_effects(
    object: &mut serde_json::Map<String, serde_json::Value>,
    field: &str,
) -> Result<(), MachineError> {
    let effects = object
        .get_mut(field)
        .and_then(serde_json::Value::as_array_mut)
        .ok_or_else(|| invalid(format!("legacy transaction {field} are missing")))?;
    for effect in effects {
        let effect = effect
            .as_object_mut()
            .ok_or_else(|| invalid(format!("legacy transaction {field} entry is not an object")))?;
        let operation = effect
            .get("operation")
            .and_then(serde_json::Value::as_str)
            .ok_or_else(|| invalid(format!("legacy transaction {field} operation is missing")))?;
        let has_revision = effect.contains_key("previous_revision_id");
        let has_witness = effect.contains_key("previous_content_witness");
        if has_revision != has_witness {
            return Err(invalid(format!(
                "legacy transaction {field} predecessor witness is incomplete"
            )));
        }
        let normalized = match operation {
            "append" | "replace" | "retire" | "supersede" | "clear" if has_revision => {
                "append_revision"
            }
            "append" => "append_new",
            "replace" | "retire" | "supersede" | "clear" => {
                return Err(invalid(format!(
                    "legacy transaction {field} {operation} effect lacks a predecessor"
                )));
            }
            _ => {
                return Err(invalid(format!(
                    "unknown legacy transaction effect operation {operation}"
                )));
            }
        };
        effect.insert(
            "operation".into(),
            serde_json::Value::String(normalized.into()),
        );
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // The legacy plan is checked as one exact provenance envelope.
fn validate_legacy_plan(plan: &IntentSetTransactionPlan) -> Result<(), MachineError> {
    if plan.schema_version != LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION
        || plan.assertion_effects.is_empty()
        || plan.assertion_effects.len() > INTENT_SET_TRANSACTION_MAX_ASSERTION_EFFECTS
        || plan.correspondence_effects.len() > INTENT_SET_TRANSACTION_MAX_CORRESPONDENCE_EFFECTS
        || plan.affected_revision_ids.len() > INTENT_SET_TRANSACTION_MAX_AFFECTED_REVISIONS
        || plan.append_jsonl.is_empty()
        || !plan.append_jsonl.ends_with('\n')
        || plan.append_jsonl.len() > INTENT_SET_TRANSACTION_MAX_ENCODED_APPEND_BYTES
    {
        return Err(invalid(
            "legacy transaction plan shape or bounds are invalid",
        ));
    }
    if serde_json::to_vec(plan)
        .map_err(|error| internal(format!("encode legacy transaction plan: {error}")))?
        .len()
        > INTENT_SET_TRANSACTION_MAX_ENCODED_PLAN_BYTES
    {
        return Err(invalid(
            "legacy transaction plan exceeds encoded-byte bound",
        ));
    }
    let expected_revision_ids = plan
        .assertion_effects
        .iter()
        .map(|effect| effect.revision_id.to_string())
        .chain(
            plan.correspondence_effects
                .iter()
                .map(|effect| effect.revision_id.to_string()),
        )
        .collect::<BTreeSet<_>>();
    let affected_revision_ids = plan
        .affected_revision_ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    if expected_revision_ids.len() != plan.affected_revision_ids.len()
        || expected_revision_ids != affected_revision_ids
    {
        return Err(invalid(
            "legacy transaction affected revisions do not match its effects",
        ));
    }

    let records = plan
        .append_jsonl
        .lines()
        .map(|line| decode_v6_record(line).map_err(|error| invalid(error.to_string())))
        .collect::<Result<Vec<_>, _>>()?;
    let mut assertions = std::collections::BTreeMap::new();
    let mut correspondences = std::collections::BTreeMap::new();
    for record in records {
        match record {
            V6Record::PlannedAssertion(assertion) => {
                if assertions
                    .insert(
                        assertion.id.to_string(),
                        (
                            assertion.assertion_id.to_string(),
                            assertion.content_witness.to_string(),
                        ),
                    )
                    .is_some()
                {
                    return Err(invalid("legacy transaction append repeats a revision"));
                }
            }
            V6Record::Correspondence(correspondence) => {
                if correspondences
                    .insert(
                        correspondence.revision_id.to_string(),
                        (
                            correspondence.correspondence_id.to_string(),
                            correspondence.planned_assertion_id.to_string(),
                            correspondence.content_witness.to_string(),
                        ),
                    )
                    .is_some()
                {
                    return Err(invalid("legacy transaction append repeats a revision"));
                }
            }
            _ => {
                return Err(invalid(
                    "legacy transaction append has an unsupported record",
                ));
            }
        }
    }
    if assertions.len() != plan.assertion_effects.len()
        || correspondences.len() != plan.correspondence_effects.len()
    {
        return Err(invalid(
            "legacy transaction append does not exactly match its effects",
        ));
    }
    for effect in &plan.assertion_effects {
        if !matches!(
            effect.operation,
            IntentSetEffectOperation::AppendNew | IntentSetEffectOperation::AppendRevision
        ) || assertions.get(effect.revision_id.as_str())
            != Some(&(
                effect.assertion_id.to_string(),
                effect.revision_content_witness.to_string(),
            ))
        {
            return Err(invalid(
                "legacy transaction assertion effect does not match its append",
            ));
        }
    }
    for effect in &plan.correspondence_effects {
        if !matches!(
            effect.operation,
            IntentSetEffectOperation::AppendNew | IntentSetEffectOperation::AppendRevision
        ) || correspondences.get(effect.revision_id.as_str())
            != Some(&(
                effect.correspondence_id.to_string(),
                effect.planned_assertion_id.to_string(),
                effect.revision_content_witness.to_string(),
            ))
        {
            return Err(invalid(
                "legacy transaction correspondence effect does not match its append",
            ));
        }
    }
    validate_legacy_basis_append(plan)
}

fn validate_legacy_basis_append(plan: &IntentSetTransactionPlan) -> Result<(), MachineError> {
    if plan.basis_append_jsonl.is_empty() {
        if plan.basis_source_content_witness.is_some() {
            return Err(invalid("legacy transaction basis provenance is partial"));
        }
        return Ok(());
    }
    if plan.basis_source_content_witness.is_none() || !plan.basis_append_jsonl.ends_with('\n') {
        return Err(invalid("legacy transaction basis provenance is incomplete"));
    }
    let affected = plan
        .affected_revision_ids
        .iter()
        .map(ToString::to_string)
        .collect::<BTreeSet<_>>();
    let mut basis_ids = BTreeSet::new();
    for line in plan.basis_append_jsonl.lines() {
        let basis = elements_schema::decode_assertion_basis_record(line).map_err(invalid)?;
        if !affected.contains(basis.assertion_revision_id.as_str())
            || !basis_ids.insert(basis.id.to_string())
        {
            return Err(invalid(
                "legacy transaction basis append does not match affected revisions",
            ));
        }
    }
    Ok(())
}

fn validate_legacy_decision(decision: &IntentSetTransactionDecision) -> Result<(), MachineError> {
    if decision.schema_version != LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION
        || decision.reason.trim().is_empty()
        || decision.actor.as_str().is_empty()
        || !elements_schema::is_canonical_whole_second_utc_timestamp(decision.decided_at.as_str())
        || intent_set_transaction_gate::decision_witness(decision)? != decision.record_witness
    {
        return Err(invalid("invalid legacy transaction decision"));
    }
    Ok(())
}

fn validate_legacy_receipt(receipt: &IntentSetTransactionReceipt) -> Result<(), MachineError> {
    if receipt.schema_version != LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION
        || receipt.actor.as_str().is_empty()
        || !elements_schema::is_canonical_whole_second_utc_timestamp(receipt.applied_at.as_str())
        || receipt.assertion_revision_ids.is_empty()
            && receipt.correspondence_revision_ids.is_empty()
        || receipt.affected_revision_ids.len()
            != receipt.assertion_revision_ids.len() + receipt.correspondence_revision_ids.len()
        || intent_set_transaction_gate::receipt_witness(receipt)? != receipt.record_witness
    {
        return Err(invalid("invalid legacy transaction receipt"));
    }
    Ok(())
}

fn validate_raw_record_witness(
    raw: &serde_json::Value,
    witness_field: &str,
    domain: &[u8],
    replace_with_zero: bool,
) -> Result<(), MachineError> {
    let expected = raw
        .get(witness_field)
        .and_then(serde_json::Value::as_str)
        .ok_or_else(|| invalid(format!("legacy transaction {witness_field} is missing")))?;
    let mut projected = raw.clone();
    let object = projected
        .as_object_mut()
        .ok_or_else(|| invalid("legacy transaction witness record is not an object"))?;
    object.remove("record_type");
    if replace_with_zero {
        object.insert(
            witness_field.into(),
            serde_json::Value::String(format!("sha256:{}", "0".repeat(64))),
        );
    } else {
        object.remove(witness_field);
    }
    let encoded = serde_json::to_vec(&projected)
        .map_err(|error| internal(format!("encode legacy transaction witness: {error}")))?;
    if domain_witness(domain, &encoded) != expected {
        return Err(invalid(format!(
            "legacy transaction {witness_field} does not match content"
        )));
    }
    Ok(())
}

struct AppendRemoval {
    after: Vec<u8>,
    applied_after: Vec<u8>,
}

fn remove_transaction_append(
    current: &[u8],
    append: &[u8],
    expected_source_witness: &str,
) -> Result<AppendRemoval, MachineError> {
    if append.is_empty() {
        return Err(invalid("transaction append is empty"));
    }
    let mut matches = Vec::new();
    for (start, window) in current.windows(append.len()).enumerate() {
        if window != append || start > 0 && current[start - 1] != b'\n' {
            continue;
        }
        let prefix = &current[..start];
        let original_prefix = if bytes_witness(prefix) == expected_source_witness {
            prefix
        } else if prefix.ends_with(b"\n")
            && bytes_witness(&prefix[..prefix.len() - 1]) == expected_source_witness
        {
            &prefix[..prefix.len() - 1]
        } else {
            continue;
        };
        let suffix = &current[start + append.len()..];
        let after = if suffix.is_empty() {
            original_prefix.to_vec()
        } else {
            append_bytes(original_prefix, suffix)
        };
        matches.push(AppendRemoval {
            after,
            applied_after: append_bytes(original_prefix, append),
        });
    }
    let [removal] = matches.as_slice() else {
        return Err(conflict(
            "transaction append is missing or ambiguous in the current authority",
        ));
    };
    Ok(AppendRemoval {
        after: removal.after.clone(),
        applied_after: removal.applied_after.clone(),
    })
}

fn validate_candidate(
    repository_root: &Path,
    sources: &[SourceSnapshot],
    authority_after: &[u8],
    basis_after: &[u8],
) -> Result<(), MachineError> {
    let mirror = tempfile::tempdir().map_err(|error| {
        io_error(
            "create prospective doctor repair mirror",
            repository_root,
            &error,
        )
    })?;
    let elements = mirror.path().join(".elements");
    fs::create_dir(&elements)
        .map_err(|error| io_error("create prospective .elements", &elements, &error))?;
    for snapshot in sources {
        if !snapshot.existed && snapshot.spec.path != BASIS {
            continue;
        }
        let bytes = if snapshot.spec.path == AUTHORITY {
            authority_after
        } else if snapshot.spec.path == BASIS {
            basis_after
        } else {
            &snapshot.bytes
        };
        fs::write(mirror.path().join(snapshot.spec.path), bytes).map_err(|error| {
            io_error(
                "write prospective doctor repair mirror",
                &mirror.path().join(snapshot.spec.path),
                &error,
            )
        })?;
    }
    validate_post_repair(mirror.path()).map(|_| ())
}

fn validate_post_repair(repository_root: &Path) -> Result<doctor::DoctorReport, MachineError> {
    let report = full_audit(repository_root)?;
    if !report.ok {
        return Err(invalid(format!(
            "repaired repository still has {} doctor findings",
            report.total_findings
        )));
    }
    let authority = fs::read(repository_root.join(AUTHORITY)).map_err(|error| {
        io_error(
            "read repaired v6 authority",
            &repository_root.join(AUTHORITY),
            &error,
        )
    })?;
    let observations = fs::read(repository_root.join(OBSERVATIONS)).map_err(|error| {
        io_error(
            "read repaired observations",
            &repository_root.join(OBSERVATIONS),
            &error,
        )
    })?;
    let mut records = decode_records(&authority)?;
    records.extend(decode_records(&observations)?);
    let assertions = records
        .iter()
        .filter_map(|record| match record {
            V6Record::PlannedAssertion(assertion) => Some(assertion.clone()),
            _ => None,
        })
        .collect::<Vec<_>>();
    RetainedAssertions::try_from_records(assertions.clone())
        .map_err(|error| invalid(format!("repaired assertion history is invalid: {error}")))?;
    RetainedCorrespondences::try_from_records_allow_stale_compatible(records).map_err(|error| {
        invalid(format!(
            "repaired correspondence history is invalid: {error}"
        ))
    })?;
    let revision_ids = assertions
        .iter()
        .map(|assertion| assertion.id.to_string())
        .collect::<BTreeSet<_>>();
    for basis in assertion_basis_store::load_assertion_bases(repository_root)? {
        if !revision_ids.contains(basis.assertion_revision_id.as_str()) {
            return Err(invalid(format!(
                "assertion basis {} references a removed assertion revision",
                basis.id
            )));
        }
    }
    repair_transaction_audit(repository_root).map_err(|error| {
        invalid(format!(
            "intent-set transaction ledger is invalid after repair: {}",
            error.message
        ))
    })?;
    Ok(report)
}

fn full_audit(repository_root: &Path) -> Result<doctor::DoctorReport, MachineError> {
    let mut report = doctor::audit(
        repository_root,
        &doctor::DoctorOptions {
            max_findings: doctor::MAX_FINDINGS,
            offset: 0,
        },
    )?;
    let total = report.total_findings;
    let mut offset = report.findings.len();
    while offset < total {
        let page = doctor::audit(
            repository_root,
            &doctor::DoctorOptions {
                max_findings: doctor::MAX_FINDINGS,
                offset,
            },
        )?;
        if page.findings.is_empty() {
            return Err(internal("doctor continuation made no progress"));
        }
        offset += page.findings.len();
        report.findings.extend(page.findings);
    }
    report.truncated = false;
    report.continuation = None;
    Ok(report)
}

fn read_sources(repository_root: &Path) -> Result<Vec<SourceSnapshot>, MachineError> {
    SOURCE_SPECS
        .iter()
        .map(|spec| read_source(repository_root, *spec))
        .collect()
}

fn read_source(repository_root: &Path, spec: SourceSpec) -> Result<SourceSnapshot, MachineError> {
    let path = repository_root.join(spec.path);
    match fs::symlink_metadata(&path) {
        Ok(metadata) if metadata.file_type().is_symlink() || !metadata.is_file() => {
            Err(invalid(format!(
                "doctor repair source is not a safe regular file: {}",
                spec.path
            )))
        }
        Ok(_) => Ok(SourceSnapshot {
            spec,
            bytes: fs::read(&path)
                .map_err(|error| io_error("read doctor repair source", &path, &error))?,
            existed: true,
        }),
        Err(error) if error.kind() == io::ErrorKind::NotFound && !spec.required => {
            Ok(SourceSnapshot {
                spec,
                bytes: Vec::new(),
                existed: false,
            })
        }
        Err(error) if error.kind() == io::ErrorKind::NotFound => Err(invalid(format!(
            "required doctor repair source is missing: {}",
            spec.path
        ))),
        Err(error) => Err(io_error("inspect doctor repair source", &path, &error)),
    }
}

fn checked_elements_directory(repository_root: &Path) -> Result<PathBuf, MachineError> {
    let elements = repository_root.join(".elements");
    let metadata = fs::symlink_metadata(&elements)
        .map_err(|error| io_error("inspect Elements authority directory", &elements, &error))?;
    if metadata.file_type().is_symlink() || !metadata.is_dir() {
        return Err(invalid(
            "doctor repair requires a real repository-owned .elements directory",
        ));
    }
    Ok(elements)
}

fn stage_backups(
    staging: &Path,
    prepared: &PreparedRepair,
    authorization: DoctorRepairAuthorization,
) -> Result<DoctorRepairManifest, MachineError> {
    let mut backup_files = Vec::new();
    for snapshot in &prepared.sources {
        if !snapshot.existed {
            continue;
        }
        let backup_name = format!("{}.before", snapshot.spec.artifact_id);
        let path = staging.join(&backup_name);
        fs::write(&path, &snapshot.bytes)
            .map_err(|error| io_error("write doctor repair backup", &path, &error))?;
        let verified = fs::read(&path)
            .map_err(|error| io_error("verify doctor repair backup", &path, &error))?;
        if verified != snapshot.bytes {
            return Err(internal("doctor repair backup verification failed"));
        }
        backup_files.push(DoctorRepairBackupFile {
            artifact_id: snapshot.spec.artifact_id.into(),
            source_path: snapshot.spec.path.into(),
            backup_path: backup_name,
            byte_count: snapshot.bytes.len(),
            content_witness: bytes_witness(&snapshot.bytes),
        });
    }
    let manifest = DoctorRepairManifest {
        schema_version: DOCTOR_REPAIR_MANIFEST_SCHEMA_VERSION.into(),
        plan: prepared.plan.clone(),
        authorization,
        backup_files,
        post_repair_health: "healthy".into(),
    };
    let mut encoded = serde_json::to_vec_pretty(&manifest)
        .map_err(|error| internal(format!("encode doctor repair manifest: {error}")))?;
    encoded.push(b'\n');
    let path = staging.join("manifest.json");
    fs::write(&path, encoded)
        .map_err(|error| io_error("write doctor repair manifest", &path, &error))?;
    sync_directory(staging)?;
    Ok(manifest)
}

fn find_existing_manifest(
    repository_root: &Path,
    selector: &DoctorRepairSelector,
    plan_witness: Option<&str>,
) -> Result<Option<DoctorRepairManifest>, MachineError> {
    let elements = checked_elements_directory(repository_root)?;
    let mut manifests = Vec::new();
    for entry in fs::read_dir(&elements)
        .map_err(|error| io_error("list doctor repair backups", &elements, &error))?
    {
        let entry = entry
            .map_err(|error| io_error("read doctor repair backup entry", &elements, &error))?;
        let name = entry.file_name().to_string_lossy().into_owned();
        if !name.starts_with(REPAIR_DIRECTORY_PREFIX) {
            continue;
        }
        let metadata = entry
            .file_type()
            .map_err(|error| io_error("inspect doctor repair backup", &entry.path(), &error))?;
        if metadata.is_symlink() || !metadata.is_dir() {
            return Err(invalid("doctor repair backup path is unsafe"));
        }
        let manifest_path = entry.path().join("manifest.json");
        let manifest: DoctorRepairManifest =
            serde_json::from_slice(&fs::read(&manifest_path).map_err(|error| {
                io_error("read doctor repair manifest", &manifest_path, &error)
            })?)
            .map_err(|error| invalid(format!("decode doctor repair manifest: {error}")))?;
        let selected = selector
            .finding_id
            .as_ref()
            .is_some_and(|id| manifest.plan.finding_id == *id)
            || selector
                .stable_assertion_id
                .as_ref()
                .is_some_and(|id| manifest.plan.stable_assertion_id == *id);
        if selected && plan_witness.is_none_or(|wanted| manifest.plan.plan_witness == wanted) {
            manifests.push(manifest);
        }
    }
    match manifests.as_slice() {
        [] => Ok(None),
        [manifest] => Ok(Some(manifest.clone())),
        _ => Err(conflict(
            "doctor repair selector matches multiple repair manifests",
        )),
    }
}

fn repair_plan_witness(plan: &DoctorRepairPlan) -> Result<String, MachineError> {
    let mut projected = plan.clone();
    projected.plan_witness.clear();
    projected.backup_directory.clear();
    let bytes = serde_json::to_vec(&projected)
        .map_err(|error| internal(format!("encode doctor repair plan: {error}")))?;
    Ok(domain_witness(b"elements.doctor.repair-plan/1\0", &bytes))
}

fn backup_directory_name(plan_witness: &str) -> Result<String, MachineError> {
    let digest = plan_witness
        .strip_prefix("sha256:")
        .ok_or_else(|| invalid("doctor repair plan witness is malformed"))?;
    if digest.len() != 64 || !digest.bytes().all(|byte| byte.is_ascii_hexdigit()) {
        return Err(invalid("doctor repair plan witness is malformed"));
    }
    Ok(format!("{REPAIR_DIRECTORY_PREFIX}{digest}"))
}

fn basis_record_ids(jsonl: &str) -> Result<Vec<String>, MachineError> {
    jsonl
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            elements_schema::decode_assertion_basis_record(line)
                .map(|record| record.id.to_string())
                .map_err(invalid)
        })
        .collect()
}

fn decode_records(bytes: &[u8]) -> Result<Vec<V6Record>, MachineError> {
    let text = std::str::from_utf8(bytes)
        .map_err(|error| invalid(format!("v6 authority is not UTF-8: {error}")))?;
    text.lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| decode_v6_record(line).map_err(|error| invalid(error.to_string())))
        .collect()
}

fn source<'a>(
    sources: &'a [SourceSnapshot],
    artifact_id: &str,
) -> Result<&'a SourceSnapshot, MachineError> {
    sources
        .iter()
        .find(|snapshot| snapshot.spec.artifact_id == artifact_id)
        .ok_or_else(|| internal(format!("missing prepared source {artifact_id}")))
}

fn evidence_string(finding: &doctor::DoctorFinding, key: &str) -> Result<String, MachineError> {
    finding
        .evidence
        .get(key)
        .and_then(serde_json::Value::as_str)
        .map(ToOwned::to_owned)
        .ok_or_else(|| invalid(format!("doctor finding lacks required evidence {key}")))
}

fn validate_fixer(fixer_id: &str) -> Result<(), MachineError> {
    if fixer_id == TERMINAL_REOPEN_FIXER_ID {
        Ok(())
    } else {
        Err(not_found("unknown doctor fixer"))
    }
}

fn validate_selector(selector: &DoctorRepairSelector) -> Result<(), MachineError> {
    match (&selector.finding_id, &selector.stable_assertion_id) {
        (Some(_), None) | (None, Some(_)) => Ok(()),
        _ => Err(invalid(
            "doctor repair requires exactly one of finding_id or stable_assertion_id",
        )),
    }
}

fn validate_authorization(input: &DoctorRepairApplyInput) -> Result<(), MachineError> {
    if input.actor.trim().is_empty()
        || input.reason.trim().is_empty()
        || !elements_schema::is_canonical_whole_second_utc_timestamp(&input.applied_at)
    {
        return Err(invalid(
            "doctor repair apply requires actor, reason, and canonical whole-second UTC applied_at",
        ));
    }
    Ok(())
}

fn append_bytes(source: &[u8], append: &[u8]) -> Vec<u8> {
    let mut bytes = source.to_vec();
    if !bytes.is_empty() && !bytes.ends_with(b"\n") {
        bytes.push(b'\n');
    }
    bytes.extend_from_slice(append);
    bytes
}

fn bytes_witness(bytes: &[u8]) -> String {
    domain_witness(&[], bytes)
}

fn domain_witness(domain: &[u8], bytes: &[u8]) -> String {
    let mut digest = Sha256::new();
    digest.update(domain);
    digest.update(bytes);
    format!("sha256:{:x}", digest.finalize())
}

fn relative(root: &Path, path: &Path) -> String {
    path.strip_prefix(root)
        .unwrap_or(path)
        .display()
        .to_string()
}

fn sync_directory(path: &Path) -> Result<(), MachineError> {
    fs::File::open(path)
        .and_then(|directory| directory.sync_all())
        .map_err(|error| io_error("sync doctor repair directory", path, &error))
}

#[cfg(test)]
fn simulated_failure(boundary: usize) -> Result<(), MachineError> {
    if SIMULATED_FAILURE_BOUNDARY.with(std::cell::Cell::get) == boundary {
        SIMULATED_FAILURE_BOUNDARY.with(|value| value.set(0));
        Err(internal(format!(
            "simulated doctor repair failure at boundary {boundary}"
        )))
    } else {
        Ok(())
    }
}

#[cfg(not(test))]
#[allow(clippy::unnecessary_wraps)] // Matches the test-only failure boundary hook.
fn simulated_failure(_boundary: usize) -> Result<(), MachineError> {
    Ok(())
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

fn not_found(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::NotFound, message, false)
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
    use std::collections::BTreeMap;

    use elements_schema::{
        ASSERTION_BASIS_SCHEMA_VERSION, ApplicabilityContext, AssertionBasis, AssertionBasisRecord,
        AssertionLifecycle, AssertionLifecycleDecisionKind, ContentWitness, ImportedAssertionBasis,
        IntentSetApplicationOutcome, IntentSetAssertionEffect, IntentSetEffectOperation,
        IntentSetTransactionOperation, PlannedArchitectureAssertion, V6Identity,
        compute_assertion_basis_witness, compute_v6_content_witness,
    };

    use super::*;

    const WIRE: &str = include_str!("../../../testdata/specification-v6/wire-contracts.jsonl");

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn witness(bytes: &[u8]) -> ContentWitness {
        ContentWitness::new(bytes_witness(bytes)).unwrap()
    }

    fn zero_witness() -> ContentWitness {
        ContentWitness::new(format!("sha256:{}", "0".repeat(64))).unwrap()
    }

    fn rehash(mut assertion: PlannedArchitectureAssertion) -> PlannedArchitectureAssertion {
        assertion.content_witness =
            compute_v6_content_witness(&V6Record::PlannedAssertion(assertion.clone())).unwrap();
        assertion
    }

    fn encoded(record: &impl Serialize) -> String {
        format!("{}\n", serde_json::to_string(record).unwrap())
    }

    #[allow(clippy::too_many_lines)] // One complete provenance fixture is clearer kept together.
    fn fixture() -> tempfile::TempDir {
        let root = tempfile::tempdir().unwrap();
        let elements = root.path().join(".elements");
        fs::create_dir(&elements).unwrap();
        fs::write(
            root.path().join(PROJECT_METADATA),
            b"{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n",
        )
        .unwrap();
        fs::write(
            root.path().join(REGISTRY),
            b"{\"registry_schema_version\":1}\n",
        )
        .unwrap();
        fs::write(root.path().join(SCAFFOLD), b"").unwrap();
        fs::write(root.path().join(OBSERVATIONS), b"").unwrap();

        let first: V6Record = serde_json::from_str(WIRE.lines().next().unwrap()).unwrap();
        let V6Record::PlannedAssertion(mut accepted) = first else {
            unreachable!()
        };
        accepted.id = id("assertion-revision:general:1");
        accepted.assertion_id = id("plan:general");
        accepted.revision = 1;
        accepted.project_id = elements_schema::ProjectId::new("project:test").unwrap();
        accepted.applicability = serde_json::from_value::<ApplicabilityContext>(
            serde_json::json!({"project_id":"project:test"}),
        )
        .unwrap();
        accepted.lifecycle = AssertionLifecycle::Accepted;
        let accepted_decision = accepted.lifecycle_decision.as_mut().unwrap();
        accepted_decision.kind = AssertionLifecycleDecisionKind::Acceptance;
        accepted_decision.replacement_assertion_id = None;
        let accepted = rehash(accepted);

        let mut superseded = accepted.clone();
        superseded.id = id("assertion-revision:general:2");
        superseded.revision = 2;
        superseded.lifecycle = AssertionLifecycle::Superseded;
        let supersession = superseded.lifecycle_decision.as_mut().unwrap();
        supersession.kind = AssertionLifecycleDecisionKind::Supersession;
        supersession.replacement_assertion_id = Some(id("plan:replacement"));
        let superseded = rehash(superseded);

        let mut reopened = superseded.clone();
        reopened.id = id("assertion-revision:general:3");
        reopened.revision = 3;
        reopened.lifecycle = AssertionLifecycle::Accepted;
        let reopening = reopened.lifecycle_decision.as_mut().unwrap();
        reopening.kind = AssertionLifecycleDecisionKind::Acceptance;
        reopening.replacement_assertion_id = None;
        let reopened = rehash(reopened);

        let source = format!("{}{}", encoded(&accepted), encoded(&superseded)).into_bytes();
        let append = encoded(&reopened);
        let authority = append_bytes(&source, append.as_bytes());

        let mut basis = AssertionBasisRecord {
            schema_version: ASSERTION_BASIS_SCHEMA_VERSION.into(),
            record_type: "assertion_basis".into(),
            id: id("basis:general:3"),
            assertion_id: reopened.assertion_id.clone(),
            assertion_revision_id: reopened.id.clone(),
            content_witness: zero_witness(),
            recorded_at: id("2026-08-14T20:00:00Z"),
            basis: AssertionBasis::Imported(ImportedAssertionBasis {
                upstream_repository: id("repository:fixture"),
                upstream_revision: id("revision:fixture"),
                upstream_identity: Some(id("plan:upstream")),
                import_policy_id: id("policy:fixture"),
                imported_at: id("2026-08-14T20:00:00Z"),
            }),
        };
        basis.content_witness = compute_assertion_basis_witness(&basis).unwrap();
        let basis_append = encoded(&basis);

        let plan = intent_set_transaction_gate::finalize_plan(IntentSetTransactionPlan {
            schema_version: intent_set_transaction_gate::INTENT_SET_TRANSACTION_SCHEMA_VERSION
                .into(),
            operation: IntentSetTransactionOperation::AsBuiltAddition,
            source_content_witness: witness(&source),
            basis_source_content_witness: Some(witness(b"")),
            plan_digest: zero_witness(),
            assertion_effects: vec![IntentSetAssertionEffect {
                operation: IntentSetEffectOperation::AppendRevision,
                assertion_id: reopened.assertion_id.clone(),
                previous_revision_id: Some(superseded.id.clone()),
                previous_content_witness: Some(superseded.content_witness.clone()),
                revision_id: reopened.id.clone(),
                revision_content_witness: reopened.content_witness.clone(),
            }],
            correspondence_effects: Vec::new(),
            affected_revision_ids: vec![reopened.id.clone()],
            append_jsonl: append,
            basis_append_jsonl: basis_append.clone(),
        })
        .unwrap();
        let mut decision = IntentSetTransactionDecision {
            schema_version: elements_schema::INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION.into(),
            decision: IntentSetDecisionDisposition::Accept,
            actor: id("user:repairer"),
            reason: "historically accepted malformed transaction".into(),
            decided_at: id("2026-08-14T20:01:00Z"),
            plan_digest: plan.plan_digest.clone(),
            source_content_witness: plan.source_content_witness.clone(),
            record_witness: zero_witness(),
        };
        decision.record_witness = intent_set_transaction_gate::decision_witness(&decision).unwrap();
        let mut receipt = IntentSetTransactionReceipt {
            schema_version: elements_schema::INTENT_SET_TRANSACTION_LEDGER_SCHEMA_VERSION.into(),
            decision_witness: decision.record_witness.clone(),
            actor: decision.actor.clone(),
            applied_at: id("2026-08-14T20:02:00Z"),
            plan_digest: plan.plan_digest.clone(),
            source_content_witness_before: plan.source_content_witness.clone(),
            source_content_witness_after: witness(&authority),
            assertion_revision_ids: vec![reopened.id.clone()],
            correspondence_revision_ids: Vec::new(),
            affected_revision_ids: vec![reopened.id],
            byte_count: authority.len(),
            outcome: IntentSetApplicationOutcome::Applied,
            record_witness: zero_witness(),
        };
        receipt.record_witness = intent_set_transaction_gate::receipt_witness(&receipt).unwrap();
        let ledger = [
            IntentSetTransactionLedgerRecord::Plan(Box::new(plan)),
            IntentSetTransactionLedgerRecord::Decision(decision),
            IntentSetTransactionLedgerRecord::Receipt(receipt),
        ]
        .iter()
        .map(encoded)
        .collect::<String>();

        fs::write(root.path().join(AUTHORITY), authority).unwrap();
        fs::write(root.path().join(BASIS), basis_append).unwrap();
        fs::write(root.path().join(LEDGER), ledger).unwrap();
        for path in [AUTHORITY, BASIS, LEDGER] {
            fs::write(format!("{}.lock", root.path().join(path).display()), b"").unwrap();
        }
        root
    }

    fn set_raw_witness(
        record: &mut serde_json::Value,
        field: &str,
        domain: &[u8],
        replace_with_zero: bool,
    ) -> String {
        let mut projected = record.clone();
        let object = projected.as_object_mut().unwrap();
        object.remove("record_type");
        if replace_with_zero {
            object.insert(
                field.into(),
                serde_json::Value::String(format!("sha256:{}", "0".repeat(64))),
            );
        } else {
            object.remove(field);
        }
        let witness = domain_witness(domain, &serde_json::to_vec(&projected).unwrap());
        record[field] = serde_json::Value::String(witness.clone());
        witness
    }

    fn rewrite_fixture_ledger_as_legacy(root: &Path) {
        let mut records = fs::read_to_string(root.join(LEDGER))
            .unwrap()
            .lines()
            .map(|line| serde_json::from_str::<serde_json::Value>(line).unwrap())
            .collect::<Vec<_>>();
        let plan = &mut records[0];
        plan["schema_version"] =
            serde_json::Value::String(LEGACY_TRANSACTION_PLAN_SCHEMA_VERSION.into());
        for effect in plan["assertion_effects"].as_array_mut().unwrap() {
            effect["operation"] = serde_json::Value::String("append".into());
        }
        let plan_digest = set_raw_witness(
            plan,
            "plan_digest",
            b"elements.intent-set-transaction-plan/1\0",
            true,
        );

        let decision = &mut records[1];
        decision["schema_version"] =
            serde_json::Value::String(LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION.into());
        decision["plan_digest"] = serde_json::Value::String(plan_digest.clone());
        let decision_witness = set_raw_witness(
            decision,
            "record_witness",
            b"elements.intent-set-transaction-decision/1\0",
            false,
        );

        let receipt = &mut records[2];
        receipt["schema_version"] =
            serde_json::Value::String(LEGACY_TRANSACTION_LEDGER_SCHEMA_VERSION.into());
        receipt["plan_digest"] = serde_json::Value::String(plan_digest);
        receipt["decision_witness"] = serde_json::Value::String(decision_witness);
        set_raw_witness(
            receipt,
            "record_witness",
            b"elements.intent-set-transaction-receipt/1\0",
            false,
        );

        let bytes = records.iter().map(encoded).collect::<String>();
        fs::write(root.join(LEDGER), bytes).unwrap();
    }

    fn selector() -> DoctorRepairSelector {
        DoctorRepairSelector {
            finding_id: None,
            stable_assertion_id: Some("plan:general".into()),
        }
    }

    fn application(plan: &DoctorRepairPlan) -> DoctorRepairApplyInput {
        DoctorRepairApplyInput {
            fixer_id: TERMINAL_REOPEN_FIXER_ID.into(),
            selector: selector(),
            plan_witness: plan.plan_witness.clone(),
            actor: "user:repairer".into(),
            reason: "rollback one provenance-bound malformed transaction".into(),
            applied_at: "2026-08-14T20:03:00Z".into(),
        }
    }

    fn repository_snapshot(root: &Path) -> BTreeMap<String, Vec<u8>> {
        let mut snapshot = BTreeMap::new();
        for entry in fs::read_dir(root.join(".elements")).unwrap() {
            let entry = entry.unwrap();
            if entry.file_type().unwrap().is_file() {
                snapshot.insert(
                    entry.file_name().to_string_lossy().into_owned(),
                    fs::read(entry.path()).unwrap(),
                );
            }
        }
        snapshot
    }

    #[test]
    fn dry_run_is_deterministic_complete_and_writes_nothing() {
        let root = fixture();
        let before = repository_snapshot(root.path());

        let first = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector()).unwrap();
        let second = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector()).unwrap();

        assert_eq!(first.status, "planned");
        assert_eq!(
            serde_json::to_vec(&first).unwrap(),
            serde_json::to_vec(&second).unwrap()
        );
        assert_eq!(repository_snapshot(root.path()), before);
        let plan = first.plan.unwrap();
        assert_eq!(plan.finding_code, TERMINAL_REOPEN_FINDING_CODE);
        assert_eq!(plan.stable_assertion_id, "plan:general");
        assert_eq!(plan.source_witnesses.len(), SOURCE_SPECS.len());
        assert!(plan.operations.iter().any(|operation| {
            operation.path == AUTHORITY
                && operation.action == DoctorRepairAction::RewriteWithoutTransactionAppend
        }));
        assert!(plan.operations.iter().any(|operation| {
            operation.path == BASIS
                && operation.action == DoctorRepairAction::RewriteWithoutTransactionAppend
        }));
        assert!(plan.operations.iter().any(|operation| {
            operation.path == LEDGER
                && operation.action == DoctorRepairAction::RetainImmutableProvenance
        }));

        let exact = dry_run(
            root.path(),
            TERMINAL_REOPEN_FIXER_ID,
            &DoctorRepairSelector {
                finding_id: Some(plan.finding_id.clone()),
                stable_assertion_id: None,
            },
        )
        .unwrap()
        .plan
        .unwrap();
        assert_eq!(exact, plan);
    }

    #[test]
    fn repair_plans_from_witnessed_legacy_append_ledgers_without_relaxing_v2_audit() {
        let root = fixture();
        rewrite_fixture_ledger_as_legacy(root.path());
        let before = repository_snapshot(root.path());

        let strict = intent_set_transaction_gate::audit(root.path()).unwrap_err();
        assert!(strict.message.contains("unknown variant `append`"));
        let compatibility = repair_transaction_audit(root.path()).unwrap();
        assert_eq!(compatibility.plan_count, 1);
        assert_eq!(compatibility.decision_count, 1);
        assert_eq!(compatibility.receipt_count, 1);

        let response = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector()).unwrap();

        assert_eq!(response.status, "planned");
        assert_eq!(repository_snapshot(root.path()), before);
        let plan = response.plan.unwrap();
        assert_eq!(plan.stable_assertion_id, "plan:general");
        assert!(plan.operations.iter().any(|operation| {
            operation.path == LEDGER
                && operation.action == DoctorRepairAction::RetainImmutableProvenance
                && operation.before_witness == operation.after_witness
        }));
    }

    #[test]
    fn repair_only_legacy_effect_normalization_covers_the_closed_v1_vocabulary() {
        let mut value = serde_json::json!({
            "effects": [
                {"operation": "append"},
                {"operation": "append", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "replace", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "retire", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "supersede", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"},
                {"operation": "clear", "previous_revision_id": "revision:1", "previous_content_witness": "sha256:prior"}
            ]
        });

        normalize_legacy_effects(value.as_object_mut().unwrap(), "effects").unwrap();

        assert_eq!(
            value["effects"]
                .as_array()
                .unwrap()
                .iter()
                .map(|effect| effect["operation"].as_str().unwrap())
                .collect::<Vec<_>>(),
            [
                "append_new",
                "append_revision",
                "append_revision",
                "append_revision",
                "append_revision",
                "append_revision",
            ]
        );
        value["effects"][0]["operation"] = serde_json::Value::String("invented".into());
        assert!(
            normalize_legacy_effects(value.as_object_mut().unwrap(), "effects")
                .unwrap_err()
                .message
                .contains("unknown legacy")
        );
    }

    #[test]
    fn applies_general_transaction_rollback_with_verbatim_backups_and_is_idempotent() {
        let root = fixture();
        let authority_before = fs::read(root.path().join(AUTHORITY)).unwrap();
        let lifecycle_before = decode_records(&authority_before)
            .unwrap()
            .into_iter()
            .filter_map(|record| match record {
                V6Record::PlannedAssertion(assertion) => Some(assertion.lifecycle),
                _ => None,
            })
            .collect::<Vec<_>>();
        assert_eq!(
            lifecycle_before,
            vec![
                AssertionLifecycle::Accepted,
                AssertionLifecycle::Superseded,
                AssertionLifecycle::Accepted,
            ]
        );
        let basis_before = fs::read(root.path().join(BASIS)).unwrap();
        let ledger_before = fs::read(root.path().join(LEDGER)).unwrap();
        let dry_run = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector()).unwrap();
        let plan = dry_run.plan.unwrap();
        let input = application(&plan);

        let applied = apply(root.path(), &input).unwrap();

        assert_eq!(applied.status, "applied");
        assert!(applied.post_repair_report.as_ref().unwrap().ok);
        assert!(
            RetainedAssertions::try_from_records(
                decode_records(&fs::read(root.path().join(AUTHORITY)).unwrap())
                    .unwrap()
                    .into_iter()
                    .filter_map(|record| match record {
                        V6Record::PlannedAssertion(assertion) => Some(assertion),
                        _ => None,
                    })
            )
            .is_ok()
        );
        assert!(fs::read(root.path().join(BASIS)).unwrap().is_empty());
        assert_eq!(fs::read(root.path().join(LEDGER)).unwrap(), ledger_before);

        let backup = root.path().join(applied.backup_directory.as_ref().unwrap());
        assert_eq!(
            fs::read(backup.join("native_authority.before")).unwrap(),
            authority_before
        );
        assert_eq!(
            fs::read(backup.join("assertion_bases.before")).unwrap(),
            basis_before
        );
        assert_eq!(
            fs::read(backup.join("intent_set_transaction_ledger.before")).unwrap(),
            ledger_before
        );
        let manifest: DoctorRepairManifest =
            serde_json::from_slice(&fs::read(backup.join("manifest.json")).unwrap()).unwrap();
        assert_eq!(manifest.plan.plan_witness, plan.plan_witness);
        assert_eq!(manifest.authorization.actor, "user:repairer");

        let retry = apply(root.path(), &input).unwrap();
        assert_eq!(retry.status, "already_applied");
        assert!(retry.post_repair_report.unwrap().ok);
    }

    #[test]
    fn healthy_stable_selector_is_a_valid_noop() {
        let root = fixture();
        let plan = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
            .unwrap()
            .plan
            .unwrap();
        apply(root.path(), &application(&plan)).unwrap();
        let no_op = dry_run(
            root.path(),
            TERMINAL_REOPEN_FIXER_ID,
            &DoctorRepairSelector {
                finding_id: None,
                stable_assertion_id: Some("plan:unaffected".into()),
            },
        )
        .unwrap();
        assert_eq!(no_op.status, "not_needed");
        assert!(no_op.plan.is_none());
    }

    #[test]
    fn refuses_unknown_nonfixable_ambiguous_and_incomplete_provenance() {
        let root = fixture();
        assert_eq!(
            dry_run(root.path(), "unknown/fixer", &selector())
                .unwrap_err()
                .kind,
            ErrorKind::NotFound
        );

        fs::write(
            root.path().join(REGISTRY),
            b"{\"registry_schema_version\":1}\n{\"id\":\"el:a\",\"kind\":\"file\",\"current_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a\"},\"minted_at\":\"2026-08-14T20:00:00Z\",\"updated_at\":\"2026-08-14T20:00:00Z\"}\n{\"id\":\"el:a\",\"kind\":\"file\",\"current_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"a\"},\"minted_at\":\"2026-08-14T20:00:00Z\",\"updated_at\":\"2026-08-14T20:00:00Z\"}\n",
        )
        .unwrap();
        let report = full_audit(root.path()).unwrap();
        let nonfixable = report
            .findings
            .iter()
            .find(|finding| finding.code == "registry.duplicate_identity")
            .unwrap();
        let error = dry_run(
            root.path(),
            TERMINAL_REOPEN_FIXER_ID,
            &DoctorRepairSelector {
                finding_id: Some(nonfixable.finding_id.clone()),
                stable_assertion_id: None,
            },
        )
        .unwrap_err();
        assert!(error.message.contains("not fixable"));

        let root = fixture();
        let records = decode_records(&fs::read(root.path().join(AUTHORITY)).unwrap()).unwrap();
        let V6Record::PlannedAssertion(reopened) = records.last().unwrap() else {
            unreachable!()
        };
        let mut superseded = reopened.clone();
        superseded.id = id("assertion-revision:general:4");
        superseded.revision = 4;
        superseded.lifecycle = AssertionLifecycle::Superseded;
        let decision = superseded.lifecycle_decision.as_mut().unwrap();
        decision.kind = AssertionLifecycleDecisionKind::Supersession;
        decision.replacement_assertion_id = Some(id("plan:replacement-2"));
        let superseded = rehash(superseded);
        let mut reopened_again = superseded.clone();
        reopened_again.id = id("assertion-revision:general:5");
        reopened_again.revision = 5;
        reopened_again.lifecycle = AssertionLifecycle::Accepted;
        let decision = reopened_again.lifecycle_decision.as_mut().unwrap();
        decision.kind = AssertionLifecycleDecisionKind::Acceptance;
        decision.replacement_assertion_id = None;
        let reopened_again = rehash(reopened_again);
        let mut authority = fs::read(root.path().join(AUTHORITY)).unwrap();
        authority.extend_from_slice(encoded(&superseded).as_bytes());
        authority.extend_from_slice(encoded(&reopened_again).as_bytes());
        fs::write(root.path().join(AUTHORITY), authority).unwrap();
        assert!(
            dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
                .unwrap_err()
                .message
                .contains("ambiguous")
        );

        let root = fixture();
        fs::write(root.path().join(LEDGER), b"").unwrap();
        assert!(
            dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
                .unwrap_err()
                .message
                .contains("transaction")
        );
        let root = fixture();
        fs::write(
            root.path().join(LEDGER),
            b"{\"schema_version\":\"elements.intent-set-transaction-ledger/999.0\"}\n",
        )
        .unwrap();
        assert!(
            dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
                .unwrap_err()
                .message
                .contains("provenance")
        );
        let root = fixture();
        fs::write(root.path().join(BASIS), b"").unwrap();
        assert!(
            dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
                .unwrap_err()
                .message
                .contains("append")
        );
    }

    #[test]
    fn stale_bound_source_refuses_apply_without_mutation() {
        let root = fixture();
        let plan = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
            .unwrap()
            .plan
            .unwrap();
        fs::write(
            root.path().join(SCAFFOLD),
            b"# concurrently refreshed but still valid\n",
        )
        .unwrap();
        let before = repository_snapshot(root.path());

        let error = apply(root.path(), &application(&plan)).unwrap_err();

        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(repository_snapshot(root.path()), before);
    }

    #[test]
    fn concurrent_authority_change_refuses_apply_without_mutation() {
        let root = fixture();
        let plan = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
            .unwrap()
            .plan
            .unwrap();
        let mut authority = fs::read(root.path().join(AUTHORITY)).unwrap();
        authority.push(b'\n');
        fs::write(root.path().join(AUTHORITY), authority).unwrap();
        let before = repository_snapshot(root.path());

        let error = apply(root.path(), &application(&plan)).unwrap_err();

        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(repository_snapshot(root.path()), before);
    }

    #[test]
    fn every_injected_mutation_failure_restores_exact_pre_run_bytes() {
        for boundary in [1, 2, 3, 4] {
            let root = fixture();
            let plan = dry_run(root.path(), TERMINAL_REOPEN_FIXER_ID, &selector())
                .unwrap()
                .plan
                .unwrap();
            let before = repository_snapshot(root.path());
            SIMULATED_FAILURE_BOUNDARY.with(|value| value.set(boundary));

            let error = apply(root.path(), &application(&plan)).unwrap_err();

            assert!(error.message.contains("simulated"), "boundary {boundary}");
            assert_eq!(
                repository_snapshot(root.path()),
                before,
                "boundary {boundary}"
            );
            assert!(
                fs::read_dir(root.path().join(".elements"))
                    .unwrap()
                    .all(|entry| !entry
                        .unwrap()
                        .file_name()
                        .to_string_lossy()
                        .starts_with(REPAIR_DIRECTORY_PREFIX)),
                "boundary {boundary}"
            );
        }
    }
}
