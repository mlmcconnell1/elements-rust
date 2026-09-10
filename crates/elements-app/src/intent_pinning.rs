//! Explicit Specification 8 intent-view pinning and optional acceptance.
//!
//! A pin is a reproducibility artifact, not an acceptance transition.  The
//! selected view is copied into an append-only store so later observations can
//! select exactly the same bytes.  Acceptance is recorded in a separate
//! ledger and never rewrites the pinned content.

#![allow(
    clippy::items_after_statements,
    clippy::missing_errors_doc,
    clippy::missing_panics_doc
)]

use std::{collections::BTreeMap, fs, io, path::Path};

use elements_core::intent_view::{EffectiveIntentView, IntentViewRoot, ViewAssemblyEntry};
use elements_schema::{
    ContentWitness, IntentScope, IntentVersionSelection, IntentViewConflict, IntentViewSource,
    V6Identity, V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

pub const DEFAULT_INTENT_PIN_STORE: &str = ".elements/elements.intent-pins.jsonl";
pub const DEFAULT_INTENT_ACCEPTANCE_STORE: &str = ".elements/elements.intent-acceptance.jsonl";
pub const INTENT_PIN_SCHEMA_VERSION: &str = "elements.intent-pin/1.0";
pub const INTENT_ACCEPTANCE_SCHEMA_VERSION: &str = "elements.intent-acceptance/1.0";

#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentReviewProfile {
    #[default]
    Lightweight,
    Protected,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentPinProvenance {
    pub actor: V6Identity,
    pub pinned_at: V6Identity,
}

/// The complete immutable content of one selected view.  This deliberately
/// retains the source assembly rather than only the winning elements, making
/// replacement, tombstone, and pin evidence explainable later.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentPin {
    pub schema_version: String,
    pub pin_id: V6Identity,
    pub object_id: V6Identity,
    pub view_witness: ContentWitness,
    pub sources: Vec<IntentViewSource>,
    pub elements: Vec<V8IntentElement>,
    pub history: BTreeMap<String, Vec<V8IntentElement>>,
    pub assembly: Vec<ViewAssemblyEntry>,
    pub conflicts: Vec<IntentViewConflict>,
    pub roots: Vec<IntentViewRoot>,
    pub scope: Option<IntentScope>,
    pub provenance: IntentPinProvenance,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IntentPinReceipt {
    pub status: &'static str,
    pub pin_id: V6Identity,
    pub object_id: V6Identity,
    pub view_witness: ContentWitness,
    pub pinned: bool,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentAcceptanceRequest {
    pub pin_id: V6Identity,
    pub expected_view_witness: ContentWitness,
    pub profile: IntentReviewProfile,
    pub actor: V6Identity,
    pub decided_at: V6Identity,
    pub rationale: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_pin_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_authority_witness: Option<ContentWitness>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct IntentAcceptanceRecord {
    pub schema_version: String,
    pub record_type: String,
    pub pin_id: V6Identity,
    pub view_witness: ContentWitness,
    pub profile: IntentReviewProfile,
    pub actor: V6Identity,
    pub decided_at: V6Identity,
    pub rationale: V6Identity,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub predecessor_pin_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub current_authority_witness: Option<ContentWitness>,
    pub record_witness: ContentWitness,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum IntentPinError {
    Missing {
        pin_id: String,
    },
    WitnessMismatch {
        pin_id: String,
        expected: String,
        actual: String,
    },
    RevisionMismatch {
        pin_id: String,
        expected: String,
        actual: String,
    },
    ObjectMismatch {
        pin_id: String,
        expected: String,
        actual: String,
    },
    Invalid(String),
}

impl std::fmt::Display for IntentPinError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            Self::Missing { pin_id } => write!(f, "intent pin {pin_id} was not found"),
            Self::WitnessMismatch {
                pin_id,
                expected,
                actual,
            } => write!(
                f,
                "intent pin {pin_id} witness mismatch: expected {expected}, found {actual}"
            ),
            Self::RevisionMismatch {
                pin_id,
                expected,
                actual,
            } => write!(
                f,
                "intent pin {pin_id} revision mismatch: expected {expected}, found {actual}"
            ),
            Self::ObjectMismatch {
                pin_id,
                expected,
                actual,
            } => write!(
                f,
                "intent pin {pin_id} object mismatch: expected {expected}, found {actual}"
            ),
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for IntentPinError {}

impl From<IntentPinError> for MachineError {
    fn from(error: IntentPinError) -> Self {
        let kind = match &error {
            IntentPinError::Missing { .. } => ErrorKind::NotFound,
            IntentPinError::WitnessMismatch { .. }
            | IntentPinError::RevisionMismatch { .. }
            | IntentPinError::ObjectMismatch { .. } => ErrorKind::Conflict,
            IntentPinError::Invalid(_) => ErrorKind::InvalidInput,
        };
        let machine = MachineError::new(kind, error.to_string(), true);
        match error {
            IntentPinError::Missing { pin_id } => machine
                .with_detail("selector_dimension", "pin_id")
                .with_detail("pin_id", pin_id),
            IntentPinError::WitnessMismatch {
                pin_id,
                expected,
                actual,
            } => machine
                .with_detail("selector_dimension", "witness")
                .with_detail("pin_id", pin_id)
                .with_detail("requested", expected)
                .with_detail("actual", actual),
            IntentPinError::RevisionMismatch {
                pin_id,
                expected,
                actual,
            } => machine
                .with_detail("selector_dimension", "revision_id")
                .with_detail("pin_id", pin_id)
                .with_detail("requested", expected)
                .with_detail("actual", actual),
            IntentPinError::ObjectMismatch {
                pin_id,
                expected,
                actual,
            } => machine
                .with_detail("selector_dimension", "object_id")
                .with_detail("pin_id", pin_id)
                .with_detail("requested", expected)
                .with_detail("actual", actual),
            IntentPinError::Invalid(_) => machine,
        }
    }
}

impl IntentPin {
    #[must_use]
    pub fn from_view(view: &EffectiveIntentView, provenance: IntentPinProvenance) -> Self {
        let object_id = intent_object_id(view);
        let pin_id = identity(
            "intent-pin",
            &(object_id.as_str(), view.view_witness.as_str(), &provenance),
        );
        Self {
            schema_version: INTENT_PIN_SCHEMA_VERSION.into(),
            pin_id,
            object_id,
            view_witness: ContentWitness::new(view.view_witness.clone()).expect("view witness"),
            sources: view.sources.clone(),
            elements: view.elements.clone(),
            history: view.history.clone(),
            assembly: view.assembly.clone(),
            conflicts: view.conflicts.clone(),
            roots: view
                .roots
                .iter()
                .map(|root| IntentViewRoot {
                    root_id: root.root_id.clone(),
                    origin: root.origin,
                    element_id: root.element_id.clone(),
                })
                .collect(),
            scope: view.scope.clone(),
            provenance,
        }
    }

    /// Reconstruct the exact view selected when this pin was made.
    pub fn view(&self) -> Result<EffectiveIntentView, MachineError> {
        if self.schema_version != INTENT_PIN_SCHEMA_VERSION {
            return Err(invalid("unsupported intent pin schema"));
        }
        let view = EffectiveIntentView {
            schema_version: V8_INTENT_VIEW_SCHEMA_VERSION,
            sources: self.sources.clone(),
            elements: self.elements.clone(),
            history: self.history.clone(),
            assembly: self.assembly.clone(),
            conflicts: self.conflicts.clone(),
            roots: self.roots.clone(),
            scope: self.scope.clone(),
            view_witness: self.view_witness.to_string(),
        };
        let actual_witness = view.expected_view_witness();
        if actual_witness != self.view_witness.as_str() {
            return Err(IntentPinError::WitnessMismatch {
                pin_id: self.pin_id.to_string(),
                expected: self.view_witness.to_string(),
                actual: actual_witness,
            }
            .into());
        }
        let object_id = intent_object_id(&view);
        if object_id != self.object_id {
            return Err(invalid(
                "intent pin object identity does not match its retained content",
            ));
        }
        let pin_id = identity(
            "intent-pin",
            &(
                object_id.as_str(),
                self.view_witness.as_str(),
                &self.provenance,
            ),
        );
        if pin_id != self.pin_id {
            return Err(invalid(
                "intent pin identity does not match its retained content and provenance",
            ));
        }
        Ok(view)
    }
}

/// Pin a view without consulting or changing accepted authority.
pub fn pin_intent_view(
    repository_root: &Path,
    view: &EffectiveIntentView,
    provenance: IntentPinProvenance,
) -> Result<IntentPinReceipt, MachineError> {
    if !view.is_usable() {
        return Err(invalid(
            "cannot pin an intent view with unresolved conflicts",
        ));
    }
    let actual_witness = view.expected_view_witness();
    if actual_witness != view.view_witness {
        return Err(IntentPinError::WitnessMismatch {
            pin_id: "unretained-current-view".into(),
            expected: view.view_witness.clone(),
            actual: actual_witness,
        }
        .into());
    }
    let pin = IntentPin::from_view(view, provenance);
    pin.view()?;
    let path = repository_root.join(DEFAULT_INTENT_PIN_STORE);
    let _lock = crate::intent_set_transaction_gate::acquire_lock(&path)?;
    let existing = read_pins(&path)?;
    if let Some(found) = existing.iter().find(|record| record.pin_id == pin.pin_id) {
        if found != &pin {
            return Err(invalid(
                "intent pin identity is already bound to different content",
            ));
        }
        return Ok(IntentPinReceipt {
            status: "already_pinned",
            pin_id: pin.pin_id,
            object_id: pin.object_id,
            view_witness: pin.view_witness,
            pinned: true,
        });
    }
    append_jsonl(&path, &pin)?;
    Ok(IntentPinReceipt {
        status: "pinned",
        pin_id: pin.pin_id,
        object_id: pin.object_id,
        view_witness: pin.view_witness,
        pinned: true,
    })
}

/// Reproduce a pin and fail rather than substituting current working content.
pub fn reproduce_intent_pin(
    repository_root: &Path,
    pin_id: &V6Identity,
    expected_witness: &ContentWitness,
) -> Result<EffectiveIntentView, MachineError> {
    let pin = read_pins(&repository_root.join(DEFAULT_INTENT_PIN_STORE))?
        .into_iter()
        .find(|pin| pin.pin_id == *pin_id)
        .ok_or_else(|| IntentPinError::Missing {
            pin_id: pin_id.to_string(),
        })?;
    if pin.view_witness != *expected_witness {
        return Err(IntentPinError::WitnessMismatch {
            pin_id: pin_id.to_string(),
            expected: expected_witness.to_string(),
            actual: pin.view_witness.to_string(),
        }
        .into());
    }
    pin.view()
}

/// Reproduce the exact pin named by every pinned-version selector dimension.
///
/// At the view boundary the immutable pin is the selected revision, while its
/// `object_id` identifies the stable content object. Element revision selectors
/// belong to individual planned correspondences and must not be accepted here.
pub fn reproduce_selected_intent_pin(
    repository_root: &Path,
    pin_id: &V6Identity,
    selection: &IntentVersionSelection,
) -> Result<EffectiveIntentView, MachineError> {
    let IntentVersionSelection::Pinned {
        revision_id,
        witness,
        object_id,
    } = selection
    else {
        return Err(invalid(
            "intent pin reproduction requires version.mode=pinned",
        ));
    };
    let pin = read_pins(&repository_root.join(DEFAULT_INTENT_PIN_STORE))?
        .into_iter()
        .find(|pin| pin.pin_id == *pin_id)
        .ok_or_else(|| IntentPinError::Missing {
            pin_id: pin_id.to_string(),
        })?;
    if pin.pin_id != *revision_id {
        return Err(IntentPinError::RevisionMismatch {
            pin_id: pin_id.to_string(),
            expected: revision_id.to_string(),
            actual: pin.pin_id.to_string(),
        }
        .into());
    }
    if let Some(expected_object_id) = object_id
        && pin.object_id != *expected_object_id
    {
        return Err(IntentPinError::ObjectMismatch {
            pin_id: pin_id.to_string(),
            expected: expected_object_id.to_string(),
            actual: pin.object_id.to_string(),
        }
        .into());
    }
    if pin.view_witness != *witness {
        return Err(IntentPinError::WitnessMismatch {
            pin_id: pin_id.to_string(),
            expected: witness.to_string(),
            actual: pin.view_witness.to_string(),
        }
        .into());
    }
    pin.view()
}

/// Returns the latest accepted authority after validating the complete pin
/// and acceptance histories. Repositories that never use acceptance return
/// `None` and do not acquire a protected profile implicitly.
pub fn current_intent_acceptance(
    repository_root: &Path,
) -> Result<Option<IntentAcceptanceRecord>, MachineError> {
    let pins = read_pins(&repository_root.join(DEFAULT_INTENT_PIN_STORE))?;
    let records = read_acceptances(&repository_root.join(DEFAULT_INTENT_ACCEPTANCE_STORE))?;
    validate_acceptance_history(&pins, &records)?;
    Ok(records.last().cloned())
}

/// Attach governance evidence to an exact pin. The pin bytes are never edited.
pub fn accept_intent_pin(
    repository_root: &Path,
    request: &IntentAcceptanceRequest,
) -> Result<IntentAcceptanceRecord, MachineError> {
    let path = repository_root.join(DEFAULT_INTENT_ACCEPTANCE_STORE);
    let _lock = crate::intent_set_transaction_gate::acquire_lock(&path)?;
    let pins = read_pins(&repository_root.join(DEFAULT_INTENT_PIN_STORE))?;
    let pin = pins
        .iter()
        .find(|pin| pin.pin_id == request.pin_id)
        .ok_or_else(|| IntentPinError::Missing {
            pin_id: request.pin_id.to_string(),
        })?;
    if pin.view_witness != request.expected_view_witness {
        return Err(IntentPinError::WitnessMismatch {
            pin_id: request.pin_id.to_string(),
            expected: request.expected_view_witness.to_string(),
            actual: pin.view_witness.to_string(),
        }
        .into());
    }
    let mut record = IntentAcceptanceRecord {
        schema_version: INTENT_ACCEPTANCE_SCHEMA_VERSION.into(),
        record_type: "intent_acceptance".into(),
        pin_id: pin.pin_id.clone(),
        view_witness: pin.view_witness.clone(),
        profile: request.profile,
        actor: request.actor.clone(),
        decided_at: request.decided_at.clone(),
        rationale: request.rationale.clone(),
        predecessor_pin_id: request.predecessor_pin_id.clone(),
        current_authority_witness: request.current_authority_witness.clone(),
        record_witness: zero_witness(),
    };
    record.record_witness = acceptance_record_witness(&record);
    let existing = read_acceptances(&path)?;
    validate_acceptance_history(&pins, &existing)?;
    if let Some(previous) = existing.iter().find(|value| value.pin_id == record.pin_id) {
        if previous == &record {
            return Ok(record);
        }
        return Err(invalid(
            "intent pin already has a different acceptance decision",
        ));
    }
    if request.profile == IntentReviewProfile::Protected {
        let predecessor_id = request.predecessor_pin_id.as_ref().ok_or_else(|| {
            invalid("protected intent acceptance requires an exact predecessor pin")
        })?;
        let authority_witness = request.current_authority_witness.as_ref().ok_or_else(|| {
            invalid("protected intent acceptance requires a current-authority witness")
        })?;
        let current = existing.last().ok_or_else(|| {
            stale("protected intent acceptance has no current accepted authority")
        })?;
        if predecessor_id != &current.pin_id {
            return Err(stale(
                "protected intent acceptance predecessor is not the current accepted authority",
            ));
        }
        if authority_witness != &current.view_witness {
            return Err(stale(
                "protected intent acceptance current-authority witness is stale",
            ));
        }
    }
    append_jsonl(&path, &record)?;
    Ok(record)
}

fn read_pins(path: &Path) -> Result<Vec<IntentPin>, MachineError> {
    let pins: Vec<IntentPin> = read_jsonl(path, "intent pin")?;
    for (index, pin) in pins.iter().enumerate() {
        pin.view()?;
        if pins[..index]
            .iter()
            .any(|previous| previous.pin_id == pin.pin_id)
        {
            return Err(invalid(
                "intent pin store contains a duplicate pin identity",
            ));
        }
    }
    Ok(pins)
}

fn read_acceptances(path: &Path) -> Result<Vec<IntentAcceptanceRecord>, MachineError> {
    let records: Vec<IntentAcceptanceRecord> = read_jsonl(path, "intent acceptance")?;
    for record in &records {
        if record.schema_version != INTENT_ACCEPTANCE_SCHEMA_VERSION
            || record.record_type != "intent_acceptance"
        {
            return Err(invalid("unsupported intent acceptance record"));
        }
        if record.record_witness != acceptance_record_witness(record) {
            return Err(invalid(
                "intent acceptance record witness does not match its content",
            ));
        }
    }
    Ok(records)
}

fn validate_acceptance_history(
    pins: &[IntentPin],
    records: &[IntentAcceptanceRecord],
) -> Result<(), MachineError> {
    let mut current: Option<&IntentAcceptanceRecord> = None;
    for (index, record) in records.iter().enumerate() {
        let pin = pins
            .iter()
            .find(|pin| pin.pin_id == record.pin_id)
            .ok_or_else(|| IntentPinError::Missing {
                pin_id: record.pin_id.to_string(),
            })?;
        if pin.view_witness != record.view_witness {
            return Err(IntentPinError::WitnessMismatch {
                pin_id: pin.pin_id.to_string(),
                expected: record.view_witness.to_string(),
                actual: pin.view_witness.to_string(),
            }
            .into());
        }
        if records[..index]
            .iter()
            .any(|previous| previous.pin_id == record.pin_id)
        {
            return Err(invalid(
                "intent acceptance history contains duplicate decisions for one pin",
            ));
        }
        if record.profile == IntentReviewProfile::Protected {
            let previous = current.ok_or_else(|| {
                invalid("protected intent acceptance has no predecessor authority")
            })?;
            if record.predecessor_pin_id.as_ref() != Some(&previous.pin_id)
                || record.current_authority_witness.as_ref() != Some(&previous.view_witness)
            {
                return Err(invalid(
                    "protected intent acceptance does not continue the exact authority history",
                ));
            }
        }
        current = Some(record);
    }
    Ok(())
}

fn read_jsonl<T: for<'de> Deserialize<'de>>(
    path: &Path,
    label: &str,
) -> Result<Vec<T>, MachineError> {
    let bytes = match fs::read(path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(Vec::new()),
        Err(error) => {
            return Err(crate::io_machine_error(
                "read intent governance",
                path,
                &error,
            ));
        }
    };
    std::str::from_utf8(&bytes)
        .map_err(|error| invalid(format!("{label} store is not UTF-8: {error}")))?
        .lines()
        .filter(|line| !line.trim().is_empty())
        .map(|line| {
            serde_json::from_str(line)
                .map_err(|error| invalid(format!("invalid {label} record: {error}")))
        })
        .collect()
}

fn append_jsonl<T: Serialize>(path: &Path, value: &T) -> Result<(), MachineError> {
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent).map_err(|error| {
            crate::io_machine_error("create intent governance directory", parent, &error)
        })?;
    }
    let mut bytes = serde_json::to_vec(value).map_err(|error| invalid(error.to_string()))?;
    bytes.push(b'\n');
    let mut file = fs::OpenOptions::new()
        .create(true)
        .append(true)
        .open(path)
        .map_err(|error| crate::io_machine_error("append intent governance", path, &error))?;
    use std::io::Write;
    file.write_all(&bytes)
        .map_err(|error| crate::io_machine_error("append intent governance", path, &error))
}

fn intent_object_id(view: &EffectiveIntentView) -> V6Identity {
    identity(
        "intent-object",
        &(
            view.schema_version,
            &view.sources,
            &view.elements,
            &view.history,
            &view.assembly,
            &view.conflicts,
            &view.roots,
            &view.scope,
            &view.view_witness,
        ),
    )
}

fn acceptance_record_witness(record: &IntentAcceptanceRecord) -> ContentWitness {
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-8.intent-acceptance/1\0");
    digest.update(
        serde_json::to_vec(&(
            &record.schema_version,
            &record.record_type,
            &record.pin_id,
            &record.view_witness,
            record.profile,
            &record.actor,
            &record.decided_at,
            &record.rationale,
            &record.predecessor_pin_id,
            &record.current_authority_witness,
        ))
        .expect("intent acceptance witness input serializes"),
    );
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .expect("intent acceptance witness")
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}

fn identity(prefix: &str, value: &impl Serialize) -> V6Identity {
    let bytes = serde_json::to_vec(value).expect("pin identity input serializes");
    let mut digest = Sha256::new();
    digest.update(b"elements.specification-8.pin/1\0");
    digest.update(bytes);
    V6Identity::new(format!("{prefix}:{:x}", digest.finalize())).expect("pin identity")
}

fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}

fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message.into(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_core::intent_view::{IntentViewRequest, compose_intent_view};
    use elements_schema::IntentViewSourceKind;
    use serde_json::json;
    use tempfile::tempdir;

    fn view_revision(revision: &str, content_fill: char) -> EffectiveIntentView {
        let element = serde_json::from_value(json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:pin",
            "revision_id": revision,
            "content_witness": format!("sha256:{}", content_fill.to_string().repeat(64)),
            "lifecycle": "working",
            "project_id": "project:test",
            "kind": "file",
            "name": "pin",
            "content": {"revision": revision},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap();
        compose_intent_view(
            &[IntentViewSource {
                source_id: V6Identity::new(format!("working:{revision}")).unwrap(),
                kind: IntentViewSourceKind::Working,
                precedence: 1,
                version: None,
                lifecycle: None,
                elements: vec![element],
                scope: IntentScope::default(),
            }],
            &IntentViewRequest::default(),
        )
        .unwrap()
    }

    fn view() -> EffectiveIntentView {
        view_revision("intent-revision:pin:1", 'a')
    }

    #[test]
    fn observed_kind_edits_change_working_witnesses_without_changing_existing_pins() {
        use crate::working_intent_workflow::{self, WorkingIntentViewRequest};

        let root = tempdir().unwrap();
        crate::project_init::initialize(
            root.path(),
            elements_schema::ProjectId::new("project:pin-test").unwrap(),
            false,
        )
        .unwrap();
        let mut element: V8IntentElement = serde_json::from_value(json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:subsystem",
            "revision_id": "revision:subsystem:1",
            "lifecycle": "working",
            "project_id": "project:test",
            "kind": "semantic/subsystem",
            "observed_kind": "directory",
            "repo_relative_path": "internal/apply",
            "content": {"purpose": "Apply desired state"},
            "recorded_at": "2026-09-06T00:00:00Z"
        }))
        .unwrap();
        let initial = working_intent_workflow::upsert(root.path(), element.clone(), false).unwrap();
        let selected =
            working_intent_workflow::view(root.path(), &WorkingIntentViewRequest::default())
                .unwrap()
                .view;
        let receipt = pin_intent_view(
            root.path(),
            &selected,
            provenance("agent:test", "2026-09-06T00:01:00Z"),
        )
        .unwrap();

        element.observed_kind = Some(V6Identity::new("package").unwrap());
        let collision =
            working_intent_workflow::upsert(root.path(), element.clone(), false).unwrap_err();
        assert_eq!(collision.kind, ErrorKind::Conflict);
        element.revision_id = V6Identity::new("revision:subsystem:2").unwrap();
        let updated = working_intent_workflow::upsert(root.path(), element, false).unwrap();
        assert_ne!(
            initial.snapshot.content_witness,
            updated.snapshot.content_witness
        );
        let current =
            working_intent_workflow::view(root.path(), &WorkingIntentViewRequest::default())
                .unwrap()
                .view;
        assert_ne!(current.view_witness, selected.view_witness);
        assert_eq!(current.elements[0].kind.as_str(), "semantic/subsystem");
        assert_eq!(
            current.elements[0].observed_kind.as_ref().unwrap().as_str(),
            "package"
        );

        let reproduced =
            reproduce_intent_pin(root.path(), &receipt.pin_id, &receipt.view_witness).unwrap();
        assert_eq!(
            reproduced.elements[0]
                .observed_kind
                .as_ref()
                .unwrap()
                .as_str(),
            "directory"
        );
        assert_eq!(reproduced.view_witness, selected.view_witness);
        assert!(!root.path().join(DEFAULT_INTENT_ACCEPTANCE_STORE).exists());
    }

    fn provenance(actor: &str, pinned_at: &str) -> IntentPinProvenance {
        IntentPinProvenance {
            actor: V6Identity::new(actor).unwrap(),
            pinned_at: V6Identity::new(pinned_at).unwrap(),
        }
    }

    fn acceptance_request(
        receipt: &IntentPinReceipt,
        profile: IntentReviewProfile,
        predecessor: Option<&IntentPinReceipt>,
        decided_at: &str,
    ) -> IntentAcceptanceRequest {
        IntentAcceptanceRequest {
            pin_id: receipt.pin_id.clone(),
            expected_view_witness: receipt.view_witness.clone(),
            profile,
            actor: V6Identity::new("reviewer:test").unwrap(),
            decided_at: V6Identity::new(decided_at).unwrap(),
            rationale: V6Identity::new("review exact pinned view").unwrap(),
            predecessor_pin_id: predecessor.map(|value| value.pin_id.clone()),
            current_authority_witness: predecessor.map(|value| value.view_witness.clone()),
        }
    }

    #[test]
    fn pin_reproduces_without_acceptance_and_acceptance_preserves_pin_bytes() {
        let root = tempdir().unwrap();
        let view = view();
        let receipt = pin_intent_view(
            root.path(),
            &view,
            provenance("agent:test", "2026-08-18T00:00:00Z"),
        )
        .unwrap();
        let path = root.path().join(DEFAULT_INTENT_PIN_STORE);
        let before = fs::read(&path).unwrap();
        let reproduced =
            reproduce_intent_pin(root.path(), &receipt.pin_id, &receipt.view_witness).unwrap();
        assert_eq!(reproduced.view_witness, view.view_witness);
        let accepted = accept_intent_pin(
            root.path(),
            &IntentAcceptanceRequest {
                pin_id: receipt.pin_id.clone(),
                expected_view_witness: receipt.view_witness,
                profile: IntentReviewProfile::Lightweight,
                actor: V6Identity::new("reviewer:test").unwrap(),
                decided_at: V6Identity::new("2026-08-18T00:01:00Z").unwrap(),
                rationale: V6Identity::new("accept exact pinned working view").unwrap(),
                predecessor_pin_id: None,
                current_authority_witness: None,
            },
        )
        .unwrap();
        assert_eq!(accepted.pin_id, receipt.pin_id);
        assert_eq!(fs::read(path).unwrap(), before);
        let mismatch = reproduce_intent_pin(
            root.path(),
            &receipt.pin_id,
            &ContentWitness::new(
                "sha256:bbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbbb",
            )
            .unwrap(),
        )
        .unwrap_err();
        assert_eq!(mismatch.kind, ErrorKind::Conflict);
    }

    #[test]
    fn selected_pin_reproduction_validates_every_selector_dimension() {
        let root = tempdir().unwrap();
        let receipt = pin_intent_view(
            root.path(),
            &view(),
            provenance("agent:test", "2026-08-18T00:00:00Z"),
        )
        .unwrap();
        let exact = IntentVersionSelection::Pinned {
            revision_id: receipt.pin_id.clone(),
            witness: receipt.view_witness.clone(),
            object_id: Some(receipt.object_id.clone()),
        };
        reproduce_selected_intent_pin(root.path(), &receipt.pin_id, &exact).unwrap();

        let cases = [
            (
                "revision",
                IntentVersionSelection::Pinned {
                    revision_id: V6Identity::new("intent-pin:unrelated").unwrap(),
                    witness: receipt.view_witness.clone(),
                    object_id: Some(receipt.object_id.clone()),
                },
            ),
            (
                "object",
                IntentVersionSelection::Pinned {
                    revision_id: receipt.pin_id.clone(),
                    witness: receipt.view_witness.clone(),
                    object_id: Some(V6Identity::new("intent-object:unrelated").unwrap()),
                },
            ),
            (
                "witness",
                IntentVersionSelection::Pinned {
                    revision_id: receipt.pin_id.clone(),
                    witness: ContentWitness::new(format!("sha256:{}", "b".repeat(64))).unwrap(),
                    object_id: Some(receipt.object_id.clone()),
                },
            ),
        ];
        for (dimension, selection) in cases {
            let error = reproduce_selected_intent_pin(root.path(), &receipt.pin_id, &selection)
                .unwrap_err();
            assert_eq!(error.kind, ErrorKind::Conflict, "{dimension}");
            assert!(error.message.contains(dimension), "{dimension}: {error:?}");
            assert_eq!(
                error.details["selector_dimension"],
                match dimension {
                    "revision" => "revision_id",
                    "object" => "object_id",
                    value => value,
                }
            );
        }

        let missing = reproduce_selected_intent_pin(
            root.path(),
            &V6Identity::new("intent-pin:missing").unwrap(),
            &exact,
        )
        .unwrap_err();
        assert_eq!(missing.kind, ErrorKind::NotFound);
        assert_eq!(missing.details["selector_dimension"], "pin_id");
    }

    #[test]
    fn reproduction_rejects_tampered_effective_content_and_missing_pins() {
        let root = tempdir().unwrap();
        let selected = view();
        let receipt = pin_intent_view(
            root.path(),
            &selected,
            provenance("agent:test", "2026-08-18T00:00:00Z"),
        )
        .unwrap();
        let path = root.path().join(DEFAULT_INTENT_PIN_STORE);
        let original = fs::read(&path).unwrap();
        let retained: IntentPin = serde_json::from_slice(&original).unwrap();

        let mut altered_element = retained.clone();
        altered_element.elements[0].content = json!({"origin": "tampered"});
        let mut altered_source = retained.clone();
        altered_source.sources[0].precedence += 1;
        let mut altered_assembly = retained;
        altered_assembly.assembly[0].selected_source_precedence += 1;
        for altered in [altered_element, altered_source, altered_assembly] {
            let mut bytes = serde_json::to_vec(&altered).unwrap();
            bytes.push(b'\n');
            fs::write(&path, bytes).unwrap();
            let error = reproduce_intent_pin(root.path(), &receipt.pin_id, &receipt.view_witness)
                .unwrap_err();
            assert_eq!(error.kind, ErrorKind::Conflict);
        }
        fs::write(&path, original).unwrap();

        let missing = reproduce_intent_pin(
            root.path(),
            &V6Identity::new("intent-pin:missing").unwrap(),
            &receipt.view_witness,
        )
        .unwrap_err();
        assert_eq!(missing.kind, ErrorKind::NotFound);
    }

    #[test]
    fn protected_acceptance_compares_against_the_actual_current_authority() {
        assert_eq!(
            IntentReviewProfile::default(),
            IntentReviewProfile::Lightweight
        );
        let root = tempdir().unwrap();
        let first = pin_intent_view(
            root.path(),
            &view_revision("intent-revision:pin:1", 'a'),
            provenance("agent:first", "2026-08-18T00:00:00Z"),
        )
        .unwrap();
        let second = pin_intent_view(
            root.path(),
            &view_revision("intent-revision:pin:2", 'b'),
            provenance("agent:second", "2026-08-18T00:01:00Z"),
        )
        .unwrap();
        let unrelated = pin_intent_view(
            root.path(),
            &view_revision("intent-revision:pin:unrelated", 'c'),
            provenance("agent:unrelated", "2026-08-18T00:02:00Z"),
        )
        .unwrap();
        accept_intent_pin(
            root.path(),
            &acceptance_request(
                &first,
                IntentReviewProfile::Lightweight,
                None,
                "2026-08-18T00:03:00Z",
            ),
        )
        .unwrap();
        let authority_path = root.path().join(DEFAULT_INTENT_ACCEPTANCE_STORE);
        let first_authority = fs::read(&authority_path).unwrap();

        let stale_predecessor = accept_intent_pin(
            root.path(),
            &acceptance_request(
                &second,
                IntentReviewProfile::Protected,
                Some(&unrelated),
                "2026-08-18T00:04:00Z",
            ),
        )
        .unwrap_err();
        assert_eq!(stale_predecessor.kind, ErrorKind::StaleState);
        assert_eq!(fs::read(&authority_path).unwrap(), first_authority);

        let mut stale_witness = acceptance_request(
            &second,
            IntentReviewProfile::Protected,
            Some(&first),
            "2026-08-18T00:05:00Z",
        );
        stale_witness.current_authority_witness = Some(unrelated.view_witness.clone());
        let stale_witness = accept_intent_pin(root.path(), &stale_witness).unwrap_err();
        assert_eq!(stale_witness.kind, ErrorKind::StaleState);
        assert_eq!(fs::read(&authority_path).unwrap(), first_authority);

        let second_record = accept_intent_pin(
            root.path(),
            &acceptance_request(
                &second,
                IntentReviewProfile::Protected,
                Some(&first),
                "2026-08-18T00:06:00Z",
            ),
        )
        .unwrap();
        assert_eq!(
            current_intent_acceptance(root.path()).unwrap(),
            Some(second_record)
        );
        let second_authority = fs::read(&authority_path).unwrap();

        let stale_after_advance = accept_intent_pin(
            root.path(),
            &acceptance_request(
                &unrelated,
                IntentReviewProfile::Protected,
                Some(&first),
                "2026-08-18T00:07:00Z",
            ),
        )
        .unwrap_err();
        assert_eq!(stale_after_advance.kind, ErrorKind::StaleState);
        assert_eq!(fs::read(authority_path).unwrap(), second_authority);
    }

    #[test]
    fn protected_policy_is_opt_in_and_failed_gate_writes_no_authority() {
        let protected_root = tempdir().unwrap();
        let protected_pin = pin_intent_view(
            protected_root.path(),
            &view(),
            provenance("agent:protected", "2026-08-18T00:00:00Z"),
        )
        .unwrap();
        let error = accept_intent_pin(
            protected_root.path(),
            &acceptance_request(
                &protected_pin,
                IntentReviewProfile::Protected,
                Some(&protected_pin),
                "2026-08-18T00:01:00Z",
            ),
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert!(
            !protected_root
                .path()
                .join(DEFAULT_INTENT_ACCEPTANCE_STORE)
                .exists()
        );

        let lightweight_root = tempdir().unwrap();
        let lightweight_pin = pin_intent_view(
            lightweight_root.path(),
            &view(),
            provenance("agent:lightweight", "2026-08-18T00:00:00Z"),
        )
        .unwrap();
        accept_intent_pin(
            lightweight_root.path(),
            &acceptance_request(
                &lightweight_pin,
                IntentReviewProfile::default(),
                None,
                "2026-08-18T00:01:00Z",
            ),
        )
        .unwrap();
        assert!(
            current_intent_acceptance(lightweight_root.path())
                .unwrap()
                .is_some()
        );
    }
}
