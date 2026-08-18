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
    ContentWitness, IntentScope, IntentViewConflict, IntentViewSource, V6Identity,
    V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::{ErrorKind, MachineError};

pub const DEFAULT_INTENT_PIN_STORE: &str = ".elements/elements.intent-pins.jsonl";
pub const DEFAULT_INTENT_ACCEPTANCE_STORE: &str = ".elements/elements.intent-acceptance.jsonl";
pub const INTENT_PIN_SCHEMA_VERSION: &str = "elements.intent-pin/1.0";
pub const INTENT_ACCEPTANCE_SCHEMA_VERSION: &str = "elements.intent-acceptance/1.0";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum IntentReviewProfile {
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
            Self::Invalid(message) => f.write_str(message),
        }
    }
}

impl std::error::Error for IntentPinError {}

impl From<IntentPinError> for MachineError {
    fn from(error: IntentPinError) -> Self {
        let kind = match error {
            IntentPinError::Missing { .. } => ErrorKind::NotFound,
            IntentPinError::WitnessMismatch { .. } => ErrorKind::Conflict,
            IntentPinError::Invalid(_) => ErrorKind::InvalidInput,
        };
        MachineError::new(kind, error.to_string(), true)
    }
}

impl IntentPin {
    #[must_use]
    pub fn from_view(view: &EffectiveIntentView, provenance: IntentPinProvenance) -> Self {
        let object_id = identity(
            "intent-object",
            &(view.view_witness.as_str(), &view.elements),
        );
        let pin_id = identity(
            "intent-pin",
            &(object_id.as_str(), view.view_witness.as_str()),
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
        if view.view_witness != self.view_witness.as_str() {
            return Err(invalid("intent pin has an invalid view witness"));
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
    let pin = IntentPin::from_view(view, provenance);
    let path = repository_root.join(DEFAULT_INTENT_PIN_STORE);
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

/// Attach governance evidence to an exact pin. The pin bytes are never edited.
pub fn accept_intent_pin(
    repository_root: &Path,
    request: &IntentAcceptanceRequest,
) -> Result<IntentAcceptanceRecord, MachineError> {
    let pin = read_pins(&repository_root.join(DEFAULT_INTENT_PIN_STORE))?
        .into_iter()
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
    if request.profile == IntentReviewProfile::Protected
        && (request.predecessor_pin_id.is_none() || request.current_authority_witness.is_none())
    {
        return Err(invalid(
            "protected intent acceptance requires predecessor and current-authority witnesses",
        ));
    }
    if request.profile == IntentReviewProfile::Protected {
        let predecessor_id = request
            .predecessor_pin_id
            .as_ref()
            .expect("protected predecessor was checked above");
        let predecessor = read_pins(&repository_root.join(DEFAULT_INTENT_PIN_STORE))?
            .into_iter()
            .find(|value| value.pin_id == *predecessor_id)
            .ok_or_else(|| IntentPinError::Missing {
                pin_id: predecessor_id.to_string(),
            })?;
        if request.current_authority_witness.as_ref() != Some(&predecessor.view_witness) {
            return Err(invalid(
                "protected intent acceptance current-authority witness does not match the predecessor pin",
            ));
        }
    }
    let record = IntentAcceptanceRecord {
        schema_version: INTENT_ACCEPTANCE_SCHEMA_VERSION.into(),
        record_type: "intent_acceptance".into(),
        pin_id: pin.pin_id,
        view_witness: pin.view_witness,
        profile: request.profile,
        actor: request.actor.clone(),
        decided_at: request.decided_at.clone(),
        rationale: request.rationale.clone(),
        predecessor_pin_id: request.predecessor_pin_id.clone(),
        current_authority_witness: request.current_authority_witness.clone(),
    };
    let path = repository_root.join(DEFAULT_INTENT_ACCEPTANCE_STORE);
    let existing = read_acceptances(&path)?;
    if let Some(previous) = existing.iter().find(|value| value.pin_id == record.pin_id) {
        if previous == &record {
            return Ok(record);
        }
        return Err(invalid(
            "intent pin already has a different acceptance decision",
        ));
    }
    append_jsonl(&path, &record)?;
    Ok(record)
}

fn read_pins(path: &Path) -> Result<Vec<IntentPin>, MachineError> {
    read_jsonl(path, "intent pin")
}

fn read_acceptances(path: &Path) -> Result<Vec<IntentAcceptanceRecord>, MachineError> {
    read_jsonl(path, "intent acceptance")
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

#[cfg(test)]
mod tests {
    use super::*;
    use elements_core::intent_view::{IntentViewRequest, compose_intent_view};
    use elements_schema::IntentViewSourceKind;
    use serde_json::json;
    use tempfile::tempdir;

    fn view() -> EffectiveIntentView {
        let element = serde_json::from_value(json!({
            "schema_version": "elements.intent-element/8.0",
            "record_type": "intent_element",
            "intent_element_id": "intent:pin",
            "revision_id": "intent-revision:pin:1",
            "content_witness": "sha256:aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa",
            "lifecycle": "working",
            "project_id": "project:test",
            "kind": "file",
            "name": "pin",
            "content": {"origin": "authored"},
            "recorded_at": "2026-08-18T00:00:00Z"
        }))
        .unwrap();
        compose_intent_view(
            &[IntentViewSource {
                source_id: V6Identity::new("working:pin").unwrap(),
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

    #[test]
    fn pin_reproduces_without_acceptance_and_acceptance_preserves_pin_bytes() {
        let root = tempdir().unwrap();
        let view = view();
        let receipt = pin_intent_view(
            root.path(),
            &view,
            IntentPinProvenance {
                actor: V6Identity::new("agent:test").unwrap(),
                pinned_at: V6Identity::new("2026-08-18T00:00:00Z").unwrap(),
            },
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
}
