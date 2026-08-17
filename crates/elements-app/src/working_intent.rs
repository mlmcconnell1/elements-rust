//! First-class working-intent workspace and edit service.
//!
//! The workspace is operational input.  It is separate from the immutable
//! v6 authority and can be composed immediately by read-only operations.

use std::{
    collections::BTreeMap,
    fs, io,
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use elements_core::intent_view::{
    EffectiveIntentView, IntentViewError, IntentViewRequest, IntentViewStructure,
    compose_intent_view,
};
use elements_schema::{
    IntentViewSource, IntentViewSourceKind, MAX_V8_ELEMENTS, V6Identity,
    V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement, validate_v8_intent_element,
};
use serde::Serialize;

use crate::{ErrorKind, MachineError};

pub const DEFAULT_WORKING_INTENT_STORE: &str = ".elements/elements.working-intent.jsonl";
pub const WORKING_INTENT_STORE_SCHEMA_VERSION: &str = "elements.working-intent-store/1.0";

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkingIntentSnapshot {
    pub schema_version: &'static str,
    pub source_id: String,
    pub element_count: usize,
    pub content_witness: String,
}

/// Application-owned read projection for visualization and sessions.  The
/// structure is derived from the selected view and never written as intent.
#[derive(Clone, Debug, Serialize)]
pub struct WorkingIntentViewProjection {
    pub schema_version: &'static str,
    pub view_witness: String,
    pub elements: Vec<V8IntentElement>,
    pub structure: IntentViewStructure,
}

#[must_use]
pub fn project_working_intent_view(
    view: &EffectiveIntentView,
    observed_root_ids: &[V6Identity],
) -> WorkingIntentViewProjection {
    WorkingIntentViewProjection {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION,
        view_witness: view.view_witness.clone(),
        elements: view.elements.clone(),
        structure: view.containment_structure(observed_root_ids),
    }
}

#[derive(Clone, Debug)]
pub struct WorkingIntentWorkspace {
    path: PathBuf,
    source_id: elements_schema::V6Identity,
    elements: BTreeMap<String, V8IntentElement>,
}

impl WorkingIntentWorkspace {
    /// Load an existing workspace, or return an empty in-memory workspace.
    /// Loading never creates `.elements` or any working artifact.
    ///
    /// # Errors
    /// Returns an error for unreadable, malformed, duplicated, or over-bound
    /// working records.
    pub fn load(repository_root: &Path) -> Result<Self, MachineError> {
        let source_id = elements_schema::V6Identity::new("working-intent:local")
            .map_err(|error| internal(error.to_string()))?;
        let path = repository_root.join(DEFAULT_WORKING_INTENT_STORE);
        let mut workspace = Self {
            path,
            source_id,
            elements: BTreeMap::new(),
        };
        let bytes = match fs::read(&workspace.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(workspace),
            Err(error) => return Err(io_error("read working intent", &workspace.path, error)),
        };
        for (line_number, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            let element: V8IntentElement = serde_json::from_slice(line).map_err(|error| {
                invalid(format!(
                    "{} line {}: {error}",
                    workspace.path.display(),
                    line_number + 1
                ))
            })?;
            validate_element(&element)?;
            if workspace.elements.len() >= MAX_V8_ELEMENTS {
                return Err(invalid(format!(
                    "working intent exceeds {MAX_V8_ELEMENTS} elements"
                )));
            }
            if workspace
                .elements
                .insert(element.intent_element_id.to_string(), element)
                .is_some()
            {
                return Err(invalid(format!(
                    "{} contains duplicate intent identity",
                    workspace.path.display()
                )));
            }
        }
        Ok(workspace)
    }

    /// Construct a disposable workspace without reading or writing a store.
    ///
    /// # Errors
    /// Returns an error if an element is malformed, duplicated, or over-bound.
    pub fn in_memory(
        repository_root: &Path,
        elements: impl IntoIterator<Item = V8IntentElement>,
    ) -> Result<Self, MachineError> {
        let source_id = elements_schema::V6Identity::new("working-intent:local")
            .map_err(|error| internal(error.to_string()))?;
        let mut workspace = Self {
            path: repository_root.join(DEFAULT_WORKING_INTENT_STORE),
            source_id,
            elements: BTreeMap::new(),
        };
        for element in elements {
            workspace.insert_checked(element)?;
        }
        Ok(workspace)
    }

    #[must_use]
    pub fn path(&self) -> &Path {
        &self.path
    }

    #[must_use]
    pub fn elements(&self) -> Vec<V8IntentElement> {
        self.elements.values().cloned().collect()
    }

    #[must_use]
    pub fn source(&self) -> IntentViewSource {
        IntentViewSource {
            source_id: self.source_id.clone(),
            kind: IntentViewSourceKind::Working,
            precedence: 100,
            version: None,
            lifecycle: None,
            elements: self.elements(),
            scope: elements_schema::IntentScope::default(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> WorkingIntentSnapshot {
        let bytes = serde_json::to_vec(&self.elements()).unwrap_or_default();
        WorkingIntentSnapshot {
            schema_version: WORKING_INTENT_STORE_SCHEMA_VERSION,
            source_id: self.source_id.to_string(),
            element_count: self.elements.len(),
            content_witness: digest(&bytes),
        }
    }

    /// Replace or add one working element and atomically publish the snapshot.
    ///
    /// # Errors
    /// Returns an error when validation or atomic publication fails.
    pub fn upsert(
        &mut self,
        element: V8IntentElement,
    ) -> Result<WorkingIntentSnapshot, MachineError> {
        self.insert_checked(element)?;
        self.persist()?;
        Ok(self.snapshot())
    }

    /// Tombstones are ordinary working records and retain the replaced history
    /// in any base source selected by the compositor.
    ///
    /// # Errors
    /// Returns an error when the tombstone is malformed or publication fails.
    pub fn tombstone(
        &mut self,
        element: V8IntentElement,
    ) -> Result<WorkingIntentSnapshot, MachineError> {
        if !element.tombstone || !element.content.is_null() {
            return Err(invalid(
                "working tombstones require tombstone=true and null content",
            ));
        }
        self.upsert(element)
    }

    /// Explicitly replace the mutable workspace with a validated snapshot.
    ///
    /// # Errors
    /// Returns an error for malformed, duplicate, or over-bound elements, or
    /// when atomic publication fails.
    pub fn replace_all(
        &mut self,
        elements: Vec<V8IntentElement>,
    ) -> Result<WorkingIntentSnapshot, MachineError> {
        if elements.len() > MAX_V8_ELEMENTS {
            return Err(invalid(format!(
                "working intent exceeds {MAX_V8_ELEMENTS} elements"
            )));
        }
        let mut next = BTreeMap::new();
        for element in elements {
            validate_element(&element)?;
            if next
                .insert(element.intent_element_id.to_string(), element)
                .is_some()
            {
                return Err(invalid("working intent contains duplicate identities"));
            }
        }
        self.elements = next;
        self.persist()?;
        Ok(self.snapshot())
    }

    /// Compose a read-only effective view using this workspace as the last
    /// overlay.  No storage is touched.
    ///
    /// # Errors
    /// Returns an error for invalid sources, conflicts, or unavailable pins.
    pub fn view(
        &self,
        mut bases: Vec<IntentViewSource>,
        request: &IntentViewRequest,
    ) -> Result<EffectiveIntentView, MachineError> {
        bases.push(self.source());
        compose_intent_view(&bases, request).map_err(map_view_error)
    }

    fn insert_checked(&mut self, element: V8IntentElement) -> Result<(), MachineError> {
        validate_element(&element)?;
        if self.elements.len() >= MAX_V8_ELEMENTS
            && !self
                .elements
                .contains_key(element.intent_element_id.as_str())
        {
            return Err(invalid(format!(
                "working intent exceeds {MAX_V8_ELEMENTS} elements"
            )));
        }
        self.elements
            .insert(element.intent_element_id.to_string(), element);
        Ok(())
    }

    fn persist(&self) -> Result<(), MachineError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error("create working intent directory", parent, error))?;
        }
        let mut bytes = Vec::new();
        for element in self.elements.values() {
            serde_json::to_writer(&mut bytes, element)
                .map_err(|error| invalid(format!("encode working intent: {error}")))?;
            bytes.push(b'\n');
        }
        atomic_replace(&self.path, &bytes)
    }
}

fn validate_element(element: &V8IntentElement) -> Result<(), MachineError> {
    let report = validate_v8_intent_element(element);
    report
        .issues
        .first()
        .map_or(Ok(()), |issue| Err(invalid(issue.to_string())))
}

#[allow(clippy::needless_pass_by_value)]
fn map_view_error(error: IntentViewError) -> MachineError {
    invalid(error.to_string())
}

fn digest(bytes: &[u8]) -> String {
    use sha2::{Digest, Sha256};
    let mut hasher = Sha256::new();
    hasher.update(b"elements.working-intent/1\0");
    hasher.update(bytes);
    format!("sha256:{:x}", hasher.finalize())
}

fn atomic_replace(path: &Path, bytes: &[u8]) -> Result<(), MachineError> {
    let parent = path
        .parent()
        .ok_or_else(|| invalid("working intent path has no parent"))?;
    let stamp = SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .map_err(|error| internal(error.to_string()))?
        .as_nanos();
    let temporary = parent.join(format!(
        ".working-intent.{}.{}.tmp",
        std::process::id(),
        stamp
    ));
    let result = (|| {
        let mut file = fs::File::create(&temporary)
            .map_err(|error| io_error("create working intent staging file", &temporary, error))?;
        std::io::Write::write_all(&mut file, bytes)
            .map_err(|error| io_error("write working intent staging file", &temporary, error))?;
        file.sync_all()
            .map_err(|error| io_error("sync working intent staging file", &temporary, error))?;
        fs::rename(&temporary, path)
            .map_err(|error| io_error("publish working intent", path, error))?;
        fs::File::open(parent)
            .and_then(|directory| directory.sync_all())
            .map_err(|error| io_error("sync working intent directory", parent, error))
    })();
    if result.is_err() {
        let _ = fs::remove_file(&temporary);
    }
    result
}

#[allow(clippy::needless_pass_by_value)]
fn io_error(operation: &str, path: &Path, error: io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}
fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message.into(), true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use elements_schema::{ContentWitness, IntentScope, WorkingIntentLifecycle};
    use serde_json::json;

    fn id(value: &str) -> elements_schema::V6Identity {
        elements_schema::V6Identity::new(value).unwrap()
    }
    fn element(revision: &str, path: &str) -> V8IntentElement {
        V8IntentElement {
            schema_version: elements_schema::V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: id("intent:service"),
            revision_id: id(revision),
            content_witness: Some(
                ContentWitness::new(format!("sha256:{}", "a".repeat(64))).unwrap(),
            ),
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: id("file"),
            name: Some("service".into()),
            repo_relative_path: Some(id(path)),
            language: Some(id("python")),
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: json!({"path":path}),
            recorded_at: "now".into(),
            extensions: BTreeMap::new(),
        }
    }

    #[test]
    fn new_workspace_loads_without_accepted_authority() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkingIntentWorkspace::load(root.path()).unwrap();
        assert!(workspace.elements().is_empty());
        assert!(!workspace.path().exists());
    }

    #[test]
    fn upsert_replaces_and_survives_reload() {
        let root = tempfile::tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::load(root.path()).unwrap();
        workspace
            .upsert(element("revision:1", "src/old.py"))
            .unwrap();
        workspace
            .upsert(element("revision:2", "src/new.py"))
            .unwrap();
        let reloaded = WorkingIntentWorkspace::load(root.path()).unwrap();
        assert_eq!(
            reloaded.elements()[0]
                .repo_relative_path
                .as_ref()
                .unwrap()
                .as_str(),
            "src/new.py"
        );
    }

    #[test]
    fn read_view_does_not_create_store() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkingIntentWorkspace::in_memory(
            root.path(),
            [element("revision:1", "src/service.py")],
        )
        .unwrap();
        let _ = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        assert!(!workspace.path().exists());
    }

    #[test]
    fn projection_exposes_virtual_structure_without_authored_root() {
        let root = tempfile::tempdir().unwrap();
        let workspace = WorkingIntentWorkspace::in_memory(
            root.path(),
            [element("revision:1", "src/service.py")],
        )
        .unwrap();
        let view = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        let projection = project_working_intent_view(&view, &[]);
        assert_eq!(
            projection.structure.roots[0].origin,
            elements_schema::RootOrigin::Virtual
        );
        assert_eq!(
            projection.structure.evidence[0].source,
            elements_core::intent_view::ContainmentEvidenceSource::Virtual
        );
        assert!(!workspace.path().exists());
    }
}
