//! First-class working-intent workspace and edit service.
//!
//! The workspace is operational input.  It is separate from the immutable
//! v6 authority and can be composed immediately by read-only operations.

use std::{
    collections::{BTreeMap, BTreeSet},
    fs,
    io::{self, Read},
    path::{Path, PathBuf},
    time::{SystemTime, UNIX_EPOCH},
};

use elements_core::intent_view::{
    ContainmentEvidenceSource, EffectiveIntentView, IntentStructureFindingKind, IntentViewError,
    IntentViewRequest, IntentViewStructure, RootBindingInput, compose_intent_view,
};
use elements_schema::{
    IntentViewSource, IntentViewSourceKind, MAX_V8_ELEMENTS, RootOrigin,
    V8_INTENT_ELEMENT_SCHEMA_VERSION, V8_INTENT_VIEW_SCHEMA_VERSION, V8IntentElement,
    validate_v8_intent_element,
};
use serde::Serialize;

use crate::{ErrorKind, MachineError};

pub const DEFAULT_WORKING_INTENT_STORE: &str = ".elements/elements.working-intent.jsonl";
pub const WORKING_INTENT_STORE_SCHEMA_VERSION: &str = "elements.working-intent-store/1.0";
/// Maximum encoded size of one working-intent JSONL record.
pub const MAX_WORKING_INTENT_ELEMENT_BYTES: usize = 256 * 1024;
/// Maximum encoded size of the complete working-intent workspace.
pub const MAX_WORKING_INTENT_STORE_BYTES: usize = 64 * 1024 * 1024;
/// Working state is always the final application-owned overlay.
pub const WORKING_INTENT_PRECEDENCE: u32 = u32::MAX;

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
    /// Flat, bounded hierarchy rows used by visualization and session
    /// adapters. Parent and child IDs retain stable identity without recursive
    /// output or fabricated edges through cycles and ambiguous fragments.
    pub hierarchy: Vec<WorkingIntentHierarchyItem>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct WorkingIntentHierarchyItem {
    pub id: String,
    pub element_id: Option<String>,
    pub name: String,
    pub kind: String,
    pub raw_path: Option<String>,
    pub normalized_path: Option<String>,
    pub parent_id: Option<String>,
    pub containment_source: ContainmentEvidenceSource,
    pub root_origin: Option<RootOrigin>,
    pub child_ids: Vec<String>,
    pub structural_findings: Vec<IntentStructureFindingKind>,
}

#[must_use]
pub fn project_working_intent_view(
    view: &EffectiveIntentView,
    root_bindings: &RootBindingInput,
) -> WorkingIntentViewProjection {
    let structure = view.containment_structure_with_bindings(root_bindings);
    let hierarchy = project_hierarchy(view, &structure);
    WorkingIntentViewProjection {
        schema_version: V8_INTENT_VIEW_SCHEMA_VERSION,
        view_witness: view.view_witness.clone(),
        elements: view.elements.clone(),
        structure,
        hierarchy,
    }
}

fn project_hierarchy(
    view: &EffectiveIntentView,
    structure: &IntentViewStructure,
) -> Vec<WorkingIntentHierarchyItem> {
    let root_origins = structure
        .roots
        .iter()
        .map(|root| (root.root_id.as_str(), root.origin))
        .collect::<BTreeMap<_, _>>();
    let cycle_ids = projected_cycle_ids(structure);
    let findings_by_id = structure.findings.iter().fold(
        BTreeMap::<String, Vec<IntentStructureFindingKind>>::new(),
        |mut by_id, finding| {
            for id in &finding.element_ids {
                let kinds = by_id.entry(id.clone()).or_default();
                if !kinds.contains(&finding.kind) {
                    kinds.push(finding.kind);
                }
            }
            by_id
        },
    );
    let evidence_by_id = structure
        .evidence
        .iter()
        .map(|evidence| (evidence.child_id.as_str(), evidence))
        .collect::<BTreeMap<_, _>>();
    let mut parent_by_id = BTreeMap::<String, Option<String>>::new();
    for evidence in &structure.evidence {
        let parent = (!cycle_ids.contains(&evidence.child_id))
            .then(|| evidence.normalized_parent_id.clone())
            .flatten();
        parent_by_id.insert(evidence.child_id.clone(), parent);
    }
    for root in &structure.roots {
        parent_by_id.entry(root.root_id.clone()).or_insert(None);
    }
    let mut children_by_id = BTreeMap::<String, Vec<String>>::new();
    for (child, parent) in &parent_by_id {
        if let Some(parent) = parent {
            children_by_id
                .entry(parent.clone())
                .or_default()
                .push(child.clone());
        }
    }
    let elements_by_id = view
        .elements
        .iter()
        .map(|element| (element.intent_element_id.as_str(), element))
        .collect::<BTreeMap<_, _>>();
    let mut rows = parent_by_id
        .iter()
        .map(|(id, parent_id)| {
            let element = elements_by_id.get(id.as_str()).copied();
            let evidence = evidence_by_id.get(id.as_str()).copied();
            let root_origin = root_origins.get(id.as_str()).copied();
            WorkingIntentHierarchyItem {
                id: id.clone(),
                element_id: element.map(|value| value.intent_element_id.to_string()),
                name: element
                    .and_then(|value| value.name.clone())
                    .unwrap_or_else(|| {
                        if root_origin == Some(RootOrigin::Virtual) {
                            "Working intent".into()
                        } else {
                            id.clone()
                        }
                    }),
                kind: element.map_or_else(|| "virtual_root".into(), |value| value.kind.to_string()),
                raw_path: evidence.and_then(|value| value.raw_path.clone()),
                normalized_path: evidence.and_then(|value| value.normalized_path.clone()),
                parent_id: parent_id.clone(),
                containment_source: evidence.map_or(
                    if root_origin == Some(RootOrigin::Virtual) {
                        ContainmentEvidenceSource::Virtual
                    } else {
                        ContainmentEvidenceSource::Authored
                    },
                    |value| value.source,
                ),
                root_origin,
                child_ids: children_by_id.remove(id).unwrap_or_default(),
                structural_findings: findings_by_id.get(id).cloned().unwrap_or_default(),
            }
        })
        .collect::<Vec<_>>();
    rows.sort_by(|left, right| {
        left.parent_id
            .is_some()
            .cmp(&right.parent_id.is_some())
            .then(left.id.cmp(&right.id))
    });
    rows
}

fn projected_cycle_ids(structure: &IntentViewStructure) -> BTreeSet<String> {
    let parents = structure
        .evidence
        .iter()
        .filter_map(|evidence| {
            evidence
                .normalized_parent_id
                .as_ref()
                .map(|parent| (evidence.child_id.as_str(), parent.as_str()))
        })
        .collect::<BTreeMap<_, _>>();
    let ids = structure
        .evidence
        .iter()
        .map(|evidence| evidence.child_id.as_str())
        .collect::<BTreeSet<_>>();
    let mut complete = BTreeSet::<String>::new();
    let mut cycles = BTreeSet::<String>::new();
    for start in &ids {
        if complete.contains(*start) {
            continue;
        }
        let mut path = Vec::<String>::new();
        let mut positions = BTreeMap::<String, usize>::new();
        let mut current = *start;
        while ids.contains(current) && !complete.contains(current) {
            if let Some(index) = positions.get(current).copied() {
                cycles.extend(path[index..].iter().cloned());
                break;
            }
            positions.insert(current.to_owned(), path.len());
            path.push(current.to_owned());
            let Some(parent) = parents.get(current) else {
                break;
            };
            current = parent;
        }
        complete.extend(path);
    }
    cycles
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
        let bytes = match read_bounded(&workspace.path) {
            Ok(bytes) => bytes,
            Err(error) if error.kind() == io::ErrorKind::NotFound => return Ok(workspace),
            Err(error) if error.kind() == io::ErrorKind::InvalidData => {
                return Err(invalid(error.to_string()));
            }
            Err(error) => return Err(io_error("read working intent", &workspace.path, error)),
        };
        let mut record_index = 0_usize;
        for (line_number, line) in bytes.split(|byte| *byte == b'\n').enumerate() {
            if line.iter().all(u8::is_ascii_whitespace) {
                continue;
            }
            record_index += 1;
            validate_encoded_element_size(line.len())?;
            if let Ok(value) = serde_json::from_slice::<serde_json::Value>(line)
                && let Some(encountered_schema) = value
                    .get("schema_version")
                    .and_then(serde_json::Value::as_str)
                && encountered_schema != V8_INTENT_ELEMENT_SCHEMA_VERSION
            {
                return Err(crate::incompatible_authority(
                    &workspace.path,
                    record_index,
                    encountered_schema,
                    "native Specification 8 working-intent authority",
                ));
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
        encode_elements(&workspace.elements)?;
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
            precedence: WORKING_INTENT_PRECEDENCE,
            version: None,
            lifecycle: None,
            elements: self.elements(),
            scope: elements_schema::IntentScope::default(),
        }
    }

    #[must_use]
    pub fn snapshot(&self) -> WorkingIntentSnapshot {
        let bytes = encode_elements(&self.elements).unwrap_or_default();
        self.snapshot_from_bytes(&bytes)
    }

    fn snapshot_from_bytes(&self, bytes: &[u8]) -> WorkingIntentSnapshot {
        WorkingIntentSnapshot {
            schema_version: WORKING_INTENT_STORE_SCHEMA_VERSION,
            source_id: self.source_id.to_string(),
            element_count: self.elements.len(),
            content_witness: digest(bytes),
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
        let mut next = self.elements.clone();
        insert_checked(&mut next, element)?;
        let bytes = encode_elements(&next)?;
        self.persist(&bytes)?;
        self.elements = next;
        Ok(self.snapshot_from_bytes(&bytes))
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
        let bytes = encode_elements(&next)?;
        self.persist(&bytes)?;
        self.elements = next;
        Ok(self.snapshot_from_bytes(&bytes))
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
        insert_checked(&mut self.elements, element)
    }

    fn persist(&self, bytes: &[u8]) -> Result<(), MachineError> {
        if let Some(parent) = self.path.parent() {
            fs::create_dir_all(parent)
                .map_err(|error| io_error("create working intent directory", parent, error))?;
        }
        atomic_replace(&self.path, bytes)
    }
}

fn insert_checked(
    elements: &mut BTreeMap<String, V8IntentElement>,
    element: V8IntentElement,
) -> Result<(), MachineError> {
    validate_element(&element)?;
    if elements.len() >= MAX_V8_ELEMENTS
        && !elements.contains_key(element.intent_element_id.as_str())
    {
        return Err(invalid(format!(
            "working intent exceeds {MAX_V8_ELEMENTS} elements"
        )));
    }
    elements.insert(element.intent_element_id.to_string(), element);
    Ok(())
}

fn encode_elements(elements: &BTreeMap<String, V8IntentElement>) -> Result<Vec<u8>, MachineError> {
    let mut bytes = Vec::new();
    for element in elements.values() {
        let encoded = serde_json::to_vec(element)
            .map_err(|error| invalid(format!("encode working intent: {error}")))?;
        validate_encoded_element_size(encoded.len())?;
        let next_len = bytes
            .len()
            .checked_add(encoded.len())
            .and_then(|length| length.checked_add(1))
            .ok_or_else(|| invalid("working intent encoded size overflow"))?;
        if next_len > MAX_WORKING_INTENT_STORE_BYTES {
            return Err(invalid(format!(
                "working intent exceeds {MAX_WORKING_INTENT_STORE_BYTES} encoded bytes"
            )));
        }
        bytes.extend_from_slice(&encoded);
        bytes.push(b'\n');
    }
    Ok(bytes)
}

fn validate_encoded_element_size(encoded_len: usize) -> Result<(), MachineError> {
    if encoded_len > MAX_WORKING_INTENT_ELEMENT_BYTES {
        Err(invalid(format!(
            "working intent element exceeds {MAX_WORKING_INTENT_ELEMENT_BYTES} encoded bytes"
        )))
    } else {
        Ok(())
    }
}

fn read_bounded(path: &Path) -> io::Result<Vec<u8>> {
    let file = fs::File::open(path)?;
    if file.metadata()?.len() > MAX_WORKING_INTENT_STORE_BYTES as u64 {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("working intent exceeds {MAX_WORKING_INTENT_STORE_BYTES} encoded bytes"),
        ));
    }
    let mut bytes = Vec::new();
    file.take((MAX_WORKING_INTENT_STORE_BYTES + 1) as u64)
        .read_to_end(&mut bytes)?;
    if bytes.len() > MAX_WORKING_INTENT_STORE_BYTES {
        return Err(io::Error::new(
            io::ErrorKind::InvalidData,
            format!("working intent exceeds {MAX_WORKING_INTENT_STORE_BYTES} encoded bytes"),
        ));
    }
    Ok(bytes)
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
        #[cfg(test)]
        fail_before_publish()?;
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

#[cfg(test)]
thread_local! {
    static FAIL_BEFORE_PUBLISH: std::cell::Cell<bool> = const { std::cell::Cell::new(false) };
}

#[cfg(test)]
fn fail_before_publish() -> Result<(), MachineError> {
    FAIL_BEFORE_PUBLISH.with(|fail| {
        if fail.replace(false) {
            Err(io_error(
                "publish working intent",
                Path::new("injected-failure"),
                io::Error::other("injected pre-publish failure"),
            ))
        } else {
            Ok(())
        }
    })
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
    use elements_schema::{
        ContentWitness, IntentScope, IntentViewSourceKind, WorkingIntentLifecycle,
    };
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
            observed_kind: None,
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

    fn source(
        source_id: &str,
        precedence: u32,
        lifecycle: WorkingIntentLifecycle,
        mut value: V8IntentElement,
    ) -> IntentViewSource {
        value.lifecycle = lifecycle;
        IntentViewSource {
            source_id: id(source_id),
            kind: IntentViewSourceKind::Accepted,
            precedence,
            version: None,
            lifecycle: Some(lifecycle),
            elements: vec![value],
            scope: IntentScope::default(),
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
    fn failed_publication_preserves_memory_and_persisted_snapshot() {
        let root = tempfile::tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::load(root.path()).unwrap();
        workspace
            .upsert(element("revision:1", "src/original.py"))
            .unwrap();
        let before_snapshot = workspace.snapshot();
        let before_bytes = fs::read(workspace.path()).unwrap();

        FAIL_BEFORE_PUBLISH.with(|fail| fail.set(true));
        let error = workspace
            .upsert(element("revision:2", "src/replacement.py"))
            .unwrap_err();
        assert!(error.message.contains("injected pre-publish failure"));
        assert_eq!(workspace.snapshot(), before_snapshot);
        assert_eq!(fs::read(workspace.path()).unwrap(), before_bytes);
        assert_eq!(
            WorkingIntentWorkspace::load(root.path())
                .unwrap()
                .snapshot(),
            before_snapshot
        );

        FAIL_BEFORE_PUBLISH.with(|fail| fail.set(true));
        assert!(
            workspace
                .replace_all(vec![element("revision:3", "src/all.py")])
                .is_err()
        );
        assert_eq!(workspace.snapshot(), before_snapshot);
        assert_eq!(fs::read(workspace.path()).unwrap(), before_bytes);
        assert!(
            fs::read_dir(root.path().join(".elements"))
                .unwrap()
                .all(|entry| !entry
                    .unwrap()
                    .file_name()
                    .to_string_lossy()
                    .starts_with(".working-intent."))
        );
    }

    #[test]
    fn replacement_rejects_duplicate_malformed_and_oversized_records_without_writes() {
        let root = tempfile::tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::load(root.path()).unwrap();
        let first = element("revision:1", "src/one.py");
        let duplicate = element("revision:2", "src/two.py");
        assert!(
            workspace
                .replace_all(vec![first.clone(), duplicate])
                .unwrap_err()
                .message
                .contains("duplicate")
        );

        let mut malformed_scope = first.clone();
        malformed_scope.scope.path_patterns = vec![id("../src/*")];
        assert!(
            workspace
                .replace_all(vec![malformed_scope])
                .unwrap_err()
                .message
                .contains("invalid_scope")
        );

        let mut oversized = first;
        for index in 0..20 {
            oversized
                .extensions
                .insert(format!("extension-{index}"), json!("x".repeat(15 * 1024)));
        }
        assert!(
            workspace
                .replace_all(vec![oversized])
                .unwrap_err()
                .message
                .contains("encoded bytes")
        );
        assert!(workspace.elements().is_empty());
        assert!(!workspace.path().exists());
    }

    #[test]
    fn load_rejects_malformed_identity_and_bounded_store_before_decoding() {
        let root = tempfile::tempdir().unwrap();
        let path = root.path().join(DEFAULT_WORKING_INTENT_STORE);
        fs::create_dir_all(path.parent().unwrap()).unwrap();
        let mut malformed = serde_json::to_value(element("revision:1", "src/one.py")).unwrap();
        malformed["intent_element_id"] = json!("");
        fs::write(
            &path,
            format!("{}\n", serde_json::to_string(&malformed).unwrap()),
        )
        .unwrap();
        assert!(
            WorkingIntentWorkspace::load(root.path())
                .unwrap_err()
                .message
                .contains("identity must not be blank")
        );

        fs::File::create(&path)
            .unwrap()
            .set_len((MAX_WORKING_INTENT_STORE_BYTES + 1) as u64)
            .unwrap();
        assert!(
            WorkingIntentWorkspace::load(root.path())
                .unwrap_err()
                .message
                .contains("encoded bytes")
        );
    }

    #[test]
    fn working_overlay_and_tombstone_win_over_any_lower_precedence_base() {
        let root = tempfile::tempdir().unwrap();
        let mut workspace = WorkingIntentWorkspace::in_memory(
            root.path(),
            [element("revision:working", "src/working.py")],
        )
        .unwrap();
        let accepted = source(
            "accepted:base",
            u32::MAX - 1,
            WorkingIntentLifecycle::Accepted,
            element("revision:accepted", "src/accepted.py"),
        );
        let view = workspace
            .view(vec![accepted.clone()], &IntentViewRequest::default())
            .unwrap();
        assert_eq!(
            view.element("intent:service")
                .unwrap()
                .repo_relative_path
                .as_ref()
                .unwrap()
                .as_str(),
            "src/working.py"
        );
        assert_eq!(
            view.assembly[0].selected_source_precedence,
            WORKING_INTENT_PRECEDENCE
        );
        assert_eq!(view.assembly[0].replaced_source_ids, ["accepted:base"]);

        let mut tombstone = element("revision:tombstone", "src/working.py");
        tombstone.tombstone = true;
        tombstone.content = serde_json::Value::Null;
        workspace.tombstone(tombstone).unwrap();
        let view = workspace
            .view(vec![accepted], &IntentViewRequest::default())
            .unwrap();
        assert!(view.elements.is_empty());
        assert!(view.assembly[0].tombstoned);

        let colliding = source(
            "accepted:collision",
            WORKING_INTENT_PRECEDENCE,
            WorkingIntentLifecycle::Accepted,
            element("revision:collision", "src/collision.py"),
        );
        assert!(
            workspace
                .view(vec![colliding], &IntentViewRequest::default())
                .unwrap()
                .conflicts
                .iter()
                .any(|conflict| conflict.identity.as_str() == "intent:service")
        );
    }

    #[test]
    fn working_edits_and_reads_leave_accepted_stores_byte_exact() {
        let root = tempfile::tempdir().unwrap();
        let v6 = root.path().join(".elements/elements.v6.jsonl");
        let v7 = root
            .path()
            .join(crate::planned_correspondence_gate::DEFAULT_PLANNED_CORRESPONDENCE_STORE);
        fs::create_dir_all(v6.parent().unwrap()).unwrap();
        fs::write(&v6, b"accepted-v6-bytes\n").unwrap();
        fs::write(&v7, b"reviewed-v7-bytes\n").unwrap();
        let accepted_before = fs::read(&v6).unwrap();
        let reviewed_before = fs::read(&v7).unwrap();

        let mut workspace = WorkingIntentWorkspace::load(root.path()).unwrap();
        workspace
            .upsert(element("revision:1", "src/working.py"))
            .unwrap();
        let working_before_read = fs::read(workspace.path()).unwrap();
        let _ = workspace.snapshot();
        let _ = workspace.source();
        let _ = workspace.elements();
        let _ = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();

        assert_eq!(fs::read(v6).unwrap(), accepted_before);
        assert_eq!(fs::read(v7).unwrap(), reviewed_before);
        assert_eq!(fs::read(workspace.path()).unwrap(), working_before_read);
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
        let projection = project_working_intent_view(&view, &RootBindingInput::default());
        assert_eq!(
            projection.structure.roots[0].origin,
            elements_schema::RootOrigin::Virtual
        );
        assert_eq!(
            projection.structure.evidence[0].source,
            elements_core::intent_view::ContainmentEvidenceSource::Virtual
        );
        let virtual_root = projection
            .hierarchy
            .iter()
            .find(|item| item.root_origin == Some(elements_schema::RootOrigin::Virtual))
            .unwrap();
        assert_eq!(
            virtual_root.containment_source,
            ContainmentEvidenceSource::Virtual
        );
        assert_eq!(virtual_root.child_ids, ["intent:service"]);
        let service = projection
            .hierarchy
            .iter()
            .find(|item| item.id == "intent:service")
            .unwrap();
        assert_eq!(service.parent_id.as_deref(), Some(virtual_root.id.as_str()));
        assert_eq!(service.raw_path.as_deref(), Some("src/service.py"));
        assert_eq!(service.normalized_path.as_deref(), Some("src/service.py"));
        assert!(!workspace.path().exists());
    }

    #[test]
    fn projection_localizes_multi_root_fragments_and_exposes_binding_provenance() {
        let root = tempfile::tempdir().unwrap();
        let mut first = element("revision:1", "src/first");
        first.intent_element_id = id("intent:first-root");
        first.explicit_root = true;
        first.kind = id("codebase");
        let mut second = element("revision:2", "src/second");
        second.intent_element_id = id("intent:second-root");
        second.explicit_root = true;
        second.kind = id("codebase");
        let mut fragment = element("revision:3", "src/fragment.py");
        fragment.intent_element_id = id("intent:fragment");
        let workspace =
            WorkingIntentWorkspace::in_memory(root.path(), [first, second, fragment]).unwrap();
        let view = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        let projection = project_working_intent_view(
            &view,
            &RootBindingInput {
                explicit: Vec::new(),
                observed_candidates: vec![id("observed:only-root")],
            },
        );
        assert_eq!(
            projection.structure.root_binding,
            elements_core::intent_view::RootBindingConfidence::Ambiguous
        );
        let fragment = projection
            .hierarchy
            .iter()
            .find(|item| item.id == "intent:fragment")
            .unwrap();
        assert_eq!(fragment.parent_id, None);
        assert_eq!(
            fragment.containment_source,
            ContainmentEvidenceSource::Inferred
        );
        assert!(
            fragment
                .structural_findings
                .contains(&IntentStructureFindingKind::DisconnectedFragment)
        );
        assert!(
            projection
                .hierarchy
                .iter()
                .filter(|item| { item.root_origin == Some(elements_schema::RootOrigin::Explicit) })
                .count()
                == 2
        );
    }

    #[test]
    fn projection_breaks_cycle_edges_without_hiding_authored_evidence() {
        let root = tempfile::tempdir().unwrap();
        let mut left = element("revision:1", "src/left.py");
        left.intent_element_id = id("intent:left");
        left.parent_id = Some(id("intent:right"));
        let mut right = element("revision:2", "src/right.py");
        right.intent_element_id = id("intent:right");
        right.parent_id = Some(id("intent:left"));
        let workspace = WorkingIntentWorkspace::in_memory(root.path(), [left, right]).unwrap();
        let view = workspace
            .view(Vec::new(), &IntentViewRequest::default())
            .unwrap();
        let projection = project_working_intent_view(&view, &RootBindingInput::default());
        for id in ["intent:left", "intent:right"] {
            let row = projection
                .hierarchy
                .iter()
                .find(|item| item.id == id)
                .unwrap();
            assert_eq!(row.parent_id, None);
            assert!(
                row.structural_findings
                    .contains(&IntentStructureFindingKind::ContainmentCycle)
            );
            let raw = projection
                .structure
                .evidence
                .iter()
                .find(|evidence| evidence.child_id == id)
                .unwrap();
            assert!(raw.raw_parent_id.is_some());
            assert_eq!(raw.source, ContainmentEvidenceSource::Authored);
        }
    }

    #[test]
    fn doctor_and_storage_audit_identify_working_operational_intent() {
        let root = tempfile::tempdir().unwrap();
        let elements_dir = root.path().join(".elements");
        fs::create_dir(&elements_dir).unwrap();
        fs::write(
            elements_dir.join("elements.project.json"),
            b"{\"schema_version\":\"elements.project/1.0\",\"provider\":\"elements\",\"project_id\":\"project:test\"}\n",
        )
        .unwrap();
        fs::write(
            elements_dir.join("elements.registry.jsonl"),
            b"{\"registry_schema_version\":1}\n",
        )
        .unwrap();
        fs::write(elements_dir.join("elements.scaffold.jsonl"), b"").unwrap();
        fs::write(elements_dir.join("elements.observations.jsonl"), b"").unwrap();
        fs::write(elements_dir.join("elements.v6.jsonl"), b"").unwrap();
        let mut workspace = WorkingIntentWorkspace::load(root.path()).unwrap();
        workspace
            .upsert(element("revision:1", "src/working.py"))
            .unwrap();

        let report =
            crate::doctor::audit(root.path(), &crate::doctor::DoctorOptions::default()).unwrap();
        assert!(
            report.ok,
            "unexpected doctor findings: {:?}",
            report.findings
        );
        assert_eq!(report.scanned_counts["working_intent"], 1);

        let storage = crate::storage_roles::audit_storage(
            root.path(),
            &crate::storage_roles::StorageAuditRequest::default(),
        )
        .unwrap();
        let working = storage
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_id == "working_intent")
            .unwrap();
        assert_eq!(
            working.role,
            crate::storage_roles::StorageRole::WorkingOperationalIntent
        );
        assert_eq!(working.record_count, 1);
        assert!(working.canonical);
        assert!(!working.compatibility_only);

        let line = fs::read_to_string(workspace.path()).unwrap();
        fs::write(workspace.path(), format!("{line}{line}")).unwrap();
        let report =
            crate::doctor::audit(root.path(), &crate::doctor::DoctorOptions::default()).unwrap();
        assert!(report.findings.iter().any(|finding| {
            finding.code == "working_intent.duplicate_identity"
                && finding.source_path.as_deref() == Some(".elements/elements.working-intent.jsonl")
        }));

        let mut oversized = element("revision:oversized", "src/oversized.py");
        for index in 0..20 {
            oversized
                .extensions
                .insert(format!("extension-{index}"), json!("x".repeat(15 * 1024)));
        }
        fs::write(
            workspace.path(),
            format!("{}\n", serde_json::to_string(&oversized).unwrap()),
        )
        .unwrap();
        let report =
            crate::doctor::audit(root.path(), &crate::doctor::DoctorOptions::default()).unwrap();
        assert!(
            report
                .findings
                .iter()
                .any(|finding| finding.code == "working_intent.bound_exceeded")
        );
        let storage = crate::storage_roles::audit_storage(
            root.path(),
            &crate::storage_roles::StorageAuditRequest::default(),
        )
        .unwrap();
        let working = storage
            .artifacts
            .iter()
            .find(|artifact| artifact.artifact_id == "working_intent")
            .unwrap();
        assert_eq!(
            working.state,
            crate::storage_roles::StorageArtifactState::Invalid
        );
        assert!(
            working
                .findings
                .iter()
                .any(|finding| finding.message.contains("encoded bytes"))
        );
    }
}
