//! Git-backed, transport-independent impact analysis.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
};

use elements_core::{ArchitectureGraph, cycles, hotspots_where, reverse_distances};
use elements_schema::{Element, ElementKind};
use serde::Serialize;

use crate::{DatasetContext, ErrorKind, MachineError};

pub const DEFAULT_IMPACT_DEPTH: usize = 3;

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum ChangeMode {
    Worktree,
    Staged,
    RefPair { base: String, head: String },
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeRange {
    pub mode: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub base_ref: Option<String>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub head_ref: Option<String>,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangedFile {
    pub path: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub old_path: Option<String>,
    pub status: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub node_id: Option<String>,
    pub resolved: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImpactedNode {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub distance: usize,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub source_ids: Vec<String>,
    #[serde(skip_serializing_if = "is_zero")]
    pub total_source_ids: usize,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub source_ids_truncated: bool,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImpactSummary {
    pub files_changed: usize,
    pub files_unresolved: usize,
    pub nodes_changed: usize,
    pub blast_radius: usize,
    pub packages_affected: usize,
    pub tests_affected: usize,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImpactResponse {
    pub range: ChangeRange,
    pub max_depth: usize,
    pub changed_files: Vec<ChangedFile>,
    pub impacted_nodes: Vec<ImpactedNode>,
    pub impacted_packages: Vec<ImpactedNode>,
    pub affected_tests: Vec<ImpactedNode>,
    pub hotspots_touched: Vec<ImpactedNode>,
    pub cycles_touched: Vec<Vec<String>>,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub cycle_member_totals: Vec<usize>,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub cycles_truncated: bool,
    pub summary: ImpactSummary,
    #[serde(skip_serializing_if = "std::ops::Not::not")]
    pub truncated: bool,
}

impl ImpactResponse {
    pub fn bound(&mut self, limit: usize) {
        self.truncated = [
            self.changed_files.len(),
            self.impacted_nodes.len(),
            self.impacted_packages.len(),
            self.affected_tests.len(),
            self.hotspots_touched.len(),
            self.cycles_touched.len(),
        ]
        .into_iter()
        .any(|length| length > limit);
        self.changed_files.truncate(limit);
        for node in self
            .impacted_nodes
            .iter_mut()
            .chain(self.impacted_packages.iter_mut())
            .chain(self.affected_tests.iter_mut())
            .chain(self.hotspots_touched.iter_mut())
        {
            node.total_source_ids = node.source_ids.len();
            node.source_ids_truncated = node.source_ids.len() > limit;
            node.source_ids.truncate(limit);
            self.truncated |= node.source_ids_truncated;
        }
        self.cycle_member_totals = self
            .cycles_touched
            .iter()
            .take(limit)
            .map(Vec::len)
            .collect();
        self.cycles_truncated = self.cycles_touched.iter().any(|cycle| cycle.len() > limit);
        for cycle in &mut self.cycles_touched {
            cycle.truncate(limit);
        }
        self.truncated |= self.cycles_truncated;
        self.impacted_nodes.truncate(limit);
        self.impacted_packages.truncate(limit);
        self.affected_tests.truncate(limit);
        self.hotspots_touched.truncate(limit);
        self.cycles_touched.truncate(limit);
    }
}

pub trait ChangeSource {
    /// # Errors
    /// Returns a typed error when the requested change range cannot be read.
    fn changes(&self, root: &Path, mode: &ChangeMode) -> Result<Vec<ChangedFile>, MachineError>;
}
pub struct GitChangeSource;
impl ChangeSource for GitChangeSource {
    fn changes(&self, root: &Path, mode: &ChangeMode) -> Result<Vec<ChangedFile>, MachineError> {
        match mode {
            ChangeMode::Staged => git_changes(root, &["diff", "--name-status", "-z", "--cached"]),
            ChangeMode::RefPair { base, head } => git_changes_owned(
                root,
                &[
                    "diff".into(),
                    "--name-status".into(),
                    "-z".into(),
                    format!("{base}..{head}"),
                ],
            ),
            ChangeMode::Worktree => {
                let staged = git_changes(root, &["diff", "--name-status", "-z", "--cached"])?;
                let unstaged = git_changes(root, &["diff", "--name-status", "-z"])?;
                let mut merged = BTreeMap::new();
                for change in staged.into_iter().chain(unstaged) {
                    merged.insert(change.path.clone(), change);
                }
                Ok(merged.into_values().collect())
            }
        }
    }
}

fn git_changes(root: &Path, args: &[&str]) -> Result<Vec<ChangedFile>, MachineError> {
    git_changes_owned(
        root,
        &args.iter().map(|s| (*s).to_owned()).collect::<Vec<_>>(),
    )
}
fn git_changes_owned(root: &Path, args: &[String]) -> Result<Vec<ChangedFile>, MachineError> {
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(args)
        .output()
        .map_err(|e| git_error(root, args, &e.to_string()))?;
    if !output.status.success() {
        return Err(git_error(
            root,
            args,
            String::from_utf8_lossy(&output.stderr).trim(),
        ));
    }
    parse_name_status(&output.stdout)
}
fn git_error(root: &Path, args: &[String], detail: &str) -> MachineError {
    MachineError::new(
        ErrorKind::InvalidInput,
        format!("git {}: {detail}", args.join(" ")),
        true,
    )
    .with_detail("repository_root", root.display().to_string())
}

/// # Errors
/// Returns an invalid-input error for a truncated Git record.
pub fn parse_name_status(raw: &[u8]) -> Result<Vec<ChangedFile>, MachineError> {
    let fields = raw
        .split(|b| *b == 0)
        .filter(|v| !v.is_empty())
        .collect::<Vec<_>>();
    let mut i = 0;
    let mut out = Vec::new();
    while i < fields.len() {
        let token = String::from_utf8_lossy(fields[i]);
        i += 1;
        let code = token.chars().next().unwrap_or('?');
        let status = match code {
            'A' => "added",
            'M' => "modified",
            'D' => "deleted",
            'R' => "renamed",
            'C' => "copied",
            _ => "other",
        }
        .to_owned();
        let (old_path, path) = if matches!(code, 'R' | 'C') {
            if i + 1 >= fields.len() {
                return Err(MachineError::new(
                    ErrorKind::InvalidInput,
                    "truncated git name-status record",
                    false,
                ));
            }
            let old = path_field(fields[i]);
            let new = path_field(fields[i + 1]);
            i += 2;
            (Some(old), new)
        } else {
            if i >= fields.len() {
                return Err(MachineError::new(
                    ErrorKind::InvalidInput,
                    "truncated git name-status record",
                    false,
                ));
            }
            let path = path_field(fields[i]);
            i += 1;
            (None, path)
        };
        out.push(ChangedFile {
            path,
            old_path,
            status,
            node_id: None,
            resolved: false,
        });
    }
    out.sort_by(|a, b| {
        a.path
            .cmp(&b.path)
            .then_with(|| a.old_path.cmp(&b.old_path))
    });
    Ok(out)
}
fn path_field(value: &[u8]) -> String {
    String::from_utf8_lossy(value).replace('\\', "/")
}

pub struct ImpactService<S = GitChangeSource> {
    source: S,
}
impl Default for ImpactService<GitChangeSource> {
    fn default() -> Self {
        Self {
            source: GitChangeSource,
        }
    }
}
impl<S: ChangeSource> ImpactService<S> {
    pub fn new(source: S) -> Self {
        Self { source }
    }
    /// # Errors
    /// Returns a typed error when the configured change source fails.
    pub fn analyze(
        &self,
        context: &DatasetContext,
        mode: &ChangeMode,
        max_depth: Option<usize>,
    ) -> Result<ImpactResponse, MachineError> {
        let root = context.repository_root.as_deref().ok_or_else(|| {
            MachineError::new(
                ErrorKind::InvalidInput,
                "impact analysis requires a Git repository; pass --repo <path> or run from a worktree",
                true,
            )
            .with_detail("artifact_root", context.artifact_root.display().to_string())
        })?;
        let changes = self.source.changes(root, mode)?;
        Ok(analyze(
            context,
            range(mode),
            changes,
            max_depth.unwrap_or(DEFAULT_IMPACT_DEPTH),
        ))
    }
}
fn range(mode: &ChangeMode) -> ChangeRange {
    match mode {
        ChangeMode::Worktree => ChangeRange {
            mode: "worktree".into(),
            base_ref: None,
            head_ref: None,
        },
        ChangeMode::Staged => ChangeRange {
            mode: "staged".into(),
            base_ref: None,
            head_ref: None,
        },
        ChangeMode::RefPair { base, head } => ChangeRange {
            mode: "ref-pair".into(),
            base_ref: Some(base.clone()),
            head_ref: Some(head.clone()),
        },
    }
}

#[allow(clippy::too_many_lines)] // kept linear so the response audit fields are assembled together
fn analyze(
    context: &DatasetContext,
    range: ChangeRange,
    mut changes: Vec<ChangedFile>,
    max_depth: usize,
) -> ImpactResponse {
    let graph = ArchitectureGraph::from_model(&context.model);
    let paths = context
        .model
        .elements()
        .filter(|e| e.kind == ElementKind::File)
        .filter_map(|e| Some((element_path(e)?, e.common.id.clone())))
        .collect::<BTreeMap<_, _>>();
    let mut roots = BTreeSet::new();
    for change in &mut changes {
        let resolved_id = paths.get(&change.path).or_else(|| {
            change
                .old_path
                .as_ref()
                .and_then(|old_path| paths.get(old_path))
        });
        if let Some(id) = resolved_id {
            change.node_id = Some(id.clone());
            change.resolved = true;
            roots.insert(id.clone());
        }
    }
    changes.sort_by(|a, b| a.path.cmp(&b.path));
    let mut state: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    for source in &roots {
        for (id, distance) in reverse_distances(&graph, [source.as_str()], max_depth) {
            state
                .entry(id)
                .and_modify(|(known_distance, sources)| {
                    *known_distance = (*known_distance).min(distance);
                    sources.insert(source.clone());
                })
                .or_insert_with(|| (distance, BTreeSet::from([source.clone()])));
        }
    }
    let mut impacted = state
        .into_iter()
        .filter_map(|(id, (distance, sources))| {
            let e = graph.node(&id)?;
            Some(ImpactNodeBuilder::build(
                e,
                distance,
                sources.into_iter().collect(),
            ))
        })
        .collect::<Vec<_>>();
    impacted.sort_by(|a, b| a.distance.cmp(&b.distance).then_with(|| a.id.cmp(&b.id)));
    let affected_tests = impacted
        .iter()
        .filter(|n| graph.node(&n.id).is_some_and(is_test))
        .cloned()
        .collect::<Vec<_>>();
    let mut packages: BTreeMap<String, ImpactedNode> = BTreeMap::new();
    for node in &impacted {
        let package = nearest_package(context, &node.id);
        if let Some(id) = package
            && let Some(e) = graph.node(&id)
        {
            let candidate = ImpactNodeBuilder::build(e, node.distance, node.source_ids.clone());
            packages
                .entry(id)
                .and_modify(|old| {
                    if candidate.distance < old.distance {
                        *old = candidate.clone();
                    } else if candidate.distance == old.distance {
                        old.source_ids.extend(candidate.source_ids.clone());
                        old.source_ids.sort();
                        old.source_ids.dedup();
                    }
                })
                .or_insert(candidate);
        }
    }
    let mut impacted_packages = packages.into_values().collect::<Vec<_>>();
    impacted_packages.sort_by(|a, b| a.distance.cmp(&b.distance).then_with(|| a.id.cmp(&b.id)));
    let hot = hotspots_where(&graph, 20, |_| true)
        .into_iter()
        .map(|h| h.id)
        .collect::<BTreeSet<_>>();
    let hotspots_touched = impacted
        .iter()
        .filter(|n| hot.contains(&n.id))
        .cloned()
        .collect();
    let impacted_ids = impacted
        .iter()
        .map(|n| n.id.as_str())
        .collect::<BTreeSet<_>>();
    let cycles_touched = cycles(&graph)
        .into_iter()
        .filter(|c| c.iter().any(|id| impacted_ids.contains(id.as_str())))
        .collect();
    let summary = ImpactSummary {
        files_changed: changes.len(),
        files_unresolved: changes.iter().filter(|c| !c.resolved).count(),
        nodes_changed: roots.len(),
        blast_radius: impacted.len(),
        packages_affected: impacted_packages.len(),
        tests_affected: affected_tests.len(),
    };
    ImpactResponse {
        range,
        max_depth,
        changed_files: changes,
        impacted_nodes: impacted,
        impacted_packages,
        affected_tests,
        hotspots_touched,
        cycles_touched,
        cycle_member_totals: Vec::new(),
        cycles_truncated: false,
        summary,
        truncated: false,
    }
}

fn nearest_package(context: &DatasetContext, start: &str) -> Option<String> {
    let mut current = start;
    let mut seen = BTreeSet::new();
    while seen.insert(current.to_owned()) {
        let element = context.model.element(current)?;
        if element.kind == ElementKind::Package {
            return Some(element.common.id.clone());
        }
        current = &context.model.primary_parent(current)?.parent;
    }
    None
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate signature
const fn is_zero(value: &usize) -> bool {
    *value == 0
}
struct ImpactNodeBuilder;
impl ImpactNodeBuilder {
    fn build(e: &Element, distance: usize, source_ids: Vec<String>) -> ImpactedNode {
        ImpactedNode {
            id: e.common.id.clone(),
            path: element_path(e).unwrap_or_default(),
            kind: serde_json::to_value(e.kind)
                .unwrap()
                .as_str()
                .unwrap()
                .into(),
            distance,
            source_ids,
            total_source_ids: 0,
            source_ids_truncated: false,
        }
    }
}
fn element_path(e: &Element) -> Option<String> {
    e.semantic_locator
        .as_ref()
        .map(|l| {
            if l.repo_relative_path.is_empty() {
                l.package_path.clone()
            } else {
                l.repo_relative_path.clone()
            }
        })
        .filter(|s| !s.is_empty())
        .or_else(|| {
            e.extensions
                .get("path")
                .and_then(|v| v.as_str())
                .map(str::to_owned)
        })
}
fn is_test(e: &Element) -> bool {
    e.tags.iter().any(|tag| tag == "test")
        || e.extensions
            .get("is_test")
            .and_then(serde_json::Value::as_bool)
            .unwrap_or_else(|| {
                element_path(e).is_some_and(|p| {
                    p.ends_with("_test.go")
                        || p.starts_with("tests/")
                        || p.contains("/tests/")
                        || p.starts_with("testdata/")
                        || p.contains("/testdata/")
                })
            })
}

#[must_use]
pub fn repository_root(start: &Path) -> Option<PathBuf> {
    let output = Command::new("git")
        .arg("-C")
        .arg(start)
        .args(["rev-parse", "--show-toplevel"])
        .output()
        .ok()?;
    if !output.status.success() {
        return None;
    }
    let value = String::from_utf8(output.stdout).ok()?;
    let root = PathBuf::from(value.trim());
    root.is_dir().then_some(root)
}

/// Resolve an optional explicit worktree, then the invocation directory, then the artifact root.
/// An explicit invalid path is an error; implicit discovery may legitimately produce no repository.
///
/// # Errors
/// Returns an invalid-input error when an explicit path is not inside a Git worktree.
pub fn resolve_repository_root(
    explicit: Option<&Path>,
    working_directory: &Path,
    artifact_root: &Path,
) -> Result<Option<PathBuf>, MachineError> {
    if let Some(path) = explicit {
        let candidate = if path.is_absolute() {
            path.to_path_buf()
        } else {
            working_directory.join(path)
        };
        return repository_root(&candidate).map(Some).ok_or_else(|| {
            MachineError::new(
                ErrorKind::InvalidInput,
                format!("repository is not a Git worktree: {}", candidate.display()),
                true,
            )
            .with_detail("repository", candidate.display().to_string())
        });
    }
    Ok(repository_root(working_directory).or_else(|| repository_root(artifact_root)))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    #[derive(Clone)]
    struct FixedChanges(Vec<ChangedFile>);

    impl ChangeSource for FixedChanges {
        fn changes(
            &self,
            _root: &Path,
            _mode: &ChangeMode,
        ) -> Result<Vec<ChangedFile>, MachineError> {
            Ok(self.0.clone())
        }
    }

    #[test]
    fn parses_rename_and_orders() {
        let values = parse_name_status(b"M\0z.go\0R100\0old.go\0new.go\0").unwrap();
        assert_eq!(values[0].old_path.as_deref(), Some("old.go"));
        assert_eq!(values[0].path, "new.go");
        assert_eq!(values[1].path, "z.go");
    }

    #[test]
    fn directory_containment_preserves_nearest_package_impact_without_fabricating_nodes() {
        let root = tempfile::tempdir().unwrap();
        assert!(
            Command::new("git")
                .args(["init", "--quiet", "-b", "main"])
                .arg(root.path())
                .status()
                .unwrap()
                .success()
        );
        fs::write(
            root.path().join("data.jsonl"),
            concat!(
                "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"repo\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"name\":\"app\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"app\",\"repo_relative_path\":\"app\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dir\",\"kind\":\"directory\",\"name\":\"src\",\"structural_level\":\"directory\",\"semantic_locator\":{\"kind\":\"directory\",\"repo_relative_path\":\"app/src\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"changed\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"app/src/lib.rs\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"dependent\",\"kind\":\"file\",\"name\":\"main.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"app/src/main.rs\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"repo-pkg\",\"parent\":\"repo\",\"child\":\"pkg\",\"containment_type\":\"package\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"pkg-dir\",\"parent\":\"pkg\",\"child\":\"dir\",\"containment_type\":\"physical\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"dir-changed\",\"parent\":\"dir\",\"child\":\"changed\",\"containment_type\":\"file\",\"is_primary\":true}\n",
                "{\"record_type\":\"containment\",\"id\":\"dir-dependent\",\"parent\":\"dir\",\"child\":\"dependent\",\"containment_type\":\"file\",\"is_primary\":true}\n",
                "{\"record_type\":\"dependency\",\"id\":\"dependent-changed\",\"source\":\"dependent\",\"target\":\"changed\",\"kind\":\"import\"}\n"
            ),
        )
        .unwrap();
        let context = DatasetContext::load(Some(Path::new("data.jsonl")), root.path()).unwrap();
        let response = ImpactService::new(FixedChanges(vec![ChangedFile {
            path: "app/src/lib.rs".into(),
            old_path: None,
            status: "modified".into(),
            node_id: None,
            resolved: false,
        }]))
        .analyze(&context, &ChangeMode::Worktree, Some(3))
        .unwrap();
        assert_eq!(response.summary.nodes_changed, 1);
        assert_eq!(response.summary.packages_affected, 1);
        assert_eq!(response.impacted_packages[0].id, "pkg");
        assert_eq!(response.impacted_packages[0].kind, "package");
        assert!(
            response
                .impacted_nodes
                .iter()
                .all(|node| node.kind != "directory")
        );
    }
}
