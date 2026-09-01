//! Git-backed, transport-independent impact analysis.

use std::{
    collections::{BTreeMap, BTreeSet},
    path::{Path, PathBuf},
    process::Command,
};

use elements_core::{ArchitectureGraph, cycles, hotspots_where, reverse_distances};
use elements_schema::{Element, ElementKind, Record};
use serde::{Deserialize, Serialize};

use crate::{
    DatasetContext, ErrorKind, LazyDatasetContext, MachineError,
    freshness::{StructuralFreshnessCode, StructuralFreshnessState},
    structural_cache::{AdjacencyDirection, StructuralCache},
};

pub const DEFAULT_IMPACT_DEPTH: usize = 3;
const MAX_INDEXED_IMPACT_RECORDS: u64 = 2_000_000;
const MAX_INDEXED_IMPACT_ROOTS: usize = 8_192;
const MAX_INDEXED_IMPACT_FRONTIER_ROWS: usize = 1_000_000;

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

/// Whether the Git change set was read from the requested range.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChangeDetectionFreshness {
    Current,
}

/// Completeness of changed-code propagation over the loaded scaffold.
#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ImpactCompleteness {
    Complete,
    Partial,
    Unavailable,
}

impl ImpactCompleteness {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Complete => "complete",
            Self::Partial => "partial",
            Self::Unavailable => "unavailable",
        }
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangeDetectionStatus {
    pub freshness: ChangeDetectionFreshness,
    pub source: String,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct PropagationStatus {
    pub basis: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub propagation_snapshot: Option<String>,
    pub freshness: StructuralFreshnessState,
    pub freshness_code: StructuralFreshnessCode,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangedFileCoverage {
    pub files_changed: usize,
    pub files_resolved: usize,
    pub files_unresolved: usize,
    pub additions: usize,
    pub modifications: usize,
    pub deletions: usize,
    pub renames: usize,
    pub copies: usize,
}

/// Concise contract for separating live Git detection from scaffold propagation.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChangedCodeProjection {
    pub change_detection: ChangeDetectionStatus,
    pub propagation: PropagationStatus,
    pub file_coverage: ChangedFileCoverage,
    pub completeness: ImpactCompleteness,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ImpactedNode {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub distance: usize,
    pub propagation_basis: String,
    pub completeness: ImpactCompleteness,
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
    pub changed_code: ChangedCodeProjection,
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

#[derive(Deserialize)]
struct IndexedImpactProjection {
    hotspot_ids: Vec<String>,
    cycles: Vec<Vec<String>>,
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
                let untracked = git_untracked_changes(root)?;
                let mut merged = BTreeMap::new();
                for change in staged.into_iter().chain(unstaged).chain(untracked) {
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

fn git_untracked_changes(root: &Path) -> Result<Vec<ChangedFile>, MachineError> {
    let args = vec![
        "status".into(),
        "--porcelain=v1".into(),
        "-z".into(),
        "--untracked-files=all".into(),
    ];
    let output = Command::new("git")
        .arg("-C")
        .arg(root)
        .args(&args)
        .output()
        .map_err(|error| git_error(root, &args, &error.to_string()))?;
    if !output.status.success() {
        return Err(git_error(
            root,
            &args,
            String::from_utf8_lossy(&output.stderr).trim(),
        ));
    }
    Ok(parse_untracked_status(&output.stdout))
}

fn parse_untracked_status(raw: &[u8]) -> Vec<ChangedFile> {
    let mut changes = raw
        .split(|byte| *byte == 0)
        .filter_map(|field| field.strip_prefix(b"?? "))
        .map(|path| ChangedFile {
            path: path_field(path),
            old_path: None,
            status: "added".into(),
            node_id: None,
            resolved: false,
        })
        .collect::<Vec<_>>();
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    changes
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
        self.analyze_with_options(context, mode, max_depth, false)
    }

    /// Analyze impact and optionally require current, complete propagation.
    ///
    /// # Errors
    /// Returns a typed stale-state error when `require_current` is true and
    /// either the scaffold is not current or a changed file cannot be mapped.
    pub fn analyze_with_options(
        &self,
        context: &DatasetContext,
        mode: &ChangeMode,
        max_depth: Option<usize>,
        require_current: bool,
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
        let range = range(mode);
        let max_depth = max_depth.unwrap_or(DEFAULT_IMPACT_DEPTH);
        let response = match context.selected_structural_cache().ok().flatten() {
            Some(cache) => {
                indexed_analyze(context, &cache, range.clone(), changes.clone(), max_depth)
                    .ok()
                    .flatten()
                    .unwrap_or_else(|| analyze(context, range, changes, max_depth))
            }
            None => analyze(context, range, changes, max_depth),
        };
        if require_current && response.changed_code.completeness != ImpactCompleteness::Complete {
            return Err(require_current_error(&response));
        }
        Ok(response)
    }
}

/// Run impact against the selected cache snapshot when the global portions of
/// the projection fit the explicit indexed-analysis bound. Impact includes
/// cycle and hotspot context in addition to reverse reachability, so it is a
/// global operation; cache pages still avoid reparsing canonical JSONL.
///
/// # Errors
///
/// Returns an error when the indexed summary, pages, or bounded model cannot
/// be read or constructed. Returns `None` when no selected snapshot exists or
/// the indexed snapshot exceeds the global analysis bound.
pub fn indexed_analyze(
    context: &DatasetContext,
    cache: &StructuralCache,
    range: ChangeRange,
    changes: Vec<ChangedFile>,
    max_depth: usize,
) -> Result<Option<ImpactResponse>, MachineError> {
    let Some(summary) = cache.summary_counts().map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("read indexed impact summary: {error}"),
            true,
        )
    })?
    else {
        return Ok(None);
    };
    if summary
        .total_nodes
        .saturating_add(summary.total_relationships)
        > MAX_INDEXED_IMPACT_RECORDS
    {
        return Ok(None);
    }
    let mut records = Vec::with_capacity(
        usize::try_from(
            summary
                .total_nodes
                .saturating_add(summary.total_relationships),
        )
        .unwrap_or(usize::MAX),
    );
    append_impact_pages(cache, true, &mut records)?;
    append_impact_pages(cache, false, &mut records)?;
    let model = elements_core::ArchitectureModel::from_records(records).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("build indexed impact model: {error}"),
            false,
        )
    })?;
    let indexed_context = DatasetContext {
        artifact_root: context.artifact_root.clone(),
        repository_root: context.repository_root.clone(),
        dataset_path: context.dataset_path.clone(),
        annotation_path: context.annotation_path.clone(),
        structural_freshness: context.structural_freshness.clone(),
        model,
        overlay: context.overlay.clone(),
        identity_registry: None,
    };
    Ok(Some(analyze(&indexed_context, range, changes, max_depth)))
}

/// Cache-first impact propagation. Reverse reachability is walked directly
/// through paged adjacency and only the impacted element records are decoded.
/// Snapshot-scoped hotspot and SCC decorations are joined from the persisted
/// global projection after the bounded frontier is materialized.
///
/// # Errors
/// Returns an internal error when indexed adjacency or element records cannot
/// be read or decoded.
#[allow(clippy::too_many_lines)]
pub fn indexed_analyze_lazy(
    context: &LazyDatasetContext,
    cache: &StructuralCache,
    range: ChangeRange,
    changes: Vec<ChangedFile>,
    max_depth: usize,
) -> Result<Option<ImpactResponse>, MachineError> {
    let freshness = context.exact_structural_freshness();
    indexed_analyze_lazy_with_freshness(context, cache, range, changes, max_depth, &freshness)
}

/// Cache-first impact propagation with a caller-provided exact freshness
/// envelope. Keeping the envelope separate lets CLI responses reuse the same
/// freshness evidence without performing the source walk twice.
///
/// # Errors
///
/// Returns a typed machine error when indexed storage cannot be read.
#[allow(clippy::too_many_lines)]
pub fn indexed_analyze_lazy_with_freshness(
    _context: &LazyDatasetContext,
    cache: &StructuralCache,
    range: ChangeRange,
    mut changes: Vec<ChangedFile>,
    max_depth: usize,
    freshness: &crate::freshness::StructuralFreshness,
) -> Result<Option<ImpactResponse>, MachineError> {
    if freshness.state != StructuralFreshnessState::Current {
        return Ok(None);
    }
    if !cache.supports_complete_impact_projection() {
        return Ok(None);
    }
    let mut roots = BTreeSet::new();
    for change in &mut changes {
        let mut candidates = cache
            .elements_by_path(&change.path)
            .map_err(indexed_impact_error)?
            .into_iter()
            .chain(
                change
                    .old_path
                    .as_deref()
                    .filter(|_| true)
                    .map(|old_path| cache.elements_by_path(old_path))
                    .transpose()
                    .map_err(indexed_impact_error)?
                    .into_iter()
                    .flatten(),
            )
            .filter_map(|record| match record {
                Record::Element(element) if element.kind == ElementKind::File => Some(element),
                _ => None,
            });
        if let Some(element) = candidates.next() {
            change.node_id = Some(element.common.id.clone());
            change.resolved = true;
            roots.insert(element.common.id);
            if roots.len() > MAX_INDEXED_IMPACT_ROOTS {
                return Ok(None);
            }
        }
    }
    changes.sort_by(|left, right| left.path.cmp(&right.path));
    let completeness = indexed_completeness(freshness, &changes);
    let propagation = indexed_propagation_status(freshness);
    let changed_code = ChangedCodeProjection {
        change_detection: ChangeDetectionStatus {
            freshness: ChangeDetectionFreshness::Current,
            source: "git".into(),
        },
        propagation,
        file_coverage: file_coverage(&changes),
        completeness,
    };
    let propagation_basis = changed_code.propagation.basis.clone();
    let mut state: BTreeMap<String, (usize, BTreeSet<String>)> = BTreeMap::new();
    let mut frontier_rows = 0_usize;
    for source in &roots {
        let mut queue = std::collections::VecDeque::from([(source.clone(), 0_usize)]);
        while let Some((id, distance)) = queue.pop_front() {
            let entry = state
                .entry(id.clone())
                .or_insert_with(|| (distance, BTreeSet::new()));
            entry.0 = entry.0.min(distance);
            entry.1.insert(source.clone());
            if distance >= max_depth || state.len() as u64 >= MAX_INDEXED_IMPACT_RECORDS {
                continue;
            }
            let mut offset = 0;
            loop {
                let page = cache
                    .adjacency_page(&id, AdjacencyDirection::Reverse, offset, 256)
                    .map_err(indexed_impact_error)?;
                for row in page.items {
                    frontier_rows = frontier_rows.saturating_add(1);
                    if frontier_rows > MAX_INDEXED_IMPACT_FRONTIER_ROWS
                        || queue.len() >= MAX_INDEXED_IMPACT_FRONTIER_ROWS
                    {
                        return Ok(None);
                    }
                    queue.push_back((row.target_id, distance + 1));
                }
                let Some(next) = page.next_offset else {
                    break;
                };
                offset = next;
            }
        }
    }
    let mut impacted = Vec::new();
    let mut elements = BTreeMap::new();
    for (id, (distance, sources)) in state {
        let Some(Record::Element(element)) =
            cache.element_by_id(&id).map_err(indexed_impact_error)?
        else {
            continue;
        };
        let node = ImpactNodeBuilder::build(
            &element,
            distance,
            sources.into_iter().collect(),
            propagation_basis.clone(),
            completeness,
        );
        elements.insert(id, element);
        impacted.push(node);
    }
    impacted.sort_by(|left, right| {
        left.distance
            .cmp(&right.distance)
            .then_with(|| left.id.cmp(&right.id))
    });
    let affected_tests = impacted
        .iter()
        .filter(|node| {
            elements
                .get(&node.id)
                .is_some_and(|element| is_test(element))
        })
        .cloned()
        .collect::<Vec<_>>();
    let mut packages: BTreeMap<String, ImpactedNode> = BTreeMap::new();
    for node in &impacted {
        let mut current = node.id.clone();
        let mut seen = BTreeSet::new();
        while seen.insert(current.clone()) {
            let Some(parent_id) = cache
                .primary_parent_id(&current)
                .map_err(indexed_impact_error)?
            else {
                break;
            };
            current = parent_id;
            let Some(Record::Element(parent)) = cache
                .element_by_id(&current)
                .map_err(indexed_impact_error)?
            else {
                break;
            };
            if parent.kind == ElementKind::Package {
                let candidate = ImpactNodeBuilder::build(
                    &parent,
                    node.distance,
                    node.source_ids.clone(),
                    propagation_basis.clone(),
                    completeness,
                );
                packages
                    .entry(current.clone())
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
                break;
            }
        }
    }
    let mut impacted_packages = packages.into_values().collect::<Vec<_>>();
    impacted_packages.sort_by(|left, right| {
        left.distance
            .cmp(&right.distance)
            .then_with(|| left.id.cmp(&right.id))
    });
    let decorations = cache
        .global_projection("impact")
        .map_err(indexed_impact_error)?
        .map(|projection| {
            serde_json::from_slice::<IndexedImpactProjection>(&projection.json).map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("decode indexed impact projection: {error}"),
                    true,
                )
            })
        })
        .transpose()?;
    let hotspots_touched = decorations.as_ref().map_or_else(Vec::new, |projection| {
        let ids = projection.hotspot_ids.iter().collect::<BTreeSet<_>>();
        impacted
            .iter()
            .filter(|node| ids.contains(&node.id))
            .cloned()
            .collect()
    });
    let impacted_ids = impacted
        .iter()
        .map(|node| node.id.as_str())
        .collect::<BTreeSet<_>>();
    let cycles_touched = decorations.map_or_else(Vec::new, |projection| {
        projection
            .cycles
            .into_iter()
            .filter(|cycle| cycle.iter().any(|id| impacted_ids.contains(id.as_str())))
            .collect()
    });
    let summary = ImpactSummary {
        files_changed: changes.len(),
        files_unresolved: changes.iter().filter(|change| !change.resolved).count(),
        nodes_changed: roots.len(),
        blast_radius: impacted.len(),
        packages_affected: impacted_packages.len(),
        tests_affected: affected_tests.len(),
    };
    Ok(Some(ImpactResponse {
        range,
        max_depth,
        changed_code,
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
    }))
}

#[allow(clippy::needless_pass_by_value)]
fn indexed_impact_error(error: crate::structural_cache::CacheError) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("query structural index: {error}"),
        true,
    )
}

fn indexed_propagation_status(
    freshness: &crate::freshness::StructuralFreshness,
) -> PropagationStatus {
    PropagationStatus {
        basis: if freshness.recorded_witness.is_some() {
            "scaffold_source_snapshot".into()
        } else {
            "scaffold_without_source_snapshot".into()
        },
        propagation_snapshot: freshness.recorded_witness.clone(),
        freshness: freshness.state,
        freshness_code: freshness.code,
    }
}

fn indexed_completeness(
    freshness: &crate::freshness::StructuralFreshness,
    changes: &[ChangedFile],
) -> ImpactCompleteness {
    if matches!(
        freshness.state,
        StructuralFreshnessState::Unknown | StructuralFreshnessState::Invalid
    ) {
        ImpactCompleteness::Unavailable
    } else if freshness.state != StructuralFreshnessState::Current
        || changes.iter().any(|change| !change.resolved)
    {
        ImpactCompleteness::Partial
    } else {
        ImpactCompleteness::Complete
    }
}

fn append_impact_pages(
    cache: &StructuralCache,
    elements: bool,
    records: &mut Vec<Record>,
) -> Result<(), MachineError> {
    let mut offset = 0_u64;
    loop {
        let page = if elements {
            cache.elements_page(offset, 256)
        } else {
            cache.relationships_page(offset, 256)
        }
        .map_err(|error| {
            MachineError::new(
                ErrorKind::Internal,
                format!("read indexed impact page: {error}"),
                true,
            )
        })?;
        records.extend(page.items);
        let Some(next) = page.next_offset else {
            break;
        };
        offset = next;
    }
    Ok(())
}

fn require_current_error(response: &ImpactResponse) -> MachineError {
    MachineError::new(
        ErrorKind::StaleState,
        "changed-code impact is not current and complete",
        true,
    )
    .with_detail("code", "IMPACT_REQUIRES_CURRENT")
    .with_detail("result_state", response.changed_code.completeness.as_str())
    .with_detail(
        "propagation_freshness",
        serde_json::to_value(response.changed_code.propagation.freshness)
            .unwrap()
            .as_str()
            .unwrap(),
    )
    .with_detail(
        "files_unresolved",
        response
            .changed_code
            .file_coverage
            .files_unresolved
            .to_string(),
    )
    .with_detail(
        "resolution",
        "refresh the scaffold and resolve all changed files",
    )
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
    let completeness = completeness(context, &changes);
    let propagation = propagation_status(context);
    let changed_code = ChangedCodeProjection {
        change_detection: ChangeDetectionStatus {
            freshness: ChangeDetectionFreshness::Current,
            source: "git".into(),
        },
        propagation,
        file_coverage: file_coverage(&changes),
        completeness,
    };
    let propagation_basis = changed_code.propagation.basis.clone();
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
                propagation_basis.clone(),
                completeness,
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
            let candidate = ImpactNodeBuilder::build(
                e,
                node.distance,
                node.source_ids.clone(),
                propagation_basis.clone(),
                completeness,
            );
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
        changed_code,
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

fn propagation_status(context: &DatasetContext) -> PropagationStatus {
    PropagationStatus {
        basis: if context.structural_freshness.recorded_witness.is_some() {
            "scaffold_source_snapshot".into()
        } else {
            "scaffold_without_source_snapshot".into()
        },
        propagation_snapshot: context.structural_freshness.recorded_witness.clone(),
        freshness: context.structural_freshness.state,
        freshness_code: context.structural_freshness.code,
    }
}

fn file_coverage(changes: &[ChangedFile]) -> ChangedFileCoverage {
    let count = |status: &str| {
        changes
            .iter()
            .filter(|change| change.status == status)
            .count()
    };
    ChangedFileCoverage {
        files_changed: changes.len(),
        files_resolved: changes.iter().filter(|change| change.resolved).count(),
        files_unresolved: changes.iter().filter(|change| !change.resolved).count(),
        additions: count("added"),
        modifications: count("modified"),
        deletions: count("deleted"),
        renames: count("renamed"),
        copies: count("copied"),
    }
}

fn completeness(context: &DatasetContext, changes: &[ChangedFile]) -> ImpactCompleteness {
    if matches!(
        context.structural_freshness.state,
        StructuralFreshnessState::Unknown | StructuralFreshnessState::Invalid
    ) {
        ImpactCompleteness::Unavailable
    } else if context.structural_freshness.state != StructuralFreshnessState::Current
        || changes.iter().any(|change| !change.resolved)
    {
        ImpactCompleteness::Partial
    } else {
        ImpactCompleteness::Complete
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
    fn build(
        e: &Element,
        distance: usize,
        source_ids: Vec<String>,
        propagation_basis: String,
        completeness: ImpactCompleteness,
    ) -> ImpactedNode {
        ImpactedNode {
            id: e.common.id.clone(),
            path: element_path(e).unwrap_or_default(),
            kind: serde_json::to_value(e.kind)
                .unwrap()
                .as_str()
                .unwrap()
                .into(),
            distance,
            propagation_basis,
            completeness,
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
    fn parses_untracked_status_without_shell_quoting() {
        let values = parse_untracked_status(b"?? dir/file with spaces.rs\0?? other.rs\0");
        assert_eq!(
            values
                .iter()
                .map(|change| change.path.as_str())
                .collect::<Vec<_>>(),
            ["dir/file with spaces.rs", "other.rs"]
        );
        assert!(values.iter().all(|change| change.status == "added"));
    }

    #[test]
    fn worktree_changes_include_untracked_only_and_mixed_changes() {
        let root = tempfile::tempdir().unwrap();
        let run_git = |args: &[&str]| {
            assert!(
                Command::new("git")
                    .arg("-C")
                    .arg(root.path())
                    .args(args)
                    .status()
                    .unwrap()
                    .success()
            );
        };
        run_git(&["init", "--quiet", "-b", "main"]);
        run_git(&["config", "user.email", "test@example.com"]);
        run_git(&["config", "user.name", "Elements Tests"]);
        fs::write(root.path().join("tracked.rs"), "fn tracked() {}\n").unwrap();
        run_git(&["add", "tracked.rs"]);
        run_git(&["commit", "--quiet", "-m", "initial"]);

        fs::write(root.path().join("untracked-only.rs"), "fn new() {}\n").unwrap();
        let source = GitChangeSource;
        let only_untracked = source.changes(root.path(), &ChangeMode::Worktree).unwrap();
        assert_eq!(only_untracked.len(), 1);
        assert_eq!(only_untracked[0].path, "untracked-only.rs");
        assert_eq!(only_untracked[0].status, "added");

        fs::write(root.path().join("tracked.rs"), "fn tracked() { 1 }\n").unwrap();
        fs::write(root.path().join("staged.rs"), "fn staged() {}\n").unwrap();
        run_git(&["add", "staged.rs"]);
        fs::create_dir(root.path().join("dir")).unwrap();
        fs::write(
            root.path().join("dir").join("untracked file.rs"),
            "fn another() {}\n",
        )
        .unwrap();

        let mixed = source.changes(root.path(), &ChangeMode::Worktree).unwrap();
        assert_eq!(
            mixed
                .iter()
                .map(|change| (change.path.as_str(), change.status.as_str()))
                .collect::<Vec<_>>(),
            [
                ("dir/untracked file.rs", "added"),
                ("staged.rs", "added"),
                ("tracked.rs", "modified"),
                ("untracked-only.rs", "added"),
            ]
        );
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

    #[test]
    fn changed_code_projection_separates_freshness_and_file_coverage() {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join(".elements")).unwrap();
        fs::write(
            root.path().join(crate::DEFAULT_SCAFFOLD),
            concat!(
                "{\"record_type\":\"model\",\"id\":\"model:test\",\"name\":\"test\",\"version\":\"0.1.0\"}\n",
                "{\"record_type\":\"element\",\"id\":\"repo\",\"kind\":\"codebase\",\"name\":\"test\",\"semantic_locator\":{\"kind\":\"codebase\"}}\n",
                "{\"record_type\":\"element\",\"id\":\"file:lib\",\"kind\":\"file\",\"name\":\"lib.rs\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/lib.rs\"}}\n",
                "{\"record_type\":\"containment\",\"id\":\"repo-file\",\"parent\":\"repo\",\"child\":\"file:lib\",\"containment_type\":\"file\",\"is_primary\":true}\n"
            ),
        )
        .unwrap();
        let mut context = DatasetContext::load(
            Some(&root.path().join(crate::DEFAULT_SCAFFOLD)),
            root.path(),
        )
        .unwrap();
        context.repository_root = Some(root.path().to_path_buf());
        context.structural_freshness = crate::freshness::StructuralFreshness {
            schema_version: crate::freshness::STRUCTURAL_FRESHNESS_SCHEMA_VERSION.into(),
            state: StructuralFreshnessState::Current,
            code: StructuralFreshnessCode::SourceSnapshotCurrent,
            recorded_witness: Some("sha256:recorded".into()),
            current_witness: Some("sha256:current".into()),
        };

        let complete = ImpactService::new(FixedChanges(vec![ChangedFile {
            path: "src/lib.rs".into(),
            old_path: None,
            status: "modified".into(),
            node_id: None,
            resolved: false,
        }]))
        .analyze(&context, &ChangeMode::Worktree, Some(1))
        .unwrap();
        assert_eq!(
            complete.changed_code.completeness,
            ImpactCompleteness::Complete
        );
        assert_eq!(
            complete
                .changed_code
                .propagation
                .propagation_snapshot
                .as_deref(),
            Some("sha256:recorded")
        );
        assert_eq!(complete.changed_code.file_coverage.files_resolved, 1);
        assert!(
            complete
                .impacted_nodes
                .iter()
                .all(|node| node.completeness == ImpactCompleteness::Complete)
        );

        let partial = ImpactService::new(FixedChanges(vec![
            ChangedFile {
                path: "new.rs".into(),
                old_path: None,
                status: "added".into(),
                node_id: None,
                resolved: false,
            },
            ChangedFile {
                path: "gone.rs".into(),
                old_path: None,
                status: "deleted".into(),
                node_id: None,
                resolved: false,
            },
            ChangedFile {
                path: "renamed.rs".into(),
                old_path: Some("old.rs".into()),
                status: "renamed".into(),
                node_id: None,
                resolved: false,
            },
        ]))
        .analyze(&context, &ChangeMode::Worktree, Some(1))
        .unwrap();
        assert_eq!(
            partial.changed_code.completeness,
            ImpactCompleteness::Partial
        );
        assert_eq!(partial.changed_code.file_coverage.additions, 1);
        assert_eq!(partial.changed_code.file_coverage.deletions, 1);
        assert_eq!(partial.changed_code.file_coverage.renames, 1);
        assert_eq!(partial.changed_code.file_coverage.files_unresolved, 3);

        context.structural_freshness.state = StructuralFreshnessState::Stale;
        context.structural_freshness.code = StructuralFreshnessCode::SourceSnapshotChanged;
        let stale = ImpactService::new(FixedChanges(Vec::new()))
            .analyze(&context, &ChangeMode::Worktree, Some(1))
            .unwrap();
        assert_eq!(stale.changed_code.completeness, ImpactCompleteness::Partial);
        assert_eq!(stale.changed_code.file_coverage.files_changed, 0);
    }
}
