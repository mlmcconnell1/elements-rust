//! Repository-wide enrichment artifact discovery and coverage auditing.

use std::{
    fs,
    path::{Path, PathBuf},
};

use serde::Serialize;

use crate::{
    DatasetContext, MachineError,
    enrich_selection::{self, CoverageFilter, EnrichmentScope, PendingOptions},
};

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct AuditRow {
    pub scaffold_path: PathBuf,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub annotations_path: Option<PathBuf>,
    pub total: usize,
    pub complete: usize,
    pub partial: usize,
    pub missing: usize,
    pub pct_complete: f64,
    pub status: &'static str,
    pub scope: EnrichmentScope,
    pub kinds: Vec<String>,
    pub coverage_mode: &'static str,
    pub direct_complete: usize,
    pub inherited_complete: usize,
    pub architectural_node_total: usize,
    pub architectural_node_complete: usize,
}

/// Audit one already-loaded scaffold and its direct annotation sidecar.
#[must_use]
pub fn audit_context(context: &DatasetContext) -> AuditRow {
    let summary = enrich_selection::pending(
        context,
        &PendingOptions {
            scope: EnrichmentScope::All,
            status: CoverageFilter::All,
            summary_only: true,
            ..PendingOptions::default()
        },
    )
    .summary;
    let annotations_path = context
        .annotation_path
        .is_file()
        .then(|| context.annotation_path.clone());
    let status = if summary.total == 0 {
        "empty"
    } else if annotations_path.is_none() || summary.missing == summary.total {
        "no_enrichment"
    } else if summary.complete == summary.total {
        "ok"
    } else {
        "incomplete"
    };
    AuditRow {
        scaffold_path: context.dataset_path.clone(),
        annotations_path,
        total: summary.total,
        complete: summary.complete,
        partial: summary.partial,
        missing: summary.missing,
        pct_complete: summary.pct_complete,
        status,
        scope: summary.scope,
        kinds: summary.kinds,
        coverage_mode: summary.coverage_mode,
        direct_complete: summary.direct_complete,
        inherited_complete: summary.inherited_complete,
        architectural_node_total: summary.architectural_node_total,
        architectural_node_complete: summary.architectural_node_complete,
    }
}

/// Discover `*.scaffold.jsonl` artifacts recursively in deterministic path order.
///
/// # Errors
/// Returns a typed error if a directory cannot be read.
pub fn discover_scaffolds(root: &Path) -> Result<Vec<PathBuf>, MachineError> {
    fn visit(directory: &Path, paths: &mut Vec<PathBuf>) -> Result<(), MachineError> {
        let mut entries = fs::read_dir(directory)
            .map_err(|error| {
                MachineError::new(
                    crate::ErrorKind::Internal,
                    format!("read audit directory {}: {error}", directory.display()),
                    true,
                )
            })?
            .collect::<Result<Vec<_>, _>>()
            .map_err(|error| {
                MachineError::new(
                    crate::ErrorKind::Internal,
                    format!("read audit directory {}: {error}", directory.display()),
                    true,
                )
            })?;
        entries.sort_by_key(fs::DirEntry::path);
        for entry in entries {
            let path = entry.path();
            let file_type = entry.file_type().map_err(|error| {
                MachineError::new(
                    crate::ErrorKind::Internal,
                    format!("inspect audit path {}: {error}", path.display()),
                    true,
                )
            })?;
            if file_type.is_dir() {
                visit(&path, paths)?;
            } else if file_type.is_file()
                && path
                    .file_name()
                    .and_then(|name| name.to_str())
                    .is_some_and(|name| name.ends_with(".scaffold.jsonl"))
            {
                paths.push(path);
            }
        }
        Ok(())
    }
    let mut paths = Vec::new();
    visit(root, &mut paths)?;
    Ok(paths)
}
