//! Agent-facing enrichment request bundles built from shared pending selection.

use std::{fs, path::Path};

use elements_schema::{Annotation, Element};
use serde::Serialize;

use crate::{
    DatasetContext,
    enrich_selection::{self, EnrichmentCoverage, PendingOptions},
};

const COMPACT_DEP_CAP: usize = 10;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum SourceMode {
    None,
    Docstring,
    Excerpt,
    #[default]
    Full,
}

impl SourceMode {
    const fn name(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::Docstring => "docstring",
            Self::Excerpt => "excerpt",
            Self::Full => "full",
        }
    }
}

#[derive(Clone, Debug)]
pub struct RequestOptions {
    pub selection: PendingOptions,
    pub source: SourceMode,
    /// Distinguishes an explicit `full` override from the compact default.
    pub source_explicit: bool,
    pub excerpt_lines: usize,
    pub max_dependencies: Option<usize>,
    pub max_reverse_dependencies: Option<usize>,
    pub token_budget: Option<usize>,
    pub compact: bool,
}

impl Default for RequestOptions {
    fn default() -> Self {
        let selection = PendingOptions {
            status: enrich_selection::CoverageFilter::All,
            ..PendingOptions::default()
        };
        Self {
            selection,
            source: SourceMode::Full,
            source_explicit: false,
            excerpt_lines: 80,
            max_dependencies: None,
            max_reverse_dependencies: None,
            token_budget: None,
            compact: false,
        }
    }
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RequestProvenance {
    pub scaffold_path: String,
    pub annotation_path: String,
    pub coverage_mode: &'static str,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct RequestBundle {
    pub scaffold_record: Element,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub enrichment_record: Option<Annotation>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub source_text: String,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source_mode: Option<&'static str>,
    pub dependencies: Vec<String>,
    pub reverse_dependencies: Vec<String>,
    pub coverage_status: EnrichmentCoverage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<&'static str>,
    pub provenance: RequestProvenance,
    pub instructions: Vec<&'static str>,
}

/// Generate deterministic, bounded enrichment context from the shared selector.
#[must_use]
pub fn request(context: &DatasetContext, options: &RequestOptions) -> Vec<RequestBundle> {
    let mut selection = options.selection.clone();
    selection.summary_only = false;
    let selected = enrich_selection::pending(context, &selection);
    let dependency_cap = options
        .max_dependencies
        .or(options.compact.then_some(COMPACT_DEP_CAP));
    let reverse_cap = options
        .max_reverse_dependencies
        .or(options.compact.then_some(COMPACT_DEP_CAP));
    let source_mode = if options.compact && !options.source_explicit {
        SourceMode::None
    } else {
        options.source
    };
    let root = context
        .repository_root
        .as_deref()
        .unwrap_or(&context.artifact_root);
    let mut bundles = selected.entries.into_iter().map(|entry| {
        let id = entry.record.common.id.clone();
        let mut dependencies = context.model.dependencies_from(&id).into_iter().map(|edge| edge.target.clone()).collect::<Vec<_>>();
        let mut reverse_dependencies = context.model.dependencies_to(&id).into_iter().map(|edge| edge.source.clone()).collect::<Vec<_>>();
        dependencies.sort(); dependencies.dedup(); reverse_dependencies.sort(); reverse_dependencies.dedup();
        truncate(&mut dependencies, dependency_cap); truncate(&mut reverse_dependencies, reverse_cap);
        let source_text = read_source(root, &entry.record, source_mode, options.excerpt_lines);
        let scaffold_record = if options.compact { compact(entry.record) } else { entry.record };
        RequestBundle {
            enrichment_record: context.overlay.annotation_for(&id).cloned(),
            source_text,
            source_mode: (source_mode != SourceMode::Full).then_some(source_mode.name()),
            dependencies, reverse_dependencies, coverage_status: entry.coverage,
            missing_fields: entry.missing_fields,
            provenance: RequestProvenance {
                scaffold_path: context.dataset_path.display().to_string(),
                annotation_path: context.annotation_path.display().to_string(),
                coverage_mode: "direct_annotation",
            },
            instructions: vec![
                "Return an annotation keyed by scaffold_record.id.",
                "Preserve canonical facts; enrich only semantic annotation fields.",
                "Complete coverage requires summary, ai.architectural_layer, and ai.confidence > 0.",
            ],
            scaffold_record,
        }
    }).collect::<Vec<_>>();
    apply_token_budget(&mut bundles, options.token_budget);
    bundles
}

fn compact(mut element: Element) -> Element {
    element.tags.clear();
    element.warnings.clear();
    element.top_level_symbols.clear();
    element.exports.clear();
    element.classes.clear();
    element.functions.clear();
    element
}

fn read_source(root: &Path, element: &Element, mode: SourceMode, lines: usize) -> String {
    if mode == SourceMode::None {
        return String::new();
    }
    let Some(locator) = &element.semantic_locator else {
        return String::new();
    };
    if locator.repo_relative_path.is_empty() {
        return String::new();
    }
    // Semantic locators are artifact-controlled input. Resolve both ends before
    // reading so `..`, absolute paths, and symlinks cannot escape the repository.
    let Ok(canonical_root) = root.canonicalize() else {
        return String::new();
    };
    let Ok(source_path) = root.join(&locator.repo_relative_path).canonicalize() else {
        return String::new();
    };
    if !source_path.starts_with(&canonical_root) {
        return String::new();
    }
    let Ok(content) = fs::read_to_string(source_path) else {
        return String::new();
    };
    match mode {
        SourceMode::None => String::new(),
        SourceMode::Full => content,
        SourceMode::Excerpt => content.lines().take(lines).collect::<Vec<_>>().join("\n"),
        SourceMode::Docstring => leading_comment(&content),
    }
}

fn leading_comment(content: &str) -> String {
    let mut result = Vec::new();
    for line in content.lines() {
        let trimmed = line.trim();
        if trimmed.is_empty() || trimmed.starts_with("//") {
            result.push(line);
        } else if !result.is_empty() {
            break;
        } else {
            return String::new();
        }
    }
    result.join("\n")
}

fn truncate(values: &mut Vec<String>, cap: Option<usize>) {
    if let Some(cap) = cap.filter(|cap| *cap > 0) {
        values.truncate(cap);
    }
}

fn apply_token_budget(bundles: &mut [RequestBundle], budget: Option<usize>) {
    let Some(budget) = budget.filter(|budget| *budget > 0) else {
        return;
    };
    let target = budget.saturating_mul(4);
    let mut size = estimate(bundles);
    for bundle in bundles.iter_mut() {
        if size <= target {
            break;
        }
        size = size.saturating_sub(bundle.source_text.len());
        bundle.source_text.clear();
    }
    trim_context(bundles, target, &mut size, true);
    trim_context(bundles, target, &mut size, false);
}

fn estimate(bundles: &[RequestBundle]) -> usize {
    bundles
        .iter()
        .map(|bundle| {
            500 + bundle.source_text.len()
                + bundle
                    .dependencies
                    .iter()
                    .chain(&bundle.reverse_dependencies)
                    .map(|id| id.len() + 4)
                    .sum::<usize>()
        })
        .sum()
}
fn trim_context(bundles: &mut [RequestBundle], target: usize, size: &mut usize, reverse: bool) {
    while *size > target {
        let mut trimmed = false;
        for bundle in bundles.iter_mut() {
            if *size <= target {
                break;
            }
            let values = if reverse {
                &mut bundle.reverse_dependencies
            } else {
                &mut bundle.dependencies
            };
            if let Some(value) = values.pop() {
                *size = size.saturating_sub(value.len() + 4);
                trimmed = true;
            }
        }
        if !trimmed {
            break;
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::enrich_selection::{CoverageFilter, EnrichmentScope};
    use std::fs;

    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        fs::create_dir(root.path().join("src")).unwrap();
        fs::write(root.path().join("src/a.rs"), "// docs\nfn a() {}\n").unwrap();
        let dataset = root.path().join("elements.scaffold.jsonl");
        fs::write(&dataset, concat!(
            "{\"record_type\":\"element\",\"id\":\"a\",\"kind\":\"file\",\"language\":\"rust\",\"tags\":[\"bulky\"],\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/a.rs\"},\"top_level_symbols\":[\"a\"]}\n",
            "{\"record_type\":\"element\",\"id\":\"b\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/b.rs\"}}\n",
            "{\"record_type\":\"dependency\",\"id\":\"d\",\"source\":\"a\",\"target\":\"b\",\"kind\":\"import\"}\n"
        )).unwrap();
        fs::write(root.path().join("elements.annotations.jsonl"), "{\"id\":\"b\",\"summary\":\"done\",\"ai\":{\"architectural_layer\":\"domain\",\"confidence\":0.9}}\n").unwrap();
        let context = DatasetContext::load(Some(&dataset), root.path()).unwrap();
        (root, context)
    }

    #[test]
    fn full_and_pending_modes_have_stable_context_and_provenance() {
        let (_root, context) = fixture();
        let all = request(
            &context,
            &RequestOptions {
                selection: PendingOptions {
                    status: CoverageFilter::All,
                    ..PendingOptions::default()
                },
                source: SourceMode::Docstring,
                ..RequestOptions::default()
            },
        );
        assert_eq!(all.len(), 2);
        assert_eq!(all[0].scaffold_record.common.id, "a");
        assert_eq!(all[0].source_text, "// docs");
        assert_eq!(all[0].dependencies, ["b"]);
        assert_eq!(all[1].reverse_dependencies, ["a"]);
        assert_eq!(all[1].coverage_status, EnrichmentCoverage::Complete);
        assert_eq!(all[0].provenance.coverage_mode, "direct_annotation");
        assert_eq!(all[0].instructions.len(), 3);
    }

    #[test]
    fn compact_pending_and_budget_remove_context_in_go_priority_order() {
        let (_root, context) = fixture();
        let options = RequestOptions {
            compact: true,
            token_budget: Some(1),
            selection: PendingOptions {
                scope: EnrichmentScope::Production,
                status: CoverageFilter::Pending,
                ..PendingOptions::default()
            },
            ..RequestOptions::default()
        };
        let bundles = request(&context, &options);
        assert_eq!(bundles.len(), 1);
        assert_eq!(bundles[0].source_mode, Some("none"));
        assert!(bundles[0].scaffold_record.tags.is_empty());
        assert!(bundles[0].dependencies.is_empty());
        assert!(bundles[0].reverse_dependencies.is_empty());
    }

    #[test]
    fn source_capture_rejects_paths_outside_repository() {
        let root = tempfile::tempdir().unwrap();
        let repository = root.path().join("repo");
        fs::create_dir(&repository).unwrap();
        fs::write(root.path().join("secret.txt"), "outside secret").unwrap();

        let element: Element = serde_json::from_str(
            r#"{"record_type":"element","id":"escape","kind":"file","language":"rust","semantic_locator":{"kind":"file","repo_relative_path":"../secret.txt"}}"#,
        )
        .unwrap();
        assert!(read_source(&repository, &element, SourceMode::Full, 10).is_empty());
    }

    #[cfg(unix)]
    #[test]
    fn source_capture_rejects_symlink_escape() {
        use std::os::unix::fs::symlink;

        let root = tempfile::tempdir().unwrap();
        let repository = root.path().join("repo");
        fs::create_dir(&repository).unwrap();
        fs::write(root.path().join("secret.txt"), "outside secret").unwrap();
        symlink(root.path().join("secret.txt"), repository.join("linked.rs")).unwrap();

        let element: Element = serde_json::from_str(
            r#"{"record_type":"element","id":"escape","kind":"file","language":"rust","semantic_locator":{"kind":"file","repo_relative_path":"linked.rs"}}"#,
        )
        .unwrap();
        assert!(read_source(&repository, &element, SourceMode::Full, 10).is_empty());
    }
}
