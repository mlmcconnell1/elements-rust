//! Deterministic enrichment coverage, pending selection, and prioritization.

use std::collections::BTreeSet;

use elements_schema::{Annotation, Element, ElementKind};
use serde::Serialize;

use crate::{DatasetContext, ErrorKind, MachineError};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "kebab-case")]
pub enum EnrichmentScope {
    #[default]
    Production,
    Files,
    Packages,
    ProductionPackages,
    All,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum CoverageFilter {
    All,
    #[default]
    Pending,
    Missing,
    Partial,
}

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum EnrichmentCoverage {
    #[default]
    Missing,
    Partial,
    Complete,
}

#[derive(Clone, Debug, Default)]
pub struct PendingOptions {
    pub scope: EnrichmentScope,
    pub status: CoverageFilter,
    pub ids: BTreeSet<String>,
    pub path_prefix: String,
    pub language: String,
    pub kind: Option<ElementKind>,
    pub limit: Option<usize>,
    /// Summary mode intentionally ignores status and limit, matching Go.
    pub summary_only: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct CoverageStatus {
    pub coverage: EnrichmentCoverage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<&'static str>,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PendingEntry {
    pub record: Element,
    pub coverage: EnrichmentCoverage,
    #[serde(skip_serializing_if = "Vec::is_empty")]
    pub missing_fields: Vec<&'static str>,
    pub scope: EnrichmentScope,
    pub coverage_mode: &'static str,
    pub priority: f64,
    pub fan_in: usize,
    pub fan_out: usize,
    pub reason: String,
}

#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct PendingSummary {
    pub total: usize,
    pub complete: usize,
    pub partial: usize,
    pub missing: usize,
    pub pct_complete: f64,
    pub scope: EnrichmentScope,
    pub kinds: Vec<String>,
    pub coverage_mode: &'static str,
    pub direct_complete: usize,
    pub inherited_complete: usize,
    pub architectural_node_total: usize,
    pub architectural_node_complete: usize,
}

impl Default for PendingSummary {
    fn default() -> Self {
        Self {
            scope: EnrichmentScope::Production,
            coverage_mode: "direct_annotation",
            ..Self::empty()
        }
    }
}

impl PendingSummary {
    const fn empty() -> Self {
        Self {
            total: 0,
            complete: 0,
            partial: 0,
            missing: 0,
            pct_complete: 0.0,
            scope: EnrichmentScope::Production,
            kinds: Vec::new(),
            coverage_mode: "direct_annotation",
            direct_complete: 0,
            inherited_complete: 0,
            architectural_node_total: 0,
            architectural_node_complete: 0,
        }
    }
}

#[derive(Clone, Debug, Default, PartialEq, Serialize)]
pub struct PendingResponse {
    pub entries: Vec<PendingEntry>,
    pub summary: PendingSummary,
}

/// Direct annotation completeness; inherited overlay values never count.
#[must_use]
pub fn coverage(annotation: Option<&Annotation>) -> CoverageStatus {
    let Some(annotation) = annotation else {
        return CoverageStatus {
            coverage: EnrichmentCoverage::Missing,
            missing_fields: vec![],
        };
    };
    let has_any = !annotation.summary.is_empty()
        || !annotation.responsibilities.is_empty()
        || !annotation.ai.architectural_layer.is_empty()
        || annotation.ai.entry_point_score != 0.0
        || annotation.ai.risk_score != 0.0
        || annotation.ai.confidence != 0.0
        || !annotation.ai.notes.is_empty()
        || !annotation.tags.is_empty()
        || !annotation.owners.is_empty()
        || !annotation.last_analyzed_at.is_empty();
    if !has_any {
        return CoverageStatus {
            coverage: EnrichmentCoverage::Missing,
            missing_fields: vec![],
        };
    }
    if !annotation.summary.is_empty()
        && !annotation.ai.architectural_layer.is_empty()
        && annotation.ai.confidence > 0.0
    {
        return CoverageStatus {
            coverage: EnrichmentCoverage::Complete,
            missing_fields: vec![],
        };
    }
    let mut missing_fields = Vec::new();
    if annotation.summary.is_empty() {
        missing_fields.push("summary");
    }
    if annotation.ai.architectural_layer.is_empty() {
        missing_fields.push("layer");
    }
    if annotation.ai.confidence <= 0.0 {
        missing_fields.push("confidence");
    }
    CoverageStatus {
        coverage: EnrichmentCoverage::Partial,
        missing_fields,
    }
}

/// Select and rank enrichment candidates using the loaded model and direct sidecar.
#[must_use]
pub fn pending(context: &DatasetContext, options: &PendingOptions) -> PendingResponse {
    let scope = inferred_scope(context, options);
    let scoped = context
        .model
        .elements()
        .filter(|element| matches_options(context, element, options, scope))
        .collect::<Vec<_>>();
    let summary = summarize(context, &scoped, scope);
    if options.summary_only {
        return PendingResponse {
            entries: vec![],
            summary,
        };
    }
    let candidates = scoped
        .into_iter()
        .filter_map(|element| {
            let state = coverage(context.overlay.annotation_for(&element.common.id));
            let selected = match options.status {
                CoverageFilter::All => true,
                CoverageFilter::Pending => state.coverage != EnrichmentCoverage::Complete,
                CoverageFilter::Missing => state.coverage == EnrichmentCoverage::Missing,
                CoverageFilter::Partial => state.coverage == EnrichmentCoverage::Partial,
            };
            selected.then_some((element, state))
        })
        .collect::<Vec<_>>();
    let max_centrality = candidates
        .iter()
        .map(|(element, _)| centrality(context, &element.common.id))
        .max()
        .unwrap_or(0);
    let mut entries = candidates
        .into_iter()
        .map(|(element, state)| {
            let fan_in = context.model.dependencies_to(&element.common.id).len();
            let fan_out = context.model.dependencies_from(&element.common.id).len();
            let priority = priority(state.coverage, fan_in, fan_out, max_centrality);
            PendingEntry {
                record: element.clone(),
                coverage: state.coverage,
                missing_fields: state.missing_fields,
                scope,
                coverage_mode: "direct_annotation",
                priority,
                fan_in,
                fan_out,
                reason: reason(state.coverage, fan_in, fan_out),
            }
        })
        .collect::<Vec<_>>();
    entries.sort_by(|left, right| {
        right
            .priority
            .total_cmp(&left.priority)
            .then_with(|| left.record.common.id.cmp(&right.record.common.id))
    });
    if let Some(limit) = options.limit.filter(|limit| *limit > 0) {
        entries.truncate(limit);
    }
    PendingResponse { entries, summary }
}

/// Raw scaffold JSONL for the selected entries, in deterministic selection order.
///
/// # Errors
/// Returns an internal machine error if a canonical element cannot serialize.
pub fn pending_jsonl(response: &PendingResponse) -> Result<Vec<String>, MachineError> {
    response
        .entries
        .iter()
        .map(|entry| {
            serde_json::to_string(&entry.record).map_err(|error| {
                MachineError::new(
                    ErrorKind::Internal,
                    format!("serialize enrichment candidate: {error}"),
                    false,
                )
            })
        })
        .collect()
}

#[allow(clippy::cast_precision_loss)]
fn summarize(
    context: &DatasetContext,
    elements: &[&Element],
    scope: EnrichmentScope,
) -> PendingSummary {
    let mut result = PendingSummary {
        total: elements.len(),
        scope,
        ..PendingSummary::empty()
    };
    let mut kinds = BTreeSet::new();
    for element in elements {
        kinds.insert(kind_name(element.kind));
        let state = coverage(context.overlay.annotation_for(&element.common.id)).coverage;
        let architectural = matches!(
            element.kind,
            ElementKind::File
                | ElementKind::Package
                | ElementKind::Module
                | ElementKind::CrateTarget
        );
        if architectural {
            result.architectural_node_total += 1;
        }
        match state {
            EnrichmentCoverage::Complete => {
                result.complete += 1;
                result.direct_complete += 1;
                if architectural {
                    result.architectural_node_complete += 1;
                }
            }
            EnrichmentCoverage::Partial => result.partial += 1,
            EnrichmentCoverage::Missing => result.missing += 1,
        }
    }
    result.kinds = kinds.into_iter().collect();
    if result.total > 0 {
        result.pct_complete = result.complete as f64 / result.total as f64 * 100.0;
    }
    result
}

fn inferred_scope(context: &DatasetContext, options: &PendingOptions) -> EnrichmentScope {
    if options.scope != EnrichmentScope::Production
        || options.kind.is_some()
        || options.ids.is_empty()
    {
        return options.scope;
    }
    let mut kinds = context
        .model
        .elements()
        .filter(|element| {
            options
                .ids
                .iter()
                .any(|id| id == &element.common.id || strip_legacy(id) == path(element))
        })
        .map(|element| element.kind)
        .collect::<BTreeSet<_>>();
    if kinds.len() == 1 && kinds.pop_first() == Some(ElementKind::Package) {
        EnrichmentScope::ProductionPackages
    } else {
        options.scope
    }
}

fn matches_options(
    context: &DatasetContext,
    element: &Element,
    options: &PendingOptions,
    scope: EnrichmentScope,
) -> bool {
    let path = path(element);
    let explicit = options.ids.is_empty()
        || options
            .ids
            .iter()
            .any(|id| id == &element.common.id || strip_legacy(id) == path);
    explicit
        && (options.path_prefix.is_empty() || path.starts_with(&options.path_prefix))
        && (options.language.is_empty() || element.language == options.language)
        && options.kind.is_none_or(|kind| element.kind == kind)
        && match scope {
            EnrichmentScope::Production => {
                options.kind.is_some() || element.kind == ElementKind::File
            }
            EnrichmentScope::Files => element.kind == ElementKind::File,
            EnrichmentScope::Packages | EnrichmentScope::ProductionPackages => {
                element.kind == ElementKind::Package
            }
            EnrichmentScope::All => true,
        }
        && (!matches!(
            scope,
            EnrichmentScope::Production | EnrichmentScope::ProductionPackages
        ) || !node_nonproduction(context, element))
}

fn node_nonproduction(context: &DatasetContext, element: &Element) -> bool {
    is_test(element)
        || is_generated(element)
        || path(element).split('/').any(|part| part == "testdata")
        || (element.kind == ElementKind::Package && {
            let children = context.model.children_of_parent(&element.common.id);
            !children.is_empty()
                && children.iter().all(|relation| {
                    context
                        .model
                        .element(&relation.child)
                        .is_some_and(|child| node_nonproduction(context, child))
                })
        })
}

fn is_test(element: &Element) -> bool {
    let mut production_role = false;
    let mut test_role = false;
    let mut has_role = false;
    for tag in &element.tags {
        let Some(role) = tag.strip_prefix("cargo_role:") else {
            continue;
        };
        has_role = true;
        production_role |= matches!(role, "library" | "runtime_binary" | "build_infrastructure");
        test_role |= matches!(
            role,
            "integration_test" | "example" | "benchmark" | "fuzz_target"
        );
    }
    if has_role {
        test_role && !production_role
    } else {
        bool_extension(element, "is_test") || element.tags.iter().any(|tag| tag == "test")
    }
}
fn is_generated(element: &Element) -> bool {
    bool_extension(element, "is_generated")
        || element.origin == Some(elements_schema::Origin::Generated)
}
fn bool_extension(element: &Element, name: &str) -> bool {
    element
        .extensions
        .get(name)
        .and_then(serde_json::Value::as_bool)
        .unwrap_or(false)
}
fn path(element: &Element) -> &str {
    element.semantic_locator.as_ref().map_or("", |locator| {
        if locator.repo_relative_path.is_empty() {
            &locator.package_path
        } else {
            &locator.repo_relative_path
        }
    })
}
fn strip_legacy(value: &str) -> &str {
    value
        .strip_prefix("file:")
        .or_else(|| value.strip_prefix("package:"))
        .or_else(|| value.strip_prefix("symbol:"))
        .unwrap_or(value)
}
fn centrality(context: &DatasetContext, id: &str) -> usize {
    context.model.dependencies_to(id).len() + context.model.dependencies_from(id).len()
}
#[allow(clippy::cast_precision_loss)]
fn priority(coverage: EnrichmentCoverage, fan_in: usize, fan_out: usize, max: usize) -> f64 {
    f64::from(coverage == EnrichmentCoverage::Missing) * 0.3
        + if max == 0 {
            0.0
        } else {
            (fan_in + fan_out) as f64 / max as f64 * 0.7
        }
}
fn reason(coverage: EnrichmentCoverage, fan_in: usize, fan_out: usize) -> String {
    format!(
        "{}; fan-in={fan_in}, fan-out={fan_out}",
        if coverage == EnrichmentCoverage::Missing {
            "no enrichment"
        } else {
            "partial enrichment"
        }
    )
}
fn kind_name(kind: ElementKind) -> String {
    serde_json::to_value(kind)
        .expect("kind serializes")
        .as_str()
        .expect("kind string")
        .into()
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::fs;

    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let root = tempfile::tempdir().unwrap();
        let scaffold = root.path().join("elements.scaffold.jsonl");
        fs::write(&scaffold, concat!(
            "{\"record_type\":\"element\",\"id\":\"file:hub\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/hub.rs\"}}\n",
            "{\"record_type\":\"element\",\"id\":\"file:leaf\",\"kind\":\"file\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"src/leaf.rs\"}}\n",
            "{\"record_type\":\"element\",\"id\":\"file:test\",\"kind\":\"file\",\"language\":\"rust\",\"is_test\":true,\"semantic_locator\":{\"kind\":\"file\",\"repo_relative_path\":\"tests/test.rs\"}}\n",
            "{\"record_type\":\"element\",\"id\":\"pkg:src\",\"kind\":\"package\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"src\"}}\n",
            "{\"record_type\":\"dependency\",\"id\":\"d1\",\"source\":\"file:leaf\",\"target\":\"file:hub\",\"kind\":\"import\"}\n"
        )).unwrap();
        fs::write(root.path().join("elements.annotations.jsonl"), concat!(
            "{\"id\":\"file:leaf\",\"summary\":\"partial\"}\n",
            "{\"id\":\"pkg:src\",\"summary\":\"done\",\"ai\":{\"architectural_layer\":\"domain\",\"confidence\":0.9}}\n"
        )).unwrap();
        let context = DatasetContext::load(Some(&scaffold), root.path()).unwrap();
        (root, context)
    }

    #[test]
    fn coverage_matches_go_completeness_contract() {
        assert_eq!(coverage(None).coverage, EnrichmentCoverage::Missing);
        let empty = Annotation {
            id: "a".into(),
            ..Annotation::default()
        };
        assert_eq!(coverage(Some(&empty)).coverage, EnrichmentCoverage::Missing);
        let partial = Annotation {
            id: "a".into(),
            summary: "x".into(),
            ..Annotation::default()
        };
        assert_eq!(
            coverage(Some(&partial)).missing_fields,
            ["layer", "confidence"]
        );
    }

    #[test]
    fn scopes_summary_status_limit_and_jsonl_are_deterministic() {
        let (_root, context) = fixture();
        let result = pending(&context, &PendingOptions::default());
        assert_eq!(result.summary.total, 2);
        assert_eq!((result.summary.missing, result.summary.partial), (1, 1));
        assert_eq!(
            result
                .entries
                .iter()
                .map(|e| e.record.common.id.as_str())
                .collect::<Vec<_>>(),
            ["file:hub", "file:leaf"]
        );
        assert!(result.entries[0].priority > result.entries[1].priority);
        assert_eq!(pending_jsonl(&result).unwrap().len(), 2);

        let packages = pending(
            &context,
            &PendingOptions {
                scope: EnrichmentScope::Packages,
                summary_only: true,
                limit: Some(1),
                status: CoverageFilter::Missing,
                ..PendingOptions::default()
            },
        );
        assert!(packages.entries.is_empty());
        assert_eq!((packages.summary.total, packages.summary.complete), (1, 1));
    }

    #[test]
    fn centrality_then_id_breaks_priority_ties() {
        let (_root, context) = fixture();
        let result = pending(
            &context,
            &PendingOptions {
                scope: EnrichmentScope::All,
                status: CoverageFilter::Missing,
                ..PendingOptions::default()
            },
        );
        assert_eq!(result.entries[0].record.common.id, "file:hub");
        assert_eq!(result.entries[1].record.common.id, "file:test");
    }
}
