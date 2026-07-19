//! Task-focused, evidence-grounded architecture context retrieval.

use std::{
    collections::{BTreeMap, BTreeSet, VecDeque},
    fs,
};

use elements_core::{ArchitectureGraph, GraphEdge};
use elements_schema::{Element, ElementKind};
use serde::Serialize;
use serde_json::{Map, Value};
use sha2::{Digest, Sha256};

use crate::{
    DatasetContext, ErrorKind, MachineError,
    robot_read::{RobotFilter, filtered_ids},
};

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum ContextDirection {
    Dependencies,
    Reverse,
    #[default]
    Both,
}

#[derive(Clone, Debug)]
pub struct ContextOptions {
    pub focus: String,
    pub direction: ContextDirection,
    pub depth: usize,
    pub byte_budget: usize,
    pub resolution_byte_budget: Option<usize>,
    pub continuation_token: Option<String>,
    pub filter: RobotFilter,
}

#[derive(Debug, Serialize)]
pub struct ContextResponse {
    pub schema: &'static str,
    pub schema_version: &'static str,
    pub focus: String,
    pub original_query: String,
    pub normalization: NormalizedQuery,
    pub resolution: ContextResolution,
    pub matched_nodes: Vec<ContextNode>,
    pub context_nodes: Vec<ContextNode>,
    pub boundaries: Vec<Boundary>,
    pub budget: ContextBudget,
    pub continuation_token: Option<String>,
    pub truncated: bool,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContextNode {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub display_name: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(skip_serializing_if = "String::is_empty")]
    pub layer: String,
    pub tags: Vec<String>,
    pub annotation_provenance: Value,
    pub graph_distance: usize,
    pub score: i64,
    pub inclusion_reasons: Vec<String>,
    pub anchor_evidence: Option<AnchorEvidence>,
    pub strongest_dependencies: Vec<ContextDependency>,
    pub strongest_reverse_dependencies: Vec<ContextDependency>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContextDependency {
    pub id: String,
    pub path: String,
    pub kind: String,
    pub confidence: f64,
}

#[derive(Clone, Debug, Serialize)]
pub struct Boundary {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub reason: String,
}

#[derive(Debug, Serialize)]
pub struct ContextBudget {
    pub byte_budget: usize,
    pub total_ranked_nodes: usize,
    pub returned_nodes: usize,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ConfidenceClass {
    Strong,
    Ambiguous,
    Weak,
}

#[derive(Clone, Debug, Serialize)]
pub struct ContextResolution {
    pub resolver_version: &'static str,
    pub confidence: ConfidenceClass,
    pub ambiguous: bool,
    pub selection_mode: SelectionMode,
    pub selected_anchor_ids: Vec<String>,
    pub candidates: Vec<ResolutionCandidate>,
    pub decision_evidence: ConfidenceEvidence,
    pub follow_up_guidance: Vec<String>,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SelectionMode {
    None,
    Single,
    Multi,
}

#[derive(Clone, Debug, Serialize)]
pub struct ConfidenceEvidence {
    pub matched_salient_terms: usize,
    pub total_salient_terms: usize,
    pub coverage_basis_points: u16,
    pub top_score: i64,
    pub runner_up_score: Option<i64>,
    pub separation_basis_points: u16,
    pub exact_locator_match: bool,
    pub high_specificity_field: bool,
    pub rare_specific_match: bool,
    pub multi_anchor_union_coverage_basis_points: u16,
    pub thresholds_met: Vec<&'static str>,
    pub thresholds_missed: Vec<&'static str>,
}

#[derive(Clone, Debug, Serialize)]
pub struct ResolutionCandidate {
    pub id: String,
    pub kind: ElementKind,
    pub path: String,
    pub summary: String,
    pub layer: String,
    pub evidence: AnchorEvidence,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct NormalizedQuery {
    pub version: &'static str,
    pub original: String,
    pub terms: Vec<String>,
    pub phrases: Vec<String>,
    pub protected_terms: Vec<ProtectedTerm>,
    pub ignored_terms: Vec<IgnoredTerm>,
    pub downweighted_terms: Vec<DownweightedTerm>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ProtectedTerm {
    pub value: String,
    pub kind: ProtectedTermKind,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ProtectedTermKind {
    ExactId,
    Path,
    Locator,
    NamespacedTag,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct IgnoredTerm {
    pub value: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct DownweightedTerm {
    pub value: String,
    pub reason: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct AnchorEvidence {
    pub total_score: i64,
    pub matched_terms: Vec<String>,
    pub unmatched_terms: Vec<String>,
    pub matched_fields: Vec<String>,
    pub exact_matches: Vec<String>,
    pub protected_matches: Vec<String>,
    pub term_rarity: Vec<TermRarity>,
    pub tie_break_reason: &'static str,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct TermRarity {
    pub term: String,
    pub document_frequency: usize,
    pub score_multiplier: i64,
}

#[derive(Clone, Debug)]
pub struct ResolvedAnchor<'a> {
    pub element: &'a Element,
    pub evidence: AnchorEvidence,
}

const CONTEXT_SCHEMA: &str = "robot.context";
const CONTEXT_SCHEMA_VERSION: &str = "1.2";
pub const QUERY_NORMALIZATION_VERSION: &str = "1.1";
pub const ANCHOR_RESOLVER_VERSION: &str = "1.2";

const STOP_WORDS: &[&str] = &[
    "a", "an", "and", "for", "in", "of", "on", "please", "the", "to", "with",
];

const GENERIC_TASK_TERMS: &[&str] = &["change", "implement", "review", "update"];

/// Normalize ordinary task prose without weakening exact architecture locators.
#[must_use]
pub fn normalize_query(query: &str) -> NormalizedQuery {
    let (unquoted, mut phrases) = extract_phrases(query);
    let mut terms = Vec::new();
    let mut protected_terms = Vec::new();
    let mut ignored_terms = Vec::new();
    let mut downweighted_terms = Vec::new();
    for raw in unquoted.split_whitespace() {
        let trimmed = raw.trim_matches(|c: char| {
            c.is_ascii_punctuation() && !matches!(c, '/' | '\\' | ':' | '#' | '.' | '-' | '_')
        });
        if trimmed.is_empty() {
            continue;
        }
        if let Some(kind) = protected_kind(trimmed) {
            protected_terms.push(ProtectedTerm {
                value: trimmed.to_owned(),
                kind,
            });
            continue;
        }
        for token in split_compound(trimmed) {
            let lower = token.to_lowercase();
            if STOP_WORDS.binary_search(&lower.as_str()).is_ok() {
                ignored_terms.push(IgnoredTerm {
                    value: lower,
                    reason: "stop_word_v1",
                });
            } else {
                let normalized = normalize_variant(&lower);
                if GENERIC_TASK_TERMS
                    .binary_search(&normalized.as_str())
                    .is_ok()
                {
                    downweighted_terms.push(DownweightedTerm {
                        value: normalized.clone(),
                        reason: "generic_task_term_v1",
                    });
                }
                terms.push(normalized);
            }
        }
    }
    terms.sort();
    terms.dedup();
    phrases.sort();
    phrases.dedup();
    protected_terms.sort_by(|a, b| a.value.cmp(&b.value));
    protected_terms.dedup();
    ignored_terms.sort_by(|a, b| a.value.cmp(&b.value));
    ignored_terms.dedup();
    downweighted_terms.sort_by(|a, b| a.value.cmp(&b.value));
    downweighted_terms.dedup();
    NormalizedQuery {
        version: QUERY_NORMALIZATION_VERSION,
        original: query.to_owned(),
        terms,
        phrases,
        protected_terms,
        ignored_terms,
        downweighted_terms,
    }
}

fn split_compound(value: &str) -> Vec<String> {
    let mut tokens = Vec::new();
    let mut current = String::new();
    let characters = value.chars().collect::<Vec<_>>();
    for (index, character) in characters.iter().copied().enumerate() {
        if !character.is_alphanumeric() {
            if !current.is_empty() {
                tokens.push(std::mem::take(&mut current));
            }
            continue;
        }
        let previous = index.checked_sub(1).and_then(|i| characters.get(i));
        let next = characters.get(index + 1);
        let next_next = characters.get(index + 2);
        let camel_boundary = character.is_uppercase()
            && !current.is_empty()
            && (previous.is_some_and(|c| c.is_lowercase())
                || (previous.is_some_and(|c| c.is_uppercase())
                    && next.is_some_and(|c| c.is_lowercase())
                    && next_next.is_some_and(|c| c.is_lowercase())));
        if camel_boundary {
            tokens.push(std::mem::take(&mut current));
        }
        current.push(character);
    }
    if !current.is_empty() {
        tokens.push(current);
    }
    tokens
}

/// Resolve bounded architecture anchors using explicit evidence weights.
///
/// Complexity is `O(elements * query_terms * searchable_fields)` with one
/// repository document-frequency pass. At most 64 candidates are returned.
#[must_use]
pub fn resolve_anchors<'a>(
    ctx: &'a DatasetContext,
    query: &NormalizedQuery,
) -> Vec<ResolvedAnchor<'a>> {
    resolve_eligible_anchors(ctx, query, None)
}

#[allow(clippy::too_many_lines)] // scoring keeps all evidence channels in one deterministic pass
fn resolve_eligible_anchors<'a>(
    ctx: &'a DatasetContext,
    query: &NormalizedQuery,
    allowed: Option<&BTreeSet<String>>,
) -> Vec<ResolvedAnchor<'a>> {
    let elements = ctx
        .model
        .elements()
        .filter(|element| {
            matches!(
                element.kind,
                ElementKind::File | ElementKind::Package | ElementKind::CrateTarget
            )
        })
        .filter(|element| allowed.is_none_or(|ids| ids.contains(&element.common.id)))
        .collect::<Vec<_>>();
    let mut frequency = BTreeMap::<String, usize>::new();
    for term in &query.terms {
        frequency.insert(
            term.clone(),
            elements
                .iter()
                .filter(|element| {
                    fields(ctx, element)
                        .iter()
                        .any(|(_, value, _)| contains_term(value, term))
                })
                .count(),
        );
    }
    let mut resolved = elements
        .into_iter()
        .filter_map(|element| {
            let searchable = fields(ctx, element);
            let mut score = 0_i64;
            let mut matched_terms = Vec::new();
            let mut matched_fields = BTreeSet::new();
            let mut exact_matches = Vec::new();
            let mut protected_matches = Vec::new();
            let mut term_rarity = Vec::new();
            for term in &query.terms {
                let mut best = 0;
                for (field, value, weight) in &searchable {
                    if contains_term(value, term) {
                        best = best.max(*weight);
                        matched_fields.insert((*field).to_owned());
                        if value.eq_ignore_ascii_case(term) {
                            exact_matches.push(term.clone());
                            best += 80;
                        }
                    }
                }
                if best > 0 {
                    let document_frequency = frequency.get(term).copied().unwrap_or(1);
                    let rarity = 1 + elements_len_bucket(document_frequency);
                    score += best * rarity;
                    matched_terms.push(term.clone());
                    term_rarity.push(TermRarity {
                        term: term.clone(),
                        document_frequency,
                        score_multiplier: rarity,
                    });
                }
            }
            for protected in &query.protected_terms {
                if searchable
                    .iter()
                    .any(|(_, value, _)| value == &protected.value)
                {
                    protected_matches.push(protected.value.clone());
                    matched_fields.insert("protected".into());
                    score += 10_000;
                }
            }
            for phrase in &query.phrases {
                if searchable
                    .iter()
                    .any(|(_, value, _)| value.contains(phrase))
                {
                    exact_matches.push(phrase.clone());
                    matched_fields.insert("quoted_phrase".into());
                    score += 1_000;
                }
            }
            if score == 0 {
                return None;
            }
            let unmatched_terms = query
                .terms
                .iter()
                .filter(|term| !matched_terms.contains(term))
                .cloned()
                .collect();
            Some(ResolvedAnchor {
                element,
                evidence: AnchorEvidence {
                    total_score: score,
                    matched_terms,
                    unmatched_terms,
                    matched_fields: matched_fields.into_iter().collect(),
                    exact_matches,
                    protected_matches,
                    term_rarity,
                    tie_break_reason: "score_desc_then_canonical_id",
                },
            })
        })
        .collect::<Vec<_>>();
    resolved.sort_by(|a, b| {
        b.evidence
            .total_score
            .cmp(&a.evidence.total_score)
            .then(a.element.common.id.cmp(&b.element.common.id))
    });
    resolved.truncate(64);
    resolved
}

fn diversify_candidates(
    candidates: Vec<ResolvedAnchor<'_>>,
    limit: usize,
) -> Vec<ResolvedAnchor<'_>> {
    let mut selected = Vec::new();
    let mut deferred = Vec::new();
    let mut signatures = BTreeSet::new();
    for candidate in candidates {
        let exact = !candidate.evidence.protected_matches.is_empty()
            || !candidate.evidence.exact_matches.is_empty();
        let candidate_path = path(candidate.element);
        let subsystem = candidate_path.split('/').next().unwrap_or(&candidate_path);
        let signature = (
            format!("{:?}", candidate.element.kind),
            subsystem.to_owned(),
        );
        if exact || signatures.insert(signature) {
            selected.push(candidate);
        } else {
            deferred.push(candidate);
        }
    }
    selected.extend(deferred);
    selected.truncate(limit);
    selected
}

fn displayed_candidates<'a>(
    candidates: &[ResolvedAnchor<'a>],
    selected_ids: &[String],
) -> Vec<ResolvedAnchor<'a>> {
    let mut displayed = selected_ids
        .iter()
        .filter_map(|id| {
            candidates
                .iter()
                .find(|candidate| candidate.element.common.id == *id)
                .cloned()
        })
        .collect::<Vec<_>>();
    for candidate in diversify_candidates(candidates.to_vec(), 3) {
        if displayed
            .iter()
            .all(|shown| shown.element.common.id != candidate.element.common.id)
        {
            displayed.push(candidate);
        }
        if displayed.len() == 3 {
            break;
        }
    }
    displayed
}

fn elements_len_bucket(frequency: usize) -> i64 {
    match frequency {
        0 | 1 => 4,
        2 => 3,
        3..=5 => 2,
        6..=10 => 1,
        _ => 0,
    }
}

fn contains_term(value: &str, term: &str) -> bool {
    value
        .to_lowercase()
        .split(|c: char| !c.is_alphanumeric() && c != '_')
        .any(|token| normalize_variant(token) == term || token == term)
}

fn fields<'a>(ctx: &'a DatasetContext, element: &'a Element) -> Vec<(&'static str, String, i64)> {
    let mut values = vec![
        ("canonical_id", element.common.id.clone(), 120),
        ("path", path(element), 100),
        ("name", element.name.clone(), 90),
        ("native_tags", element.tags.join(" "), 75),
        ("native_summary", element.summary.clone(), 35),
    ];
    if let Some(projection) = ctx.overlay.projection_for(&element.common.id) {
        values.extend([
            ("annotation_tags", projection.tags.join(" "), 80),
            (
                "responsibilities",
                projection.responsibilities.join(" "),
                70,
            ),
            ("annotation_summary", projection.summary.clone(), 40),
            (
                "architectural_layer",
                projection.ai.architectural_layer.clone(),
                65,
            ),
        ]);
    }
    values
}

#[allow(clippy::too_many_lines)] // threshold evidence and the decision must be built atomically
fn confidence_policy(
    ctx: &DatasetContext,
    candidates: &[ResolvedAnchor<'_>],
    query: &NormalizedQuery,
) -> ContextResolution {
    let top = &candidates[0];
    let exact = !top.evidence.protected_matches.is_empty();
    let runner_up_score = candidates.get(1).map(|second| second.evidence.total_score);
    let separation_basis_points = runner_up_score.map_or(10_000, |runner_up| {
        if top.evidence.total_score <= 0 {
            0
        } else {
            u16::try_from(
                (top.evidence.total_score.saturating_sub(runner_up).max(0) * 10_000)
                    / top.evidence.total_score,
            )
            .unwrap_or(10_000)
        }
    });
    let high_signal = top.evidence.matched_fields.iter().any(|field| {
        matches!(
            field.as_str(),
            "canonical_id"
                | "path"
                | "name"
                | "native_tags"
                | "annotation_tags"
                | "responsibilities"
                | "architectural_layer"
        )
    });
    let downweighted = query
        .downweighted_terms
        .iter()
        .map(|term| term.value.as_str())
        .collect::<BTreeSet<_>>();
    let salient_terms = query
        .terms
        .iter()
        .filter(|term| !downweighted.contains(term.as_str()))
        .collect::<Vec<_>>();
    let matched_salient_terms = salient_terms
        .iter()
        .filter(|term| top.evidence.matched_terms.contains(term))
        .count();
    let coverage_basis_points = if salient_terms.is_empty() {
        0
    } else {
        u16::try_from((matched_salient_terms * 10_000) / salient_terms.len()).unwrap_or(10_000)
    };
    let specific_field_count = top
        .evidence
        .matched_fields
        .iter()
        .filter(|field| {
            matches!(
                field.as_str(),
                "canonical_id"
                    | "path"
                    | "name"
                    | "native_tags"
                    | "annotation_tags"
                    | "responsibilities"
                    | "architectural_layer"
            )
        })
        .count();
    let rare_specific = high_signal
        && top.evidence.term_rarity.iter().any(|term| {
            !downweighted.contains(term.term.as_str())
                && (term.score_multiplier >= 4
                    || (term.score_multiplier >= 2 && specific_field_count >= 3))
        });
    let separated = separation_basis_points >= 3_000;
    let covered = coverage_basis_points >= 6_000;
    let enough_terms = matched_salient_terms >= 2 || (matched_salient_terms == 1 && rare_specific);
    let mut thresholds_met = Vec::new();
    let mut thresholds_missed = Vec::new();
    for (met, label) in [
        (exact, "exact_locator"),
        (high_signal, "high_specificity_field"),
        (covered, "salient_coverage_gte_60pct"),
        (enough_terms, "two_terms_or_one_rare_specific"),
        (separated, "score_separation_gte_30pct"),
    ] {
        if met {
            thresholds_met.push(label);
        } else {
            thresholds_missed.push(label);
        }
    }
    let multi_anchors = if exact {
        Vec::new()
    } else {
        safe_multi_anchors(candidates, &salient_terms)
    };
    let multi_union_terms = multi_anchors
        .iter()
        .flat_map(|candidate| candidate.evidence.matched_terms.iter())
        .filter(|term| {
            salient_terms
                .iter()
                .any(|salient| salient.as_str() == term.as_str())
        })
        .collect::<BTreeSet<_>>()
        .len();
    let multi_union_coverage_basis_points = if salient_terms.is_empty() {
        0
    } else {
        u16::try_from((multi_union_terms * 10_000) / salient_terms.len()).unwrap_or(10_000)
    };
    let strong_single = exact || (high_signal && covered && enough_terms && separated);
    let strong_multi = multi_anchors.len() >= 2 && multi_union_coverage_basis_points >= 8_000;
    if strong_multi {
        thresholds_met.push("multi_anchor_union_coverage_gte_80pct");
    } else {
        thresholds_missed.push("multi_anchor_union_coverage_gte_80pct");
    }
    let (confidence, selection_mode, selected_anchor_ids, guidance) = if strong_multi {
        (
            ConfidenceClass::Strong,
            SelectionMode::Multi,
            multi_anchors
                .iter()
                .map(|candidate| candidate.element.common.id.clone())
                .collect(),
            vec!["inspect selected anchors and their combined bounded graph context".into()],
        )
    } else if strong_single {
        (
            ConfidenceClass::Strong,
            SelectionMode::Single,
            vec![top.element.common.id.clone()],
            vec!["inspect selected anchor and bounded graph context".into()],
        )
    } else if candidates.get(1).is_some_and(|second| {
        second.evidence.total_score.saturating_mul(100)
            >= top.evidence.total_score.saturating_mul(70)
    }) {
        (
            ConfidenceClass::Ambiguous,
            SelectionMode::None,
            Vec::new(),
            vec![
                "retry with an exact ID, repository path, quoted phrase, or namespaced tag".into(),
            ],
        )
    } else {
        (
            ConfidenceClass::Weak,
            SelectionMode::None,
            Vec::new(),
            vec!["add a more specific architecture term; graph context was not expanded".into()],
        )
    };
    let displayed = displayed_candidates(candidates, &selected_anchor_ids);
    ContextResolution {
        resolver_version: ANCHOR_RESOLVER_VERSION,
        confidence,
        ambiguous: confidence == ConfidenceClass::Ambiguous,
        selection_mode,
        selected_anchor_ids,
        candidates: displayed
            .iter()
            .map(|candidate| ResolutionCandidate {
                id: candidate.element.common.id.clone(),
                kind: candidate.element.kind,
                path: path(candidate.element),
                summary: compact_candidate_summary(ctx, candidate.element),
                layer: ctx
                    .overlay
                    .projection_for(&candidate.element.common.id)
                    .map_or_else(String::new, |projection| {
                        projection.ai.architectural_layer.clone()
                    }),
                evidence: candidate.evidence.clone(),
            })
            .collect(),
        decision_evidence: ConfidenceEvidence {
            matched_salient_terms,
            total_salient_terms: salient_terms.len(),
            coverage_basis_points,
            top_score: top.evidence.total_score,
            runner_up_score,
            separation_basis_points,
            exact_locator_match: exact,
            high_specificity_field: high_signal,
            rare_specific_match: rare_specific,
            multi_anchor_union_coverage_basis_points: multi_union_coverage_basis_points,
            thresholds_met,
            thresholds_missed,
        },
        follow_up_guidance: guidance,
    }
}

fn compact_candidate_summary(ctx: &DatasetContext, element: &Element) -> String {
    let summary = ctx
        .overlay
        .projection_for(&element.common.id)
        .map(|projection| projection.summary.as_str())
        .filter(|summary| !summary.is_empty())
        .unwrap_or(&element.summary);
    summary.chars().take(240).collect()
}

fn safe_multi_anchors<'a>(
    candidates: &'a [ResolvedAnchor<'a>],
    salient_terms: &[&String],
) -> Vec<&'a ResolvedAnchor<'a>> {
    if salient_terms.len() < 3 || candidates.is_empty() {
        return Vec::new();
    }
    let top_score = candidates[0].evidence.total_score;
    let mut selected = Vec::new();
    let mut covered = BTreeSet::new();
    for candidate in candidates {
        let supported = candidate
            .evidence
            .matched_terms
            .iter()
            .filter(|term| {
                salient_terms
                    .iter()
                    .any(|salient| salient.as_str() == term.as_str())
            })
            .collect::<BTreeSet<_>>();
        let high_specificity = candidate.evidence.matched_fields.iter().any(|field| {
            matches!(
                field.as_str(),
                "canonical_id"
                    | "path"
                    | "name"
                    | "native_tags"
                    | "annotation_tags"
                    | "responsibilities"
                    | "architectural_layer"
            )
        });
        let adds_interpretation = supported.iter().any(|term| !covered.contains(term));
        let supported_score =
            candidate.evidence.total_score.saturating_mul(100) >= top_score.saturating_mul(40);
        if high_specificity && supported_score && adds_interpretation {
            covered.extend(supported);
            selected.push(candidate);
            if selected.len() == 3 {
                break;
            }
        }
    }
    selected
}

fn extract_phrases(query: &str) -> (String, Vec<String>) {
    let mut unquoted = String::with_capacity(query.len());
    let mut phrases = Vec::new();
    let mut current = String::new();
    let mut quoted = false;
    for character in query.chars() {
        if character == '"' {
            if quoted {
                let phrase = current.trim();
                if !phrase.is_empty() {
                    phrases.push(phrase.to_owned());
                }
                current.clear();
                quoted = false;
            } else {
                quoted = true;
                unquoted.push(' ');
            }
        } else if quoted {
            current.push(character);
        } else {
            unquoted.push(character);
        }
    }
    if quoted {
        unquoted.push_str(&current);
    }
    (unquoted, phrases)
}

fn protected_kind(value: &str) -> Option<ProtectedTermKind> {
    if value.contains('#') {
        return Some(ProtectedTermKind::Locator);
    }
    if let Some((namespace, local)) = value.split_once(':')
        && !namespace.is_empty()
        && !local.is_empty()
    {
        return Some(
            if matches!(namespace, "file" | "package" | "symbol" | "module") {
                ProtectedTermKind::ExactId
            } else {
                ProtectedTermKind::NamespacedTag
            },
        );
    }
    if value.contains('/') || value.contains('\\') {
        return Some(ProtectedTermKind::Path);
    }
    if value.contains('-') && value.contains('.') && value.chars().any(|c| c.is_ascii_digit()) {
        return Some(ProtectedTermKind::ExactId);
    }
    None
}

fn normalize_variant(value: &str) -> String {
    let common_verb = match value {
        "changed" | "changing" => Some("change"),
        "emitted" | "emitting" => Some("emit"),
        "extracted" | "extracting" => Some("extract"),
        "framed" | "framing" => Some("frame"),
        "implemented" | "implementing" => Some("implement"),
        "persisted" | "persisting" => Some("persist"),
        "planned" | "planning" => Some("plan"),
        "ranked" | "ranking" => Some("rank"),
        "reviewed" | "reviewing" => Some("review"),
        "resolved" | "resolving" => Some("resolve"),
        "running" => Some("run"),
        "served" | "serving" => Some("serve"),
        "updated" | "updating" => Some("update"),
        _ => None,
    };
    if let Some(verb) = common_verb {
        return verb.to_owned();
    }
    if value.len() > 5
        && let Some(stem) = value.strip_suffix("ies")
    {
        return format!("{stem}y");
    }
    if value.len() > 3
        && let Some(stem) = value.strip_suffix('s')
        && !value.ends_with("ss")
    {
        return stem.to_owned();
    }
    value.to_owned()
}

/// Build the largest deterministic ranked page fitting the hard serialized byte budget.
///
/// # Errors
/// Returns a typed input or lookup error for an invalid focus, cursor, or insufficient budget.
#[allow(clippy::too_many_lines)] // orchestration keeps ranking and budget pagination atomic
pub fn context(
    ctx: &DatasetContext,
    options: &ContextOptions,
) -> Result<ContextResponse, MachineError> {
    if options.focus.trim().is_empty() {
        return Err(invalid("context focus must not be empty"));
    }
    if options.byte_budget == 0 {
        return Err(invalid("context byte budget must be positive"));
    }
    if options.resolution_byte_budget == Some(0) {
        return Err(invalid("resolution byte budget must be positive"));
    }
    let allowed = filtered_ids(ctx, &options.filter);
    let query = options.focus.to_lowercase();
    let normalized_query = normalize_query(&options.focus);
    let pre_filter_resolutions = resolve_anchors(ctx, &normalized_query);
    let resolutions = resolve_eligible_anchors(ctx, &normalized_query, Some(&allowed));
    let evidence = resolutions
        .iter()
        .map(|candidate| {
            (
                candidate.element.common.id.clone(),
                candidate.evidence.clone(),
            )
        })
        .collect::<BTreeMap<_, _>>();
    let pre_filter_match_count = pre_filter_resolutions.len();
    let filtered_resolutions = resolutions;
    if filtered_resolutions.is_empty() && pre_filter_match_count > 0 {
        let mut error = MachineError::new(
            ErrorKind::NotFound,
            format!("no architecture element matches focus {:?}", options.focus),
            true,
        )
        .with_detail("filter_semantics", "conjunctive")
        .with_detail("active_filters", normalized_filters(&options.filter));
        error = error
            .with_detail("match_status", "excluded_by_filters")
            .with_detail("pre_filter_match_count", pre_filter_match_count.to_string());
        return Err(error);
    }
    let resolution = if filtered_resolutions.is_empty() {
        empty_weak_resolution(&normalized_query)
    } else {
        confidence_policy(ctx, &filtered_resolutions, &normalized_query)
    };
    let effective_byte_budget = if resolution.selected_anchor_ids.is_empty() {
        options
            .resolution_byte_budget
            .unwrap_or(options.byte_budget)
    } else {
        options.byte_budget
    };
    let matched = resolution
        .selected_anchor_ids
        .iter()
        .filter_map(|id| ctx.model.element(id))
        .collect::<Vec<_>>();
    let matched_ids = matched
        .iter()
        .map(|e| e.common.id.clone())
        .collect::<BTreeSet<_>>();
    let distances = distances(
        ctx,
        &matched_ids,
        &allowed,
        options.direction,
        options.depth,
    );
    let focus_terms = semantic_terms(ctx, &matched);
    let graph = ArchitectureGraph::from_model(&ctx.model);
    let mut ranked = distances
        .iter()
        .filter_map(|(id, distance)| {
            ctx.model.element(id).map(|e| {
                build_node(
                    ctx,
                    &graph,
                    e,
                    *distance,
                    &matched_ids,
                    &focus_terms,
                    &query,
                    evidence.get(id).cloned(),
                )
            })
        })
        .collect::<Vec<_>>();
    ranked.sort_by(|a, b| {
        b.score
            .cmp(&a.score)
            .then(a.graph_distance.cmp(&b.graph_distance))
            .then(a.id.cmp(&b.id))
    });
    let query_digest = query_digest(ctx, options, &ranked, &normalized_query, &resolution)?;
    let offset = decode_cursor(options.continuation_token.as_deref(), &query_digest)?;
    let total = ranked.len();
    if offset > total {
        return Err(invalid(
            "context continuation token is beyond the ranked results",
        ));
    }
    let mut best = None;
    for count in 0..=total - offset {
        let end = offset + count;
        let truncated = end < total;
        let candidate = ContextResponse {
            schema: CONTEXT_SCHEMA,
            schema_version: CONTEXT_SCHEMA_VERSION,
            focus: options.focus.clone(),
            original_query: options.focus.clone(),
            normalization: normalized_query.clone(),
            resolution: resolution.clone(),
            matched_nodes: ranked
                .iter()
                .skip(offset)
                .take(count)
                .filter(|node| matched_ids.contains(&node.id))
                .cloned()
                .collect(),
            context_nodes: ranked
                .iter()
                .skip(offset)
                .take(count)
                .filter(|node| !matched_ids.contains(&node.id))
                .cloned()
                .collect(),
            boundaries: boundaries(ctx, &ranked[offset..end]),
            budget: ContextBudget {
                byte_budget: effective_byte_budget,
                total_ranked_nodes: ranked.len(),
                returned_nodes: count,
            },
            continuation_token: truncated
                .then(|| format!("context-budget-v3:{query_digest}:{end}")),
            truncated,
        };
        let size = serde_json::to_vec_pretty(&candidate)
            .map_err(|e| invalid(&format!("serialize context response: {e}")))?
            .len()
            + 1;
        if size > effective_byte_budget {
            break;
        }
        if count > 0 || offset == total {
            best = Some(candidate);
        }
    }
    best.ok_or_else(|| {
        invalid(&format!(
            "byte budget {effective_byte_budget} is too small for context response metadata and matched nodes"
        ))
    })
}

fn empty_weak_resolution(query: &NormalizedQuery) -> ContextResolution {
    ContextResolution {
        resolver_version: ANCHOR_RESOLVER_VERSION,
        confidence: ConfidenceClass::Weak,
        ambiguous: false,
        selection_mode: SelectionMode::None,
        selected_anchor_ids: Vec::new(),
        candidates: Vec::new(),
        decision_evidence: ConfidenceEvidence {
            matched_salient_terms: 0,
            total_salient_terms: query.terms.len(),
            coverage_basis_points: 0,
            top_score: 0,
            runner_up_score: None,
            separation_basis_points: 0,
            exact_locator_match: false,
            high_specificity_field: false,
            rare_specific_match: false,
            multi_anchor_union_coverage_basis_points: 0,
            thresholds_met: Vec::new(),
            thresholds_missed: vec![
                "exact_locator",
                "high_specificity_field",
                "salient_coverage_gte_60pct",
                "two_terms_or_one_rare_specific",
                "score_separation_gte_30pct",
                "multi_anchor_union_coverage_gte_80pct",
            ],
        },
        follow_up_guidance: vec![
            "no grounded architecture match; retry with an exact ID, repository path, quoted phrase, or namespaced tag".into(),
        ],
    }
}

fn semantic_terms(ctx: &DatasetContext, matched: &[&Element]) -> BTreeSet<String> {
    let mut out = BTreeSet::new();
    for e in matched {
        if let Some(p) = ctx.overlay.projection_for(&e.common.id) {
            if !p.ai.architectural_layer.is_empty() {
                out.insert(format!("layer:{}", p.ai.architectural_layer));
            }
            out.extend(p.tags.iter().cloned());
        }
        out.extend(e.tags.iter().cloned());
    }
    out
}

fn distances(
    ctx: &DatasetContext,
    starts: &BTreeSet<String>,
    allowed: &BTreeSet<String>,
    direction: ContextDirection,
    max: usize,
) -> BTreeMap<String, usize> {
    let graph = ArchitectureGraph::from_model(&ctx.model);
    let mut out = BTreeMap::new();
    let mut q = VecDeque::new();
    for id in starts {
        out.insert(id.clone(), 0);
        q.push_back(id.clone());
    }
    while let Some(id) = q.pop_front() {
        let d = out[&id];
        if d >= max {
            continue;
        }
        let edges: Vec<_> = match direction {
            ContextDirection::Dependencies => graph.dependencies_from(&id),
            ContextDirection::Reverse => graph.dependencies_to(&id),
            ContextDirection::Both => graph
                .dependencies_from(&id)
                .into_iter()
                .chain(graph.dependencies_to(&id))
                .collect(),
        };
        for edge in edges {
            let next = if edge.source() == id {
                edge.target()
            } else {
                edge.source()
            };
            if allowed.contains(next) && !out.contains_key(next) {
                out.insert(next.to_owned(), d + 1);
                q.push_back(next.to_owned());
            }
        }
        // Structural anchors such as crate targets and packages commonly own
        // files without carrying dependency edges themselves. Descend through
        // containment so their file-level graph becomes useful context.
        if ctx.model.element(&id).is_some_and(|element| {
            matches!(
                element.kind,
                ElementKind::Package | ElementKind::Module | ElementKind::CrateTarget
            )
        }) {
            for edge in graph.containments_from(&id) {
                let next = edge.target();
                if allowed.contains(next) && !out.contains_key(next) {
                    out.insert(next.to_owned(), d + 1);
                    q.push_back(next.to_owned());
                }
            }
        }
    }
    out
}

#[allow(clippy::too_many_arguments)] // ranking inputs are intentionally explicit evidence channels
fn build_node(
    ctx: &DatasetContext,
    graph: &ArchitectureGraph,
    e: &Element,
    distance: usize,
    matched: &BTreeSet<String>,
    focus_terms: &BTreeSet<String>,
    query: &str,
    anchor_evidence: Option<AnchorEvidence>,
) -> ContextNode {
    let projection = ctx.overlay.projection_for(&e.common.id);
    let layer = projection.map_or_else(String::new, |p| p.ai.architectural_layer.clone());
    let mut tags = e.tags.clone();
    if let Some(p) = projection {
        tags.extend(p.tags.iter().cloned());
    }
    tags.sort();
    tags.dedup();
    let mut reasons = Vec::new();
    let mut score = 1000 - i64::try_from(distance).unwrap_or(i64::MAX / 120) * 120;
    if matched.contains(&e.common.id) {
        reasons.push("focus_match".into());
        score += 1000;
    }
    if path(e).to_lowercase().contains(query) || e.name.to_lowercase().contains(query) {
        reasons.push("path_or_name_match".into());
        score += 300;
    }
    let affinity = tags.iter().filter(|t| focus_terms.contains(*t)).count()
        + usize::from(!layer.is_empty() && focus_terms.contains(&format!("layer:{layer}")));
    if affinity > 0 {
        reasons.push("semantic_tag_or_layer_affinity".into());
        score += i64::try_from(affinity).unwrap_or(i64::MAX / 100) * 100;
    }
    let fan_in = graph.dependencies_to(&e.common.id).len();
    let fan_out = graph.dependencies_from(&e.common.id).len();
    if fan_in > 1 && fan_out > 0 {
        reasons.push("bridge_relevance".into());
        score += 80;
    }
    if tags.iter().any(|t| {
        matches!(
            t.as_str(),
            "role:public-entrypoint" | "role:public_entrypoint" | "role:entrypoint"
        )
    }) {
        reasons.push("entrypoint_relevance".into());
        score += 100;
    }
    if distance > 0 {
        reasons.push(format!("graph_distance:{distance}"));
    }
    ContextNode {
        id: e.common.id.clone(),
        kind: e.kind,
        path: path(e),
        display_name: if e.name.is_empty() {
            path(e)
        } else {
            e.name.clone()
        },
        summary: projection.map_or_else(
            || e.summary.clone(),
            |p| {
                if p.summary.is_empty() {
                    e.summary.clone()
                } else {
                    p.summary.clone()
                }
            },
        ),
        layer,
        tags,
        annotation_provenance: annotation_provenance(projection),
        graph_distance: distance,
        score,
        inclusion_reasons: reasons,
        anchor_evidence,
        strongest_dependencies: strongest(ctx, graph.dependencies_from(&e.common.id), true),
        strongest_reverse_dependencies: strongest(ctx, graph.dependencies_to(&e.common.id), false),
    }
}

fn strongest(
    ctx: &DatasetContext,
    mut edges: Vec<&GraphEdge>,
    forward: bool,
) -> Vec<ContextDependency> {
    edges.sort_by(|a, b| {
        edge_confidence(b)
            .total_cmp(&edge_confidence(a))
            .then(a.id().cmp(b.id()))
    });
    let mut seen = BTreeSet::new();
    edges
        .into_iter()
        .filter_map(|edge| {
            let GraphEdge::Dependency(d) = edge else {
                return None;
            };
            let id = if forward {
                edge.target()
            } else {
                edge.source()
            };
            let kind = serde_json::to_value(d.kind).ok()?.as_str()?.to_owned();
            if !seen.insert((id.to_owned(), kind.clone())) {
                return None;
            }
            let e = ctx.model.element(id)?;
            Some(ContextDependency {
                id: id.into(),
                path: path(e),
                kind,
                confidence: d.common.confidence.unwrap_or(1.0),
            })
        })
        .take(3)
        .collect()
}

fn annotation_provenance(projection: Option<&elements_core::ProjectedAnnotation>) -> Value {
    let Some(projection) = projection else {
        return Value::Object(Map::new());
    };
    let mut value = Map::new();
    if !projection.provenance.direct_fields.is_empty() {
        value.insert(
            "direct_fields".into(),
            serde_json::json!(projection.provenance.direct_fields),
        );
    }
    if !projection.provenance.inherited_fields.is_empty() {
        value.insert(
            "inherited_fields".into(),
            serde_json::json!(projection.provenance.inherited_fields),
        );
        value.insert(
            "inheritance_paths".into(),
            serde_json::json!(projection.provenance.inheritance_paths),
        );
    }
    Value::Object(value)
}
fn edge_confidence(edge: &GraphEdge) -> f64 {
    match edge {
        GraphEdge::Dependency(d) => d.common.confidence.unwrap_or(1.0),
        GraphEdge::Containment(c) => c.common.confidence.unwrap_or(1.0),
    }
}

fn boundaries(ctx: &DatasetContext, nodes: &[ContextNode]) -> Vec<Boundary> {
    let mut ids = BTreeSet::new();
    let mut out = Vec::new();
    for n in nodes {
        let mut current = n.id.as_str();
        for _ in 0..8 {
            let Some(parent) = ctx
                .model
                .primary_parent(current)
                .and_then(|r| ctx.model.element(&r.parent))
            else {
                break;
            };
            if matches!(parent.kind, ElementKind::Package | ElementKind::CrateTarget)
                && ids.insert(parent.common.id.clone())
            {
                out.push(Boundary {
                    id: parent.common.id.clone(),
                    kind: parent.kind,
                    path: path(parent),
                    reason: "contains_ranked_context".into(),
                });
            }
            current = &parent.common.id;
        }
    }
    out.sort_by(|a, b| a.id.cmp(&b.id));
    out
}
fn path(e: &Element) -> String {
    e.semantic_locator
        .as_ref()
        .map(|l| {
            if l.repo_relative_path.is_empty() {
                l.package_path.clone()
            } else {
                l.repo_relative_path.clone()
            }
        })
        .unwrap_or_default()
}

fn normalized_filters(filter: &RobotFilter) -> String {
    serde_json::json!({
        "scope": filter.scope,
        "kinds": filter.kinds,
        "path_prefix": filter.path_prefix,
        "language": filter.language,
        "is_test": filter.is_test,
        "is_generated": filter.is_generated,
        "layer": filter.layer,
        "in_cycle": filter.in_cycle,
        "package": filter.package,
        "tags": filter.tags,
    })
    .to_string()
}

fn query_digest(
    ctx: &DatasetContext,
    options: &ContextOptions,
    ranked: &[ContextNode],
    normalized_query: &NormalizedQuery,
    resolution: &ContextResolution,
) -> Result<String, MachineError> {
    let dataset = fs::read(&ctx.dataset_path).map_err(|error| {
        MachineError::new(
            ErrorKind::Internal,
            format!("read context cursor dataset witness: {error}"),
            true,
        )
        .with_detail("path", ctx.dataset_path.display().to_string())
    })?;
    let annotations = match fs::read(&ctx.annotation_path) {
        Ok(value) => value,
        Err(error) if error.kind() == std::io::ErrorKind::NotFound => Vec::new(),
        Err(error) => {
            return Err(MachineError::new(
                ErrorKind::Internal,
                format!("read context cursor annotation witness: {error}"),
                true,
            )
            .with_detail("path", ctx.annotation_path.display().to_string()));
        }
    };
    let direction = match options.direction {
        ContextDirection::Dependencies => "dependencies",
        ContextDirection::Reverse => "reverse",
        ContextDirection::Both => "both",
    };
    let mut digest = Sha256::new();
    digest.update(b"elements-rust-robot-context-cursor-v3\n");
    digest.update(&dataset);
    digest.update(b"\nannotations\n");
    digest.update(&annotations);
    digest.update(b"\nquery\n");
    digest.update(options.focus.trim().to_lowercase().as_bytes());
    digest.update(b"\nnormalization_version\n");
    digest.update(normalized_query.version.as_bytes());
    digest.update(b"\nresolver_version\n");
    digest.update(resolution.resolver_version.as_bytes());
    digest.update(b"\ncandidate_witnesses\n");
    for candidate in &resolution.candidates {
        digest.update(candidate.id.as_bytes());
        digest.update(b"\0");
        digest.update(candidate.evidence.total_score.to_le_bytes());
        digest.update(b"\0");
    }
    digest.update(b"\nfilters\n");
    digest.update(normalized_filters(&options.filter).as_bytes());
    digest.update(format!(
        "\ndirection\n{direction}\ndepth\n{}\nranked\n",
        options.depth
    ));
    for node in ranked {
        digest.update(node.id.as_bytes());
        digest.update(b"\0");
        digest.update(node.score.to_le_bytes());
        digest.update(node.graph_distance.to_le_bytes());
    }
    Ok(format!("{:x}", digest.finalize()))
}

fn decode_cursor(token: Option<&str>, expected_digest: &str) -> Result<usize, MachineError> {
    match token {
        None => Ok(0),
        Some(token) => {
            let mut parts = token.split(':');
            let valid_prefix = parts.next() == Some("context-budget-v3");
            let digest = parts.next();
            let offset = parts.next().and_then(|value| value.parse().ok());
            if !valid_prefix || parts.next().is_some() || offset.is_none() || digest.is_none() {
                return Err(invalid("invalid context continuation token"));
            }
            if digest != Some(expected_digest) {
                return Err(MachineError::new(
                    ErrorKind::StaleState,
                    "context continuation token does not match current input or query",
                    true,
                )
                .with_detail("cursor_status", "stale_or_mismatched")
                .with_detail("expected_query_digest", expected_digest));
            }
            Ok(offset.unwrap_or_default())
        }
    }
}
fn invalid(message: &str) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, true)
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::{fmt::Write as _, fs, path::Path};
    fn fixture() -> (tempfile::TempDir, DatasetContext) {
        let d = tempfile::tempdir().unwrap();
        fs::write(d.path().join("graph.jsonl"),concat!(
  "{\"record_type\":\"element\",\"id\":\"pkg\",\"kind\":\"package\",\"name\":\"core\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"package\",\"language\":\"rust\",\"package_path\":\"crates/core\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"reconcile\",\"kind\":\"file\",\"name\":\"reconciliation.rs\",\"language\":\"rust\",\"summary\":\"Reconciles planned and observed architecture\",\"tags\":[\"capability:reconciliation\"],\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/core/reconciliation.rs\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"scaffold\",\"kind\":\"file\",\"name\":\"scaffold.rs\",\"language\":\"rust\",\"summary\":\"Extract scaffold facts\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/app/scaffold.rs\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"session\",\"kind\":\"file\",\"name\":\"session.rs\",\"language\":\"rust\",\"summary\":\"Serve viewer sessions\",\"semantic_locator\":{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"crates/server/session.rs\"}}\n",
  "{\"record_type\":\"element\",\"id\":\"reconcile-symbol\",\"kind\":\"function\",\"name\":\"reconcile\",\"language\":\"rust\",\"semantic_locator\":{\"kind\":\"function\",\"language\":\"rust\",\"repo_relative_path\":\"crates/core/reconciliation.rs\",\"qualified_name\":\"reconcile\"}}\n",
  "{\"record_type\":\"containment\",\"id\":\"c\",\"parent\":\"pkg\",\"child\":\"reconcile\",\"is_primary\":true}\n",
  "{\"record_type\":\"containment\",\"id\":\"c-symbol\",\"parent\":\"reconcile\",\"child\":\"reconcile-symbol\",\"is_primary\":true}\n",
  "{\"record_type\":\"dependency\",\"id\":\"d1\",\"source\":\"reconcile\",\"target\":\"scaffold\",\"kind\":\"call\",\"confidence\":1.0}\n",
  "{\"record_type\":\"dependency\",\"id\":\"d1-duplicate\",\"source\":\"reconcile\",\"target\":\"scaffold\",\"kind\":\"call\",\"confidence\":0.5}\n",
  "{\"record_type\":\"dependency\",\"id\":\"d2\",\"source\":\"session\",\"target\":\"reconcile\",\"kind\":\"call\",\"confidence\":0.9}\n")).unwrap();
        fs::write(
            d.path().join("elements.annotations.jsonl"),
            concat!(
                "{\"id\":\"pkg\",\"tags\":[\"capability:architecture\"]}\n",
                "{\"id\":\"reconcile-symbol\",\"ai\":{\"architectural_layer\":\"core\"}}\n",
                "{\"id\":\"reconcile\",\"summary\":\"Direct reconciliation summary\"}\n"
            ),
        )
        .unwrap();
        let c = DatasetContext::load(Some(Path::new("graph.jsonl")), d.path()).unwrap();
        (d, c)
    }

    #[test]
    fn task_query_normalization_is_typed_conservative_and_stable() {
        let cases = [
            (
                "Please IMPLEMENT the loaders, running tests!",
                vec!["implement", "loader", "run", "test"],
            ),
            (
                "Crates, packages; dependencies.",
                vec!["crate", "dependency", "package"],
            ),
            ("café—HTTP APIs", vec!["api", "café", "http"]),
            (
                "planned framed persistence",
                vec!["frame", "persistence", "plan"],
            ),
            (
                "ranking tokenStreams HTTPServer unicode—compound snake_case kebab-case dotted.name",
                vec![
                    "case", "compound", "dotted", "http", "kebab", "name", "rank", "server",
                    "snake", "stream", "token", "unicode",
                ],
            ),
        ];
        for (query, expected) in cases {
            let normalized = normalize_query(query);
            assert_eq!(normalized.version, QUERY_NORMALIZATION_VERSION);
            assert_eq!(normalized.original, query);
            assert_eq!(normalized.terms, expected);
        }

        let protected = normalize_query(
            r#"inspect "Exact API Surface" file:src/lib.rs src/parser.rs#parse layer:domain arch-rust-msf.1"#,
        );
        assert_eq!(
            normalize_query("implement reviewing changed updates").downweighted_terms,
            [
                DownweightedTerm {
                    value: "change".into(),
                    reason: "generic_task_term_v1"
                },
                DownweightedTerm {
                    value: "implement".into(),
                    reason: "generic_task_term_v1"
                },
                DownweightedTerm {
                    value: "review".into(),
                    reason: "generic_task_term_v1"
                },
                DownweightedTerm {
                    value: "update".into(),
                    reason: "generic_task_term_v1"
                },
            ]
        );
        assert_eq!(protected.phrases, ["Exact API Surface"]);
        assert_eq!(
            protected.protected_terms,
            [
                ProtectedTerm {
                    value: "arch-rust-msf.1".into(),
                    kind: ProtectedTermKind::ExactId,
                },
                ProtectedTerm {
                    value: "file:src/lib.rs".into(),
                    kind: ProtectedTermKind::ExactId,
                },
                ProtectedTerm {
                    value: "layer:domain".into(),
                    kind: ProtectedTermKind::NamespacedTag,
                },
                ProtectedTerm {
                    value: "src/parser.rs#parse".into(),
                    kind: ProtectedTermKind::Locator,
                },
            ]
        );
    }

    #[test]
    fn ignored_and_empty_queries_have_byte_stable_json() {
        let normalized = normalize_query("the AND to");
        assert!(normalized.terms.is_empty());
        assert_eq!(
            normalized.ignored_terms,
            [
                IgnoredTerm {
                    value: "and".into(),
                    reason: "stop_word_v1"
                },
                IgnoredTerm {
                    value: "the".into(),
                    reason: "stop_word_v1"
                },
                IgnoredTerm {
                    value: "to".into(),
                    reason: "stop_word_v1"
                },
            ]
        );
        assert_eq!(
            serde_json::to_vec(&normalized).unwrap(),
            serde_json::to_vec(&normalize_query("the AND to")).unwrap()
        );
    }

    #[test]
    fn resolver_scores_partial_parallel_fields_and_exposes_evidence() {
        let (_d, context) = fixture();
        let candidates = resolve_anchors(
            &context,
            &normalize_query("reconciliation reconcile nonexistent"),
        );
        let first = &candidates[0];
        assert_eq!(first.element.common.id, "reconcile");
        assert!(
            first
                .evidence
                .matched_terms
                .contains(&"reconciliation".into())
        );
        assert!(
            first
                .evidence
                .unmatched_terms
                .contains(&"nonexistent".into())
        );
        assert!(first.evidence.matched_fields.contains(&"name".into()));
        assert!(
            first
                .evidence
                .matched_fields
                .contains(&"native_summary".into())
        );
        assert_eq!(
            first.evidence.tie_break_reason,
            "score_desc_then_canonical_id"
        );
    }

    #[test]
    fn resolver_preserves_exact_dominance_stable_ties_and_bounds_results() {
        let (directory, _) = fixture();
        let mut records = String::new();
        for index in 0..100 {
            writeln!(
                records,
                "{{\"record_type\":\"element\",\"id\":\"item-{index:03}\",\"kind\":\"file\",\"name\":\"worker\",\"language\":\"rust\",\"semantic_locator\":{{\"kind\":\"file\",\"language\":\"rust\",\"repo_relative_path\":\"src/item-{index:03}.rs\"}}}}"
            )
            .unwrap();
        }
        fs::write(directory.path().join("large.jsonl"), records).unwrap();
        let context =
            DatasetContext::load(Some(Path::new("large.jsonl")), directory.path()).unwrap();
        let tied = resolve_anchors(&context, &normalize_query("worker"));
        assert!(tied.iter().all(|candidate| matches!(
            candidate.element.kind,
            ElementKind::File | ElementKind::Package | ElementKind::CrateTarget
        )));
        assert_eq!(tied.len(), 64);
        assert_eq!(tied[0].element.common.id, "item-000");
        let exact = resolve_anchors(&context, &normalize_query("src/item-099.rs"));
        assert_eq!(exact[0].element.common.id, "item-099");
        assert_eq!(exact[0].evidence.protected_matches, ["src/item-099.rs"]);
    }

    #[test]
    fn confidence_policy_withholds_graphs_for_weak_and_ambiguous_evidence() {
        let (_directory, context_fixture) = fixture();
        let weak = context(
            &context_fixture,
            &ContextOptions {
                focus: "extract facts".into(),
                direction: ContextDirection::Both,
                depth: 2,
                byte_budget: 20_000,
                resolution_byte_budget: None,
                continuation_token: None,
                filter: RobotFilter::default(),
            },
        )
        .unwrap();
        assert_eq!(weak.resolution.confidence, ConfidenceClass::Weak);
        assert!(weak.resolution.selected_anchor_ids.is_empty());
        assert!(
            weak.resolution
                .decision_evidence
                .thresholds_missed
                .contains(&"high_specificity_field")
        );
        assert!(weak.matched_nodes.is_empty());
        assert!(weak.context_nodes.is_empty());

        let ambiguous = context(
            &context_fixture,
            &ContextOptions {
                focus: "rs".into(),
                direction: ContextDirection::Both,
                depth: 2,
                byte_budget: 20_000,
                resolution_byte_budget: None,
                continuation_token: None,
                filter: RobotFilter::default(),
            },
        )
        .unwrap();
        assert_eq!(ambiguous.resolution.confidence, ConfidenceClass::Ambiguous);
        assert!(ambiguous.resolution.ambiguous);
        assert!(ambiguous.context_nodes.is_empty());
    }

    #[test]
    fn no_match_is_weak_guidance_instead_of_provider_failure() {
        let (_directory, context_fixture) = fixture();
        let response = context(
            &context_fixture,
            &ContextOptions {
                focus: "unknown frobnicator".into(),
                direction: ContextDirection::Both,
                depth: 2,
                byte_budget: 20_000,
                resolution_byte_budget: None,
                continuation_token: None,
                filter: RobotFilter::default(),
            },
        )
        .unwrap();
        assert_eq!(response.resolution.confidence, ConfidenceClass::Weak);
        assert!(response.resolution.candidates.is_empty());
        assert!(response.resolution.selected_anchor_ids.is_empty());
        assert!(response.matched_nodes.is_empty());
        assert!(response.context_nodes.is_empty());
        assert!(response.resolution.follow_up_guidance[0].contains("no grounded"));
    }

    #[test]
    fn structural_anchor_descends_to_file_dependency_context() {
        let (_directory, context_fixture) = fixture();
        let response = context(
            &context_fixture,
            &ContextOptions {
                focus: "pkg".into(),
                direction: ContextDirection::Both,
                depth: 2,
                byte_budget: 20_000,
                resolution_byte_budget: None,
                continuation_token: None,
                filter: RobotFilter::default(),
            },
        )
        .unwrap();
        assert_eq!(response.resolution.selected_anchor_ids, ["pkg"]);
        assert!(
            response
                .context_nodes
                .iter()
                .any(|node| node.id == "reconcile")
        );
        assert!(
            response
                .context_nodes
                .iter()
                .any(|node| node.id == "scaffold")
        );
    }

    #[test]
    fn reconciliation_scaffold_and_session_tasks_are_ranked_deterministically() {
        let (_d, c) = fixture();
        for focus in ["reconciliation", "scaffold", "session"] {
            let r = context(
                &c,
                &ContextOptions {
                    focus: focus.into(),
                    direction: ContextDirection::Both,
                    depth: 2,
                    byte_budget: 20_000,
                    resolution_byte_budget: None,
                    continuation_token: None,
                    filter: RobotFilter::default(),
                },
            )
            .unwrap();
            assert_eq!(r.schema, CONTEXT_SCHEMA);
            assert_eq!(r.schema_version, CONTEXT_SCHEMA_VERSION);
            assert!(r.resolution.decision_evidence.coverage_basis_points > 0);
            assert!(!r.resolution.decision_evidence.thresholds_met.is_empty());
            assert_eq!(r.matched_nodes[0].display_name, format!("{focus}.rs"));
            assert!(r.context_nodes.iter().all(|n| {
                n.inclusion_reasons
                    .iter()
                    .any(|x| x.starts_with("graph_distance:"))
            }));
        }
    }
    #[test]
    fn cursor_pages_without_repeating_context() {
        let (_d, c) = fixture();
        let mut seen = BTreeSet::new();
        let mut token = None;
        loop {
            let r = context(
                &c,
                &ContextOptions {
                    focus: "reconciliation".into(),
                    direction: ContextDirection::Both,
                    depth: 2,
                    byte_budget: 5000,
                    resolution_byte_budget: None,
                    continuation_token: token,
                    filter: RobotFilter::default(),
                },
            )
            .unwrap();
            for n in r.context_nodes {
                assert!(seen.insert(n.id));
            }
            token = r.continuation_token;
            if token.is_none() {
                break;
            }
        }
        assert_eq!(seen.len(), 2);
    }

    #[test]
    fn provenance_dependencies_and_bound_cursor_are_self_contained() {
        let (d, c) = fixture();
        let options = ContextOptions {
            focus: "reconciliation".into(),
            direction: ContextDirection::Both,
            depth: 2,
            byte_budget: 5000,
            resolution_byte_budget: None,
            continuation_token: None,
            filter: RobotFilter::default(),
        };
        let first = context(&c, &options).unwrap();
        let original_annotations = fs::read(d.path().join("elements.annotations.jsonl")).unwrap();
        let original_dataset = fs::read(d.path().join("graph.jsonl")).unwrap();
        let matched = first
            .matched_nodes
            .iter()
            .find(|node| node.id == "reconcile")
            .unwrap();
        assert_eq!(matched.annotation_provenance["direct_fields"][0], "summary");
        let inherited = context(
            &c,
            &ContextOptions {
                focus: "crates/core".into(),
                byte_budget: 20_000,
                resolution_byte_budget: None,
                ..options.clone()
            },
        )
        .unwrap();
        assert_eq!(
            inherited.matched_nodes[0].annotation_provenance["inherited_fields"]["summary"][0],
            "reconcile"
        );
        assert_eq!(matched.strongest_dependencies.len(), 1);
        assert!((matched.strongest_dependencies[0].confidence - 1.0).abs() < f64::EPSILON);

        let token = first.continuation_token.unwrap();
        let mut changed_focus = options.clone();
        changed_focus.focus = "scaffold".into();
        changed_focus.continuation_token = Some(token.clone());
        assert_eq!(
            context(&c, &changed_focus).unwrap_err().kind,
            ErrorKind::StaleState
        );

        let mut changed_filter = options.clone();
        changed_filter.filter.language = "rust".into();
        changed_filter.continuation_token = Some(token.clone());
        assert_eq!(
            context(&c, &changed_filter).unwrap_err().kind,
            ErrorKind::StaleState
        );

        fs::write(
            d.path().join("elements.annotations.jsonl"),
            "{\"id\":\"reconcile\",\"summary\":\"Changed\"}\n",
        )
        .unwrap();
        let mut changed_input = options;
        changed_input.continuation_token = Some(token.clone());
        assert_eq!(
            context(&c, &changed_input).unwrap_err().kind,
            ErrorKind::StaleState
        );
        fs::write(
            d.path().join("elements.annotations.jsonl"),
            original_annotations,
        )
        .unwrap();
        let mut changed_dataset = original_dataset;
        changed_dataset.push(b'\n');
        fs::write(d.path().join("graph.jsonl"), changed_dataset).unwrap();
        changed_input.continuation_token = Some(token);
        assert_eq!(
            context(&c, &changed_input).unwrap_err().kind,
            ErrorKind::StaleState
        );
    }
}
