//! Concise and evidence projections over one authoritative structural result.
//!
//! Operation handlers produce one result value. This service controls only
//! disclosure, paging, and the common authority/freshness envelope; it never
//! re-runs selection, traversal, reconciliation, or ranking.

use std::collections::{BTreeMap, BTreeSet};

use serde::{Deserialize, Serialize};
use serde_json::Value;
use sha2::{Digest, Sha256};

use crate::{
    ErrorKind, MachineError,
    freshness::StructuralFreshness,
    operation_registry::{self, MAX_OPERATION_OUTPUT_BYTES},
    session_cache::{self, ContinuationClaim, SnapshotBinding},
};

pub const STRUCTURAL_RESPONSE_SCHEMA_VERSION: &str = "elements.structural-response/2.0";
pub const STRUCTURAL_AUTHORITY: &str = "elements_architecture";
pub const DEFAULT_STRUCTURAL_OUTPUT_BYTES: usize = 64 * 1024;
pub const MIN_STRUCTURAL_OUTPUT_BYTES: usize = 512;

const CURSOR_PREFIX: &str = "structural-page-v1";
const PRIMARY_COLLECTION_KEYS: &[&str] = &[
    "items",
    "nodes",
    "edges",
    "containments",
    "results",
    "matches",
    "findings",
    "cycles",
    "layers",
    "affected",
    "plans",
    "records",
    "dependencies",
    "reverse_dependencies",
    "parents",
    "children",
    "elements",
    "invalidations",
];

/// Disclosure mode over one unchanged authoritative result set.
#[derive(Clone, Copy, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum StructuralDetail {
    #[default]
    Concise,
    Evidence,
}

impl StructuralDetail {
    const fn as_str(self) -> &'static str {
        match self {
            Self::Concise => "concise",
            Self::Evidence => "evidence",
        }
    }
}

/// Paging and disclosure requested by a transport.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct StructuralProjectionRequest {
    #[serde(default)]
    pub detail: StructuralDetail,
    /// Optional item-count cap requested by a transport. Callers that expose
    /// registry-bounded item paging validate this against the operation's
    /// maximum before projection.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub maximum_items: Option<usize>,
    #[serde(default = "default_output_bytes")]
    pub maximum_bytes: usize,
    #[serde(default)]
    pub continuation: Option<String>,
}

impl Default for StructuralProjectionRequest {
    fn default() -> Self {
        Self {
            detail: StructuralDetail::Concise,
            maximum_items: None,
            maximum_bytes: DEFAULT_STRUCTURAL_OUTPUT_BYTES,
            continuation: None,
        }
    }
}

const fn default_output_bytes() -> usize {
    DEFAULT_STRUCTURAL_OUTPUT_BYTES
}

/// One explicitly disclosed category of omitted detail.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StructuralOmission {
    pub code: String,
    pub removed_fields: usize,
}

/// Deterministic response bounds for the selected page.
#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct StructuralBounds {
    pub maximum_bytes: usize,
    pub total_items: usize,
    pub returned_items: usize,
    pub truncated: bool,
}

/// Common envelope shared by direct, session, and provider transports.
#[derive(Clone, Debug, PartialEq, Serialize)]
pub struct StructuralResponseEnvelope {
    pub schema_version: &'static str,
    pub operation_id: String,
    pub authority: &'static str,
    pub freshness: StructuralFreshness,
    pub detail: StructuralDetail,
    pub result_witness: String,
    pub result: Value,
    pub omissions: Vec<StructuralOmission>,
    pub bounds: StructuralBounds,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub continuation: Option<String>,
}

/// Project one handler result without changing its authoritative identities.
///
/// # Errors
///
/// Returns a typed error for unregistered operations, invalid budgets, stale or
/// malformed continuation tokens, and budgets too small for even an empty page
/// plus its required metadata.
pub fn project_structural_result(
    operation_id: &str,
    authoritative_result: &Value,
    freshness: &StructuralFreshness,
    request: &StructuralProjectionRequest,
) -> Result<StructuralResponseEnvelope, MachineError> {
    project_structural_result_inner(
        operation_id,
        authoritative_result,
        freshness,
        request,
        None,
        None,
    )
}

/// Project a result with a continuation bound to an exact structural snapshot.
///
/// The snapshot binding is session-owned and may be a persistent cache
/// manifest identity or a deterministic fallback identity for an offline
/// dataset. The result witness is also retained in the claim so a dynamic
/// overlay cannot silently continue across changed inputs.
///
/// # Errors
///
/// Returns a typed error for invalid operation names, invalid bounds, malformed
/// or stale continuation tokens, and output budgets that are too small.
pub fn project_structural_result_at_snapshot(
    operation_id: &str,
    authoritative_result: &Value,
    freshness: &StructuralFreshness,
    request: &StructuralProjectionRequest,
    snapshot: &SnapshotBinding,
) -> Result<StructuralResponseEnvelope, MachineError> {
    project_structural_result_inner(
        operation_id,
        authoritative_result,
        freshness,
        request,
        Some(snapshot),
        None,
    )
}

/// Project a graph query with continuations bound to its complete parameters and snapshot.
///
/// The query must exclude its continuation token and include every selection parameter.
///
/// # Errors
/// Returns a typed error for invalid bounds, stale continuations, or serialization failures.
pub fn project_structural_query_at_snapshot(
    operation_id: &str,
    authoritative_result: &Value,
    freshness: &StructuralFreshness,
    request: &StructuralProjectionRequest,
    snapshot: &SnapshotBinding,
    query: &Value,
) -> Result<StructuralResponseEnvelope, MachineError> {
    project_structural_result_inner(
        operation_id,
        authoritative_result,
        freshness,
        request,
        Some(snapshot),
        Some(query),
    )
}

fn project_structural_result_inner(
    operation_id: &str,
    authoritative_result: &Value,
    freshness: &StructuralFreshness,
    request: &StructuralProjectionRequest,
    snapshot: Option<&SnapshotBinding>,
    query: Option<&Value>,
) -> Result<StructuralResponseEnvelope, MachineError> {
    let operation = operation_registry::operation(operation_id).ok_or_else(|| {
        invalid_projection(
            "STRUCTURAL_OPERATION_UNKNOWN",
            format!("unknown structural operation {operation_id:?}"),
        )
    })?;
    if !(MIN_STRUCTURAL_OUTPUT_BYTES..=MAX_OPERATION_OUTPUT_BYTES).contains(&request.maximum_bytes)
    {
        return Err(invalid_projection(
            "STRUCTURAL_OUTPUT_BOUNDS",
            format!(
                "maximum_bytes must be between {MIN_STRUCTURAL_OUTPUT_BYTES} and {MAX_OPERATION_OUTPUT_BYTES}"
            ),
        ));
    }
    if let Some(maximum_items) = request.maximum_items {
        let maximum_allowed = operation.bounds.maximum_items;
        if !(1..=maximum_allowed).contains(&maximum_items) {
            return Err(invalid_projection(
                "STRUCTURAL_ITEM_BOUNDS",
                format!("maximum_items must be between 1 and {maximum_allowed}"),
            ));
        }
    }

    let result_witness = result_witness(authoritative_result)?;
    let request_digest = {
        let mut normalized = request.clone();
        normalized.continuation = None;
        if let Some(query) = query {
            session_cache::request_digest(&(normalized, query))?
        } else {
            session_cache::request_digest(&normalized)?
        }
    };
    let offset = request.continuation.as_deref().map_or(Ok(0), |token| {
        decode_continuation(
            token,
            operation_id,
            request.detail,
            &request_digest,
            &result_witness,
            snapshot,
        )
    })?;
    let (projected, omissions) = match request.detail {
        StructuralDetail::Concise => concise_projection(authoritative_result),
        StructuralDetail::Evidence => (authoritative_result.clone(), Vec::new()),
    };
    bounded_page(
        operation_id,
        &projected,
        freshness,
        request,
        &result_witness,
        &request_digest,
        snapshot,
        &omissions,
        offset,
    )
}

#[allow(clippy::too_many_arguments)]
fn bounded_page(
    operation_id: &str,
    projected: &Value,
    freshness: &StructuralFreshness,
    request: &StructuralProjectionRequest,
    result_witness: &str,
    request_digest: &str,
    snapshot: Option<&SnapshotBinding>,
    omissions: &[StructuralOmission],
    offset: usize,
) -> Result<StructuralResponseEnvelope, MachineError> {
    let collection_keys = collection_keys(projected);
    let units = collection_units(operation_id, projected, &collection_keys);
    let total_items = if units.is_empty() && operation_id != "structural.graph" {
        1
    } else {
        units.len()
    };
    if offset > total_items || (units.is_empty() && offset != 0) {
        return Err(invalid_projection(
            "STRUCTURAL_CONTINUATION_RANGE",
            "continuation offset is outside the authoritative result",
        ));
    }

    let maximum_items = request.maximum_items.unwrap_or(usize::MAX);
    let mut returned_items = if units.is_empty() {
        total_items
    } else {
        total_items.saturating_sub(offset).min(maximum_items)
    };
    loop {
        let next_offset = offset.saturating_add(returned_items);
        let truncated = next_offset < total_items;
        let result = page_result(
            operation_id,
            projected,
            &collection_keys,
            &units,
            offset,
            returned_items,
        )?;
        let continuation = truncated.then(|| {
            encode_continuation(
                operation_id,
                request.detail,
                request_digest,
                result_witness,
                snapshot,
                next_offset,
            )
        });
        let envelope = StructuralResponseEnvelope {
            schema_version: STRUCTURAL_RESPONSE_SCHEMA_VERSION,
            operation_id: operation_id.to_owned(),
            authority: STRUCTURAL_AUTHORITY,
            freshness: freshness.clone(),
            detail: request.detail,
            result_witness: result_witness.to_owned(),
            result,
            omissions: omissions.to_vec(),
            bounds: StructuralBounds {
                maximum_bytes: request.maximum_bytes,
                total_items,
                returned_items,
                truncated,
            },
            continuation,
        };
        let size = serde_json::to_vec_pretty(&envelope)
            .map_err(|error| {
                internal_projection(format!("serialize structural response: {error}"))
            })?
            .len()
            + 1;
        if size <= request.maximum_bytes {
            return Ok(envelope);
        }
        if units.is_empty() || returned_items <= 1 {
            return Err(invalid_projection(
                "STRUCTURAL_OUTPUT_BUDGET_TOO_SMALL",
                format!(
                    "maximum_bytes {} cannot contain required structural response metadata",
                    request.maximum_bytes
                ),
            ));
        }
        // Shrink geometrically: dense multi-collection graphs can contain
        // thousands of units, and cloning/serializing once per omitted unit
        // makes bounded output itself unbounded work.
        returned_items = (returned_items / 2).max(1);
    }
}

fn page_result(
    operation_id: &str,
    projected: &Value,
    collection_keys: &[&str],
    units: &[(&str, usize)],
    offset: usize,
    returned_items: usize,
) -> Result<Value, MachineError> {
    if units.is_empty() {
        let mut result = projected.clone();
        if operation_id == "structural.graph" {
            result["returned_nodes"] = Value::from(0);
            result["returned_edges"] = Value::from(0);
            result["returned_containments"] = Value::from(0);
            result["truncated"] = Value::Bool(false);
            decorate_graph_page(&mut result, projected)?;
        }
        return Ok(result);
    }
    let mut result = projected.clone();
    let end = offset
        .checked_add(returned_items)
        .ok_or_else(|| invalid_projection("STRUCTURAL_CONTINUATION_RANGE", "offset overflow"))?;
    for key in collection_keys {
        let items = result
            .get_mut(*key)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| internal_projection("selected collection is not an array"))?;
        items.clear();
    }
    for (key, index) in &units[offset..end.min(units.len())] {
        let item = projected
            .get(*key)
            .and_then(Value::as_array)
            .and_then(|items| items.get(*index))
            .cloned()
            .ok_or_else(|| internal_projection("selected collection unit is missing"))?;
        result
            .get_mut(*key)
            .and_then(Value::as_array_mut)
            .ok_or_else(|| internal_projection("selected collection is not an array"))?
            .push(item);
    }
    if operation_id == "structural.graph" {
        result["truncated"] = Value::Bool(offset.saturating_add(returned_items) < units.len());
        let page_units = units
            .get(offset..offset.saturating_add(returned_items).min(units.len()))
            .unwrap_or_default();
        for (field, key) in [
            ("returned_nodes", "nodes"),
            ("returned_edges", "edges"),
            ("returned_containments", "containments"),
        ] {
            result[field] = Value::from(page_units.iter().filter(|(unit, _)| *unit == key).count());
        }
        decorate_graph_page(&mut result, projected)?;
    }
    Ok(result)
}

fn decorate_graph_page(result: &mut Value, complete: &Value) -> Result<(), MachineError> {
    // Native stream metadata supersedes the internal node-page cursor and witness.
    if let Some(object) = result.as_object_mut() {
        object.remove("next_page_offset");
        object.remove("boundary_node_ids");
        object.remove("result_witness");
    }
    result
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| internal_projection("graph page is missing its node collection"))?;
    let complete_nodes = complete
        .get("nodes")
        .and_then(Value::as_array)
        .ok_or_else(|| internal_projection("graph result is missing its node collection"))?;
    let mut endpoint_ids = BTreeSet::new();
    for key in ["edges", "containments"] {
        if let Some(items) = result.get(key).and_then(Value::as_array) {
            for item in items {
                let fields = if key == "edges" {
                    ["source_id", "target_id"]
                } else {
                    ["parent_id", "child_id"]
                };
                for field in fields {
                    if let Some(id) = item.get(field).and_then(Value::as_str) {
                        endpoint_ids.insert(id.to_owned());
                    }
                }
            }
        }
    }

    let mut page_boundary_ids = Vec::new();
    let nodes = result
        .get_mut("nodes")
        .and_then(Value::as_array_mut)
        .ok_or_else(|| internal_projection("graph page is missing its node collection"))?;
    for node in nodes.iter_mut() {
        if let Some(object) = node.as_object_mut() {
            object.insert("page_role".into(), Value::String("node_page".into()));
        }
    }
    for id in endpoint_ids {
        if result
            .get("nodes")
            .and_then(Value::as_array)
            .is_some_and(|nodes| {
                nodes
                    .iter()
                    .any(|node| node.get("id").and_then(Value::as_str) == Some(id.as_str()))
            })
        {
            continue;
        }
        let Some(source) = complete_nodes
            .iter()
            .find(|node| node.get("id").and_then(Value::as_str) == Some(id.as_str()))
        else {
            return Err(internal_projection(format!(
                "graph relationship endpoint {id:?} is missing"
            )));
        };
        let mut boundary = source.clone();
        if let Some(object) = boundary.as_object_mut() {
            object.insert(
                "page_role".into(),
                Value::String("relationship_endpoint".into()),
            );
        }
        result
            .get_mut("nodes")
            .and_then(Value::as_array_mut)
            .ok_or_else(|| internal_projection("graph page is missing its node collection"))?
            .push(boundary);
        page_boundary_ids.push(id);
    }
    let nodes = result["nodes"]
        .as_array()
        .expect("graph nodes remain an array");
    let present_ids = nodes
        .iter()
        .filter_map(|node| node["id"].as_str())
        .collect::<BTreeSet<_>>();
    // Parent references remain resolvable across the stream without recursively
    // expanding a page to include an arbitrarily deep ancestry chain.
    for parent in nodes
        .iter()
        .filter_map(|node| node.get("primary_parent_id").and_then(Value::as_str))
    {
        if !present_ids.contains(parent) {
            page_boundary_ids.push(parent.to_owned());
        }
    }
    page_boundary_ids.sort();
    page_boundary_ids.dedup();
    result["page_boundary_node_ids"] =
        Value::Array(page_boundary_ids.into_iter().map(Value::String).collect());
    Ok(())
}

fn collection_units<'a>(
    operation_id: &str,
    result: &'a Value,
    keys: &[&'a str],
) -> Vec<(&'a str, usize)> {
    if operation_id == "structural.graph" {
        let node_count = result
            .get("nodes")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let edge_count = result
            .get("edges")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let containment_count = result
            .get("containments")
            .and_then(Value::as_array)
            .map_or(0, Vec::len);
        let mut units = Vec::with_capacity(node_count + edge_count + containment_count);
        if node_count > 0 {
            units.push(("nodes", 0));
        }
        units.extend((0..edge_count).map(|index| ("edges", index)));
        units.extend((1..node_count).map(|index| ("nodes", index)));
        units.extend((0..containment_count).map(|index| ("containments", index)));
        return units;
    }
    keys.iter()
        .flat_map(|key| {
            let count = result
                .get(*key)
                .and_then(Value::as_array)
                .map_or(0, Vec::len);
            (0..count).map(move |index| (*key, index))
        })
        .collect()
}

fn collection_keys(result: &Value) -> Vec<&'static str> {
    let keys = PRIMARY_COLLECTION_KEYS.iter().copied().filter(|key| {
        result
            .get(*key)
            .and_then(Value::as_array)
            .is_some_and(|items| !items.is_empty())
    });
    if result.get("nodes").is_some() && result.get("edges").is_some()
        || result.get("dependencies").is_some() && result.get("reverse_dependencies").is_some()
    {
        keys.collect()
    } else {
        keys.take(1).collect()
    }
}

fn concise_projection(authoritative: &Value) -> (Value, Vec<StructuralOmission>) {
    let mut result = authoritative.clone();
    let mut removed = BTreeMap::<String, usize>::new();
    strip_diagnostics(&mut result, &mut removed);
    let omissions = removed
        .into_iter()
        .map(|(code, removed_fields)| StructuralOmission {
            code,
            removed_fields,
        })
        .collect();
    (result, omissions)
}

fn strip_diagnostics(value: &mut Value, removed: &mut BTreeMap<String, usize>) {
    match value {
        Value::Object(object) => {
            let keys = object.keys().cloned().collect::<Vec<_>>();
            for key in keys {
                if let Some(code) = omission_code(&key) {
                    object.remove(&key);
                    *removed.entry(code.to_owned()).or_default() += 1;
                } else if let Some(child) = object.get_mut(&key) {
                    strip_diagnostics(child, removed);
                }
            }
        }
        Value::Array(items) => {
            for item in items {
                strip_diagnostics(item, removed);
            }
        }
        Value::Null | Value::Bool(_) | Value::Number(_) | Value::String(_) => {}
    }
}

fn omission_code(key: &str) -> Option<&'static str> {
    match key {
        "anchor_evidence" | "decision_evidence" | "normalization" | "scoring" | "term_rarity"
        | "tie_break_reason" => Some("diagnostic_trace"),
        "annotation_provenance" | "provenance_envelope" => Some("provenance_detail"),
        "content_witness" | "snapshot_witness" | "source_witness" | "witnesses" => {
            Some("exact_witness")
        }
        "coverage_detail" | "coverage_witnesses" => Some("coverage_detail"),
        "evidence" => Some("relationship_evidence"),
        "retrieval_trace" | "trace" => Some("retrieval_trace"),
        "diagnostics" | "parse_warnings" => Some("diagnostics"),
        _ => None,
    }
}

fn result_witness(value: &Value) -> Result<String, MachineError> {
    let bytes = serde_json::to_vec(value)
        .map_err(|error| internal_projection(format!("serialize result witness: {error}")))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.structural-result/1\0");
    digest.update(bytes);
    Ok(format!("sha256:{:x}", digest.finalize()))
}

fn encode_continuation(
    operation_id: &str,
    detail: StructuralDetail,
    request_digest: &str,
    witness: &str,
    snapshot: Option<&SnapshotBinding>,
    offset: usize,
) -> String {
    if let Some(snapshot) = snapshot {
        return session_cache::encode_continuation(&ContinuationClaim {
            operation_id: operation_id.to_owned(),
            request_digest: request_digest.to_owned(),
            snapshot_id: snapshot.snapshot_id.clone(),
            content_witness: snapshot.content_witness.clone(),
            result_witness: witness.to_owned(),
            offset,
        })
        .expect("continuation claim serialization is infallible");
    }
    format!(
        "{CURSOR_PREFIX}|{operation_id}|{}|{witness}|{offset}",
        detail.as_str()
    )
}

fn decode_continuation(
    token: &str,
    operation_id: &str,
    detail: StructuralDetail,
    request_digest: &str,
    witness: &str,
    snapshot: Option<&SnapshotBinding>,
) -> Result<usize, MachineError> {
    if let Some(snapshot) = snapshot {
        let claim = session_cache::decode_continuation(token)?;
        if claim.operation_id != operation_id
            || claim.request_digest != request_digest
            || claim.content_witness != snapshot.content_witness
            || claim.snapshot_id != snapshot.snapshot_id
            || claim.result_witness != witness
        {
            return Err(MachineError::new(
                ErrorKind::StaleState,
                "structural continuation does not match the current snapshot or request",
                true,
            )
            .with_detail("code", "STRUCTURAL_CONTINUATION_STALE"));
        }
        return Ok(claim.offset);
    }
    let fields = token.split('|').collect::<Vec<_>>();
    if fields.len() != 5 || fields[0] != CURSOR_PREFIX {
        return Err(invalid_projection(
            "STRUCTURAL_CONTINUATION_INVALID",
            "invalid structural continuation",
        ));
    }
    if fields[1] != operation_id || fields[2] != detail.as_str() || fields[3] != witness {
        return Err(invalid_projection(
            "STRUCTURAL_CONTINUATION_STALE",
            "structural continuation does not match current inputs",
        ));
    }
    fields[4].parse::<usize>().map_err(|_| {
        invalid_projection(
            "STRUCTURAL_CONTINUATION_INVALID",
            "invalid structural continuation offset",
        )
    })
}

fn invalid_projection(code: &'static str, message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message, false).with_detail("code", code)
}

fn internal_projection(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message, false)
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::freshness::{StructuralFreshnessCode, StructuralFreshnessState};

    fn freshness() -> StructuralFreshness {
        StructuralFreshness {
            schema_version: crate::freshness::STRUCTURAL_FRESHNESS_SCHEMA_VERSION.into(),
            state: StructuralFreshnessState::Current,
            code: StructuralFreshnessCode::SourceSnapshotCurrent,
            recorded_witness: Some("sha256:recorded".into()),
            current_witness: Some("sha256:recorded".into()),
        }
    }

    fn fixture() -> Value {
        serde_json::json!({
            "items": [
                {
                    "id": "el:file:a",
                    "path": "src/a.rs",
                    "kind": "file",
                    "state": "current",
                    "reason": "exact path",
                    "content_witness": "sha256:aaa",
                    "annotation_provenance": {"direct_fields":["summary"]},
                    "normalization": {"term_rarity":[{"term":"a","score":9}]}
                },
                {
                    "id": "el:file:b",
                    "path": "src/b.rs",
                    "kind": "file",
                    "state": "current",
                    "reason": "dependency",
                    "content_witness": "sha256:bbb",
                    "retrieval_trace": [{"via":"el:file:a"}]
                },
                {
                    "id": "el:file:c",
                    "path": "src/c.rs",
                    "kind": "file",
                    "state": "current",
                    "reason": "dependency",
                    "content_witness": "sha256:ccc",
                    "coverage_detail": {"complete":true}
                }
            ],
            "relationships": [
                {"source":"el:file:a","target":"el:file:b","kind":"import"}
            ]
        })
    }

    #[test]
    fn concise_and_evidence_share_authoritative_identities_and_witness() {
        let source = fixture();
        let concise = project_structural_result(
            "structural.search",
            &source,
            &freshness(),
            &StructuralProjectionRequest::default(),
        )
        .unwrap();
        let evidence = project_structural_result(
            "structural.search",
            &source,
            &freshness(),
            &StructuralProjectionRequest {
                detail: StructuralDetail::Evidence,
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap();
        assert_eq!(concise.result_witness, evidence.result_witness);
        assert_eq!(ids(&concise.result), ids(&evidence.result));
        assert_eq!(concise.authority, STRUCTURAL_AUTHORITY);
        assert_eq!(concise.freshness.state, StructuralFreshnessState::Current);
        assert!(!concise.omissions.is_empty());
        assert!(evidence.omissions.is_empty());
        let concise_text = serde_json::to_string(&concise.result).unwrap();
        let evidence_text = serde_json::to_string(&evidence).unwrap();
        assert!(concise_text.len() < evidence_text.len());
        for hidden in [
            "term_rarity",
            "content_witness",
            "annotation_provenance",
            "retrieval_trace",
            "coverage_detail",
        ] {
            assert!(!concise_text.contains(hidden), "{hidden}");
            assert!(evidence_text.contains(hidden), "{hidden}");
        }
    }

    #[test]
    fn byte_bound_pages_are_deterministic_resumable_and_explicit() {
        let source = paginated_fixture();
        let request = StructuralProjectionRequest {
            maximum_bytes: 2_000,
            ..StructuralProjectionRequest::default()
        };
        let first = project_structural_result("structural.search", &source, &freshness(), &request)
            .unwrap();
        assert!(serde_json::to_vec_pretty(&first).unwrap().len() < request.maximum_bytes);
        assert!(first.bounds.truncated);
        assert!(first.bounds.returned_items < first.bounds.total_items);
        let mut paged = ids(&first.result);
        let mut continuation = first.continuation.clone();
        let mut last_witness = first.result_witness.clone();
        while let Some(token) = continuation {
            let page = project_structural_result(
                "structural.search",
                &source,
                &freshness(),
                &StructuralProjectionRequest {
                    continuation: Some(token),
                    ..request.clone()
                },
            )
            .unwrap();
            paged.extend(ids(&page.result));
            continuation = page.continuation;
            last_witness = page.result_witness;
        }
        assert_eq!(paged, ids(&source));
        assert_eq!(first.result_witness, last_witness);
        assert_eq!(continuation, None);
    }

    #[test]
    fn graph_pages_advance_across_nodes_edges_and_containments() {
        let mut source = serde_json::json!({
            "nodes": (0..40).map(|index| serde_json::json!({"id": format!("node:{index}"), "detail": "x".repeat(80)})).collect::<Vec<_>>(),
            "edges": (0..40).flat_map(|source| (0..40).map(move |target| serde_json::json!({"source_id": format!("node:{source}"), "target_id": format!("node:{target}"), "kind": "direct_import"}))).collect::<Vec<_>>(),
            "containments": (0..40).map(|index| serde_json::json!({"parent_id": "node:0", "child_id": format!("node:{index}")})).collect::<Vec<_>>(),
        });
        let parallel_edge = source["edges"][0].clone();
        source["edges"]
            .as_array_mut()
            .unwrap()
            .insert(1, parallel_edge);
        let request = StructuralProjectionRequest {
            maximum_bytes: 2_000,
            ..StructuralProjectionRequest::default()
        };
        let mut returned = [(); 3].map(|()| Vec::new());
        let mut continuation = None;
        loop {
            let page = project_structural_result(
                "structural.graph",
                &source,
                &freshness(),
                &StructuralProjectionRequest {
                    continuation,
                    ..request.clone()
                },
            )
            .unwrap();
            assert!(serde_json::to_vec_pretty(&page).unwrap().len() < request.maximum_bytes);
            for (slot, key) in returned.iter_mut().zip(["nodes", "edges", "containments"]) {
                for item in page.result[key].as_array().unwrap() {
                    if key == "nodes" && item["page_role"] != "node_page" {
                        continue;
                    }
                    let mut item = item.clone();
                    item.as_object_mut().unwrap().remove("page_role");
                    slot.push(item);
                }
            }
            continuation = page.continuation;
            if continuation.is_none() {
                break;
            }
        }
        for (items, key) in returned.into_iter().zip(["nodes", "edges", "containments"]) {
            assert_eq!(items, *source[key].as_array().unwrap());
        }
    }

    #[test]
    fn graph_and_node_pages_prioritize_the_anchor_and_page_every_relation_collection() {
        let graph = serde_json::json!({
            "nodes": (0..30).map(|index| serde_json::json!({"id": format!("node:{index}"), "detail": "x".repeat(80)})).collect::<Vec<_>>(),
            "edges": (0..30).map(|index| serde_json::json!({"source_id":"node:0", "target_id":format!("node:{index}"), "detail":"x".repeat(80)})).collect::<Vec<_>>(),
            "containments": [],
        });
        let graph_page = project_structural_result(
            "structural.graph",
            &graph,
            &freshness(),
            &StructuralProjectionRequest {
                maximum_bytes: 2_000,
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap();
        assert_eq!(
            graph_page.result["nodes"]
                .as_array()
                .unwrap()
                .iter()
                .filter(|node| node["page_role"] == "node_page")
                .count(),
            1
        );
        assert_eq!(graph_page.result["nodes"][0]["id"], "node:0");
        assert_eq!(
            graph_page.result["nodes"][1]["page_role"],
            "relationship_endpoint"
        );
        assert!(!graph_page.result["edges"].as_array().unwrap().is_empty());

        let node = serde_json::json!({
            "id":"node:0",
            "dependencies":[{"target_id":"node:1"}],
            "reverse_dependencies":(0..100).map(|index| serde_json::json!({"target_id":format!("node:{index}"), "detail":"x".repeat(80)})).collect::<Vec<_>>(),
            "parents":[{"related_id":"package:root"}],
            "children":[],
        });
        let node_page = project_structural_result(
            "structural.node",
            &node,
            &freshness(),
            &StructuralProjectionRequest {
                detail: StructuralDetail::Evidence,
                maximum_bytes: 2_000,
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap();
        assert!(node_page.bounds.truncated);
        assert_eq!(node_page.bounds.total_items, 102);
        assert_eq!(
            node_page.result["dependencies"].as_array().unwrap().len(),
            1
        );
        assert!(
            !node_page.result["reverse_dependencies"]
                .as_array()
                .unwrap()
                .is_empty()
        );
    }

    #[test]
    fn graph_query_tokens_bind_even_identical_results_and_primary_parent_references() {
        let graph = serde_json::json!({
            "nodes": [{"id":"child", "primary_parent_id":"parent"}, {"id":"parent"}],
            "edges": [], "containments": [{"parent_id":"parent", "child_id":"child", "is_primary":true}]
        });
        let snapshot = SnapshotBinding {
            snapshot_id: "snapshot:1".into(),
            content_witness: "source:1".into(),
        };
        let query = serde_json::json!({"depth":2});
        let request = StructuralProjectionRequest {
            maximum_items: Some(1),
            maximum_bytes: 4_000,
            ..Default::default()
        };
        let first = project_structural_query_at_snapshot(
            "structural.graph",
            &graph,
            &freshness(),
            &request,
            &snapshot,
            &query,
        )
        .unwrap();
        assert_eq!(
            first.result["page_boundary_node_ids"],
            serde_json::json!(["parent"])
        );
        let continuation = StructuralProjectionRequest {
            continuation: first.continuation,
            ..request
        };
        let replay = project_structural_query_at_snapshot(
            "structural.graph",
            &graph,
            &freshness(),
            &continuation,
            &snapshot,
            &query,
        )
        .unwrap();
        assert_eq!(
            replay,
            project_structural_query_at_snapshot(
                "structural.graph",
                &graph,
                &freshness(),
                &continuation,
                &snapshot,
                &query
            )
            .unwrap()
        );
        for (snapshot, query, request) in [
            (
                snapshot.clone(),
                serde_json::json!({"depth":20}),
                continuation.clone(),
            ),
            (
                SnapshotBinding {
                    snapshot_id: "snapshot:2".into(),
                    ..snapshot.clone()
                },
                query.clone(),
                continuation.clone(),
            ),
            (
                snapshot.clone(),
                query.clone(),
                StructuralProjectionRequest {
                    maximum_bytes: 5_000,
                    ..continuation.clone()
                },
            ),
        ] {
            let error = project_structural_query_at_snapshot(
                "structural.graph",
                &graph,
                &freshness(),
                &request,
                &snapshot,
                &query,
            )
            .unwrap_err();
            assert_eq!(error.kind, ErrorKind::StaleState);
        }
    }

    #[test]
    fn graph_pages_repeat_cross_page_dependency_and_containment_endpoints() {
        let graph = serde_json::json!({
            "nodes": [
                {"id": "a", "kind": "file"},
                {"id": "b", "kind": "file"},
                {"id": "parent", "kind": "package"}
            ],
            "edges": [{"source_id": "a", "target_id": "b", "kind": "direct_import"}],
            "containments": [{"parent_id": "parent", "child_id": "a", "is_primary": false}]
        });
        let request = StructuralProjectionRequest {
            maximum_items: Some(1),
            maximum_bytes: 2_000,
            ..StructuralProjectionRequest::default()
        };
        let mut continuation = None;
        let mut dependency_page = None;
        let mut containment_page = None;
        let mut pages = 0;
        loop {
            let page = project_structural_result(
                "structural.graph",
                &graph,
                &freshness(),
                &StructuralProjectionRequest {
                    continuation,
                    ..request.clone()
                },
            )
            .unwrap();
            pages += 1;
            if page.result["edges"]
                .as_array()
                .unwrap()
                .iter()
                .any(|edge| edge["source_id"] == "a" && edge["target_id"] == "b")
            {
                dependency_page = Some(page.result.clone());
            }
            if page.result["containments"]
                .as_array()
                .unwrap()
                .iter()
                .any(|containment| {
                    containment["parent_id"] == "parent" && containment["child_id"] == "a"
                })
            {
                containment_page = Some(page.result.clone());
            }
            continuation = page.continuation;
            if continuation.is_none() {
                break;
            }
        }
        assert_eq!(pages, 5);
        let dependency_page = dependency_page.unwrap();
        assert_eq!(
            dependency_page["page_boundary_node_ids"],
            serde_json::json!(["a", "b"])
        );
        for id in ["a", "b"] {
            assert!(
                dependency_page["nodes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|node| {
                        node["id"] == id && node["page_role"] == "relationship_endpoint"
                    })
            );
        }
        let containment_page = containment_page.unwrap();
        assert_eq!(
            containment_page["page_boundary_node_ids"],
            serde_json::json!(["a", "parent"])
        );
        for id in ["a", "parent"] {
            assert!(
                containment_page["nodes"]
                    .as_array()
                    .unwrap()
                    .iter()
                    .any(|node| {
                        node["id"] == id && node["page_role"] == "relationship_endpoint"
                    })
            );
        }
    }

    #[test]
    fn stale_or_cross_projection_continuations_fail_stably() {
        let source = paginated_fixture();
        let first = project_structural_result(
            "structural.search",
            &source,
            &freshness(),
            &StructuralProjectionRequest {
                maximum_bytes: 2_000,
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap();
        let error = project_structural_result(
            "structural.node",
            &source,
            &freshness(),
            &StructuralProjectionRequest {
                maximum_bytes: 2_000,
                continuation: first.continuation.clone(),
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap_err();
        assert_eq!(error.details["code"], "STRUCTURAL_CONTINUATION_STALE");

        let mut changed = source;
        changed["items"][0]["path"] = Value::String("src/renamed.rs".into());
        let error = project_structural_result(
            "structural.search",
            &changed,
            &freshness(),
            &StructuralProjectionRequest {
                maximum_bytes: 2_000,
                continuation: first.continuation,
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap_err();
        assert_eq!(error.details["code"], "STRUCTURAL_CONTINUATION_STALE");
    }

    #[test]
    fn snapshot_continuations_bind_operation_request_snapshot_and_result() {
        let source = paginated_fixture();
        let snapshot = SnapshotBinding {
            snapshot_id: "snapshot:one".into(),
            content_witness: "sha256:authority-one".into(),
        };
        let request = StructuralProjectionRequest {
            maximum_items: Some(2),
            maximum_bytes: 8_000,
            ..StructuralProjectionRequest::default()
        };
        let first = project_structural_result_at_snapshot(
            "structural.search",
            &source,
            &freshness(),
            &request,
            &snapshot,
        )
        .unwrap();
        let token = first.continuation.clone().unwrap();

        let mut changed_request = request.clone();
        changed_request.maximum_items = Some(3);
        let error = project_structural_result_at_snapshot(
            "structural.search",
            &source,
            &freshness(),
            &StructuralProjectionRequest {
                continuation: Some(token.clone()),
                ..changed_request
            },
            &snapshot,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
        assert_eq!(error.details["code"], "STRUCTURAL_CONTINUATION_STALE");

        let changed_snapshot = SnapshotBinding {
            snapshot_id: "snapshot:two".into(),
            content_witness: "sha256:authority-two".into(),
        };
        let error = project_structural_result_at_snapshot(
            "structural.search",
            &source,
            &freshness(),
            &StructuralProjectionRequest {
                continuation: Some(token),
                ..request.clone()
            },
            &changed_snapshot,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);

        let mut changed_result = source;
        changed_result["items"][0]["path"] = Value::String("src/changed.rs".into());
        let error = project_structural_result_at_snapshot(
            "structural.search",
            &changed_result,
            &freshness(),
            &StructuralProjectionRequest {
                continuation: first.continuation,
                ..request
            },
            &snapshot,
        )
        .unwrap_err();
        assert_eq!(error.kind, ErrorKind::StaleState);
    }

    #[test]
    fn invalid_operations_and_impossible_budgets_fail_without_partial_output() {
        let error = project_structural_result(
            "workflow.get_change_contract",
            &fixture(),
            &freshness(),
            &StructuralProjectionRequest::default(),
        )
        .unwrap_err();
        assert_eq!(error.details["code"], "STRUCTURAL_OPERATION_UNKNOWN");

        let error = project_structural_result(
            "structural.summary",
            &serde_json::json!({"summary":"x".repeat(2048)}),
            &freshness(),
            &StructuralProjectionRequest {
                maximum_bytes: MIN_STRUCTURAL_OUTPUT_BYTES,
                ..StructuralProjectionRequest::default()
            },
        )
        .unwrap_err();
        assert_eq!(error.details["code"], "STRUCTURAL_OUTPUT_BUDGET_TOO_SMALL");
    }

    fn ids(value: &Value) -> Vec<String> {
        value
            .get("items")
            .and_then(Value::as_array)
            .into_iter()
            .flatten()
            .filter_map(|item| item.get("id").and_then(Value::as_str).map(str::to_owned))
            .collect()
    }

    fn paginated_fixture() -> Value {
        let mut source = fixture();
        let template = source["items"][1].clone();
        let items = source["items"].as_array_mut().unwrap();
        for index in 0..20 {
            let mut item = template.clone();
            item["id"] = Value::String(format!("el:file:page-{index:02}"));
            item["path"] = Value::String(format!("src/page-{index:02}.rs"));
            items.push(item);
        }
        source
    }
}
