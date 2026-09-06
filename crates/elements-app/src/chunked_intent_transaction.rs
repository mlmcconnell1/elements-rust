//! Bounded, manifest-CAS mutations for indexed intent snapshots.
//!
//! A delta plan contains only the records being added or revised and the
//! chunk references it may replace.  Unchanged logical history remains in the
//! selected manifest and is addressed by immutable content witnesses.  The
//! plan is therefore suitable for review even when the logical intent set is
//! much larger than one request or process working set.
#![allow(clippy::missing_errors_doc)]

use std::{
    collections::{BTreeMap, BTreeSet},
    fs, io,
    path::Path,
};

use elements_schema::{
    ChunkItem, ChunkReference, ContentChunk, ContentWitness, IntentScope, IntentVersionSelection,
    IntentViewSourceKind, ProjectId, SnapshotAuthority, SnapshotCompatibility, SnapshotCounts,
    SnapshotManifest, SnapshotParent, SnapshotProvenance, SnapshotQuotas, V6Identity,
    V8IntentElement, V8PlannedCorrespondence, WorkingIntentLifecycle,
    compute_snapshot_root_witness, validate_v8_intent_element,
};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};

use crate::chunked_intent_store::{
    ChunkedIntentStore, IntentIndexEntry, IntentValidationFinding, IntentValidationReport,
    IntentValidationSeverity, build_chunk, intent_order_key, make_chunks,
};
use crate::{ErrorKind, MachineError};

pub const CHUNKED_INTENT_DELTA_SCHEMA_VERSION: &str = "elements.chunked-intent-delta/1.0";
pub const CHUNKED_INTENT_DELTA_RECEIPT_SCHEMA_VERSION: &str =
    "elements.chunked-intent-delta-receipt/1.0";
pub const CHUNKED_INTENT_DELTA_MAX_ITEMS: usize = 1024;
pub const CHUNKED_INTENT_DELTA_MAX_CORRESPONDENCES: usize = 2048;
pub const CHUNKED_INTENT_DELTA_MAX_ENCODED_BYTES: usize = 8 * 1024 * 1024;
const RECEIPT_PATH: &str = "intent/transactions.jsonl";
const RECEIPT_LOCK_PATH: &str = "intent/transactions.lock";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkedIntentMutationOperation {
    Add,
    Replace,
    Withdraw,
    Bootstrap,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedIntentSourceMetadata {
    pub project_id: ProjectId,
    pub source_id: V6Identity,
    pub kind: IntentViewSourceKind,
    pub precedence: u32,
    #[serde(default)]
    pub version: Option<IntentVersionSelection>,
    #[serde(default)]
    pub lifecycle: Option<WorkingIntentLifecycle>,
    #[serde(default)]
    pub scope: IntentScope,
    pub producer_id: V6Identity,
    pub producer_version: V6Identity,
    pub created_at: V6Identity,
    #[serde(default)]
    pub input_witnesses: BTreeMap<String, ContentWitness>,
    pub compatibility: SnapshotCompatibility,
    #[serde(default)]
    pub quotas: SnapshotQuotas,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedIntentElementDelta {
    pub element: V8IntentElement,
    /// Exact current revision required for a replacement or withdrawal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_revision_id: Option<V6Identity>,
    /// Exact current value witness required for a replacement or withdrawal.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expected_content_witness: Option<ContentWitness>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedIntentDeltaRequest {
    pub schema_version: String,
    pub operation: ChunkedIntentMutationOperation,
    pub manifest_id: V6Identity,
    pub snapshot_id: V6Identity,
    /// Required only for bootstrap; existing selected manifests carry this
    /// metadata forward without copying the logical set into the request.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub metadata: Option<ChunkedIntentSourceMetadata>,
    pub deltas: Vec<ChunkedIntentElementDelta>,
    #[serde(default)]
    pub correspondences: Vec<V8PlannedCorrespondence>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedIntentAffectedChunk {
    pub ordinal: u64,
    pub source_content_witness: ContentWitness,
    pub proposed_content_witnesses: Vec<ContentWitness>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedIntentDeltaPlan {
    pub schema_version: String,
    pub operation: ChunkedIntentMutationOperation,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_manifest_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_snapshot_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source_root_witness: Option<ContentWitness>,
    pub affected_chunks: Vec<ChunkedIntentAffectedChunk>,
    pub deltas: Vec<ChunkedIntentElementDelta>,
    /// Correspondence declarations are retained in the bounded review plan;
    /// they are validated against the proposed intent root but are not copied
    /// into an intent-element chunk.
    pub derived_correspondences: Vec<V8PlannedCorrespondence>,
    pub validation: IntentValidationReport,
    pub proposed_manifest: SnapshotManifest,
    pub plan_digest: ContentWitness,
}

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ChunkedIntentDeltaOutcome {
    Applied,
    RecoveredReceipt,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct ChunkedIntentDeltaReceipt {
    pub schema_version: String,
    pub plan_digest: ContentWitness,
    pub source_root_witness: Option<ContentWitness>,
    pub proposed_root_witness: ContentWitness,
    pub affected_chunks: Vec<ChunkedIntentAffectedChunk>,
    pub actor: V6Identity,
    pub applied_at: V6Identity,
    pub outcome: ChunkedIntentDeltaOutcome,
    pub record_witness: ContentWitness,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize)]
pub struct ChunkedIntentDeltaApplyResponse {
    pub status: &'static str,
    pub receipt: ChunkedIntentDeltaReceipt,
}

#[derive(Clone, Debug, Deserialize)]
struct StoredSourceMetadata {
    source_id: V6Identity,
    kind: IntentViewSourceKind,
    precedence: u32,
    version: Option<IntentVersionSelection>,
    lifecycle: Option<WorkingIntentLifecycle>,
    scope: IntentScope,
}

struct PreparedChunks {
    affected: Vec<ChunkedIntentAffectedChunk>,
    changed: Vec<ContentChunk>,
    references: Vec<ChunkReference>,
}

/// Plans a bounded mutation against the selected intent manifest.
///
/// Planning reads indexed metadata and only materializes chunks whose order
/// ranges receive a delta.  It never publishes chunks or changes selection.
pub fn plan_delta(
    store: &ChunkedIntentStore,
    request: &ChunkedIntentDeltaRequest,
) -> Result<ChunkedIntentDeltaPlan, MachineError> {
    validate_request(request)?;
    let source = store.selected_manifest()?;
    if request.operation == ChunkedIntentMutationOperation::Bootstrap && source.is_some() {
        return Err(conflict("bootstrap requires an unselected intent snapshot"));
    }
    if request.operation != ChunkedIntentMutationOperation::Bootstrap && source.is_none() {
        return Err(stale("intent delta requires a selected source snapshot"));
    }
    if request.operation == ChunkedIntentMutationOperation::Bootstrap && request.metadata.is_none()
    {
        return Err(invalid("bootstrap intent delta requires source metadata"));
    }
    let metadata = source_metadata(source.as_ref(), request.metadata.as_ref())?;
    let source_entries = if let Some(manifest) = &source {
        let report = store.validate_snapshot(manifest)?;
        if report.has_errors() {
            return Err(invalid("cannot mutate an invalid selected intent snapshot"));
        }
        store.indexed_entries(manifest)?
    } else {
        Vec::new()
    };
    validate_expected_revisions(&source_entries, request)?;
    let prepared = prepare_chunks(store, source.as_ref(), &request.manifest_id, request)?;
    let affected_chunks = prepared.affected;
    let changed_chunks = prepared.changed;
    let proposed_references = prepared.references;
    let parent_snapshot = source.as_ref().map(|manifest| SnapshotParent {
        snapshot_id: manifest.snapshot_id.clone(),
        root_witness: manifest.root_witness.clone(),
    });
    let mut manifest = SnapshotManifest {
        schema_version: elements_schema::SNAPSHOT_MANIFEST_SCHEMA_VERSION.into(),
        record_type: elements_schema::SNAPSHOT_MANIFEST_RECORD_TYPE.into(),
        manifest_id: request.manifest_id.clone(),
        snapshot_id: request.snapshot_id.clone(),
        project_id: metadata.project_id.clone(),
        dataset: elements_schema::SnapshotDatasetKind::Intent,
        authority: SnapshotAuthority::DeclaredIntent,
        parent_snapshot,
        root_witness: zero_witness(),
        counts: counts(&proposed_references),
        chunks: proposed_references,
        provenance: SnapshotProvenance {
            producer_id: metadata.producer_id.clone(),
            producer_version: metadata.producer_version.clone(),
            created_at: metadata.created_at.clone(),
            input_witnesses: metadata.input_witnesses.clone(),
        },
        compatibility: metadata.compatibility.clone(),
        quotas: metadata.quotas,
        extensions: source.as_ref().map_or_else(
            || source_extension(&metadata),
            |value| value.extensions.clone(),
        ),
    };
    manifest.root_witness = compute_snapshot_root_witness(&manifest)
        .map_err(|error| internal(format!("compute proposed intent root: {error}")))?;
    let validation = validate_candidate(
        &source_entries,
        &request.deltas,
        &request.correspondences,
        &manifest,
    );
    if validation.has_errors() {
        return Err(invalid("intent delta cross-chunk validation failed"));
    }
    let mut plan = ChunkedIntentDeltaPlan {
        schema_version: CHUNKED_INTENT_DELTA_SCHEMA_VERSION.into(),
        operation: request.operation,
        source_manifest_id: source.as_ref().map(|value| value.manifest_id.clone()),
        source_snapshot_id: source.as_ref().map(|value| value.snapshot_id.clone()),
        source_root_witness: source.as_ref().map(|value| value.root_witness.clone()),
        affected_chunks,
        deltas: request.deltas.clone(),
        derived_correspondences: request.correspondences.clone(),
        validation,
        proposed_manifest: manifest,
        plan_digest: zero_witness(),
    };
    plan.plan_digest = digest_plan(&plan)?;
    validate_plan(&plan)?;
    drop(changed_chunks);
    Ok(plan)
}

/// Applies a plan with one selected-manifest compare-and-set.  Reapplying the
/// same plan after selection succeeded is a recovered, idempotent result.
pub fn apply_delta(
    store: &ChunkedIntentStore,
    plan: &ChunkedIntentDeltaPlan,
    actor: V6Identity,
    applied_at: V6Identity,
) -> Result<ChunkedIntentDeltaApplyResponse, MachineError> {
    validate_plan(plan)?;
    let selected = store.selected_manifest()?;
    if selected.as_ref().map(|value| &value.root_witness)
        == Some(&plan.proposed_manifest.root_witness)
    {
        let receipt = receipt_for(
            plan,
            actor,
            applied_at,
            ChunkedIntentDeltaOutcome::RecoveredReceipt,
        )?;
        append_receipt(store, &receipt)?;
        return Ok(ChunkedIntentDeltaApplyResponse {
            status: "already_applied",
            receipt,
        });
    }
    let current_root = selected.as_ref().map(|value| &value.root_witness);
    if current_root != plan.source_root_witness.as_ref() {
        return Err(stale(
            "selected intent manifest changed after delta planning",
        ));
    }
    let prepared = prepare_chunks(
        store,
        selected.as_ref(),
        &plan.proposed_manifest.manifest_id,
        &ChunkedIntentDeltaRequest {
            schema_version: CHUNKED_INTENT_DELTA_SCHEMA_VERSION.into(),
            operation: plan.operation,
            manifest_id: plan.proposed_manifest.manifest_id.clone(),
            snapshot_id: plan.proposed_manifest.snapshot_id.clone(),
            metadata: None,
            deltas: plan.deltas.clone(),
            correspondences: plan.derived_correspondences.clone(),
        },
    )?;
    let changed_chunks = prepared.changed;
    let proposed_references = prepared.references;
    let manifest = if let Some(source) = selected.as_ref() {
        manifest_for_delta(
            source,
            &request_from_plan(plan)?,
            proposed_references,
            Some(source),
        )?
    } else {
        manifest_for_bootstrap(plan, proposed_references)?
    };
    if manifest != plan.proposed_manifest {
        return Err(conflict(
            "delta plan no longer reproduces its proposed manifest",
        ));
    }
    let expected_root = plan.source_root_witness.as_ref();
    store.publish_manifest_with_chunks(&manifest, &changed_chunks, expected_root)?;
    let receipt = receipt_for(plan, actor, applied_at, ChunkedIntentDeltaOutcome::Applied)?;
    append_receipt(store, &receipt)?;
    Ok(ChunkedIntentDeltaApplyResponse {
        status: "applied",
        receipt,
    })
}

pub fn validate_plan(plan: &ChunkedIntentDeltaPlan) -> Result<(), MachineError> {
    if plan.schema_version != CHUNKED_INTENT_DELTA_SCHEMA_VERSION {
        return Err(invalid("unsupported chunked intent delta plan schema"));
    }
    if plan.deltas.is_empty() || plan.deltas.len() > CHUNKED_INTENT_DELTA_MAX_ITEMS {
        return Err(invalid("chunked intent delta item bound exceeded"));
    }
    if plan.derived_correspondences.len() > CHUNKED_INTENT_DELTA_MAX_CORRESPONDENCES {
        return Err(invalid(
            "chunked intent delta correspondence bound exceeded",
        ));
    }
    if plan.proposed_manifest.dataset != elements_schema::SnapshotDatasetKind::Intent {
        return Err(invalid(
            "chunked intent delta proposed manifest is not intent",
        ));
    }
    for delta in &plan.deltas {
        if let Some(issue) = validate_v8_intent_element(&delta.element).issues.first() {
            return Err(invalid(format!("invalid intent delta element: {issue}")));
        }
    }
    validate_operation_tombstones(plan.operation, &plan.deltas)?;
    if !plan.proposed_manifest.validate().is_valid() {
        return Err(invalid("chunked intent delta proposed manifest is invalid"));
    }
    if plan.validation.root_witness != plan.proposed_manifest.root_witness.to_string()
        || plan.validation.snapshot_id != plan.proposed_manifest.snapshot_id.to_string()
    {
        return Err(invalid("chunked intent delta validation evidence is stale"));
    }
    if plan
        .source_snapshot_id
        .as_ref()
        .zip(plan.source_root_witness.as_ref())
        .is_some_and(|(snapshot_id, root)| {
            plan.proposed_manifest
                .parent_snapshot
                .as_ref()
                .is_none_or(|parent| {
                    &parent.snapshot_id != snapshot_id || &parent.root_witness != root
                })
        })
    {
        return Err(invalid(
            "chunked intent delta source root is not its manifest parent",
        ));
    }
    if plan.plan_digest != digest_plan(plan)? {
        return Err(invalid(
            "chunked intent delta plan digest does not match content",
        ));
    }
    let encoded = serde_json::to_vec(plan).map_err(|error| internal(error.to_string()))?;
    if encoded.len() > CHUNKED_INTENT_DELTA_MAX_ENCODED_BYTES {
        return Err(invalid(
            "chunked intent delta plan exceeds encoded-byte bound",
        ));
    }
    Ok(())
}

fn validate_request(request: &ChunkedIntentDeltaRequest) -> Result<(), MachineError> {
    if request.schema_version != CHUNKED_INTENT_DELTA_SCHEMA_VERSION {
        return Err(invalid("unsupported chunked intent delta request schema"));
    }
    if request.deltas.is_empty() || request.deltas.len() > CHUNKED_INTENT_DELTA_MAX_ITEMS {
        return Err(invalid("chunked intent delta item bound exceeded"));
    }
    if request.correspondences.len() > CHUNKED_INTENT_DELTA_MAX_CORRESPONDENCES {
        return Err(invalid(
            "chunked intent delta correspondence bound exceeded",
        ));
    }
    let encoded = serde_json::to_vec(request).map_err(|error| internal(error.to_string()))?;
    if encoded.len() > CHUNKED_INTENT_DELTA_MAX_ENCODED_BYTES {
        return Err(invalid(
            "chunked intent delta request exceeds encoded-byte bound",
        ));
    }
    for delta in &request.deltas {
        if !validate_v8_intent_element(&delta.element).is_valid() {
            return Err(invalid(
                "chunked intent delta contains an invalid intent element",
            ));
        }
    }
    validate_operation_tombstones(request.operation, &request.deltas)?;
    Ok(())
}

fn validate_operation_tombstones(
    operation: ChunkedIntentMutationOperation,
    deltas: &[ChunkedIntentElementDelta],
) -> Result<(), MachineError> {
    let must_be_tombstone = operation == ChunkedIntentMutationOperation::Withdraw;
    if deltas
        .iter()
        .any(|delta| delta.element.tombstone != must_be_tombstone)
    {
        let expectation = if must_be_tombstone {
            "withdraw deltas must be tombstones"
        } else {
            "bootstrap, add, and replace deltas must not be tombstones"
        };
        return Err(invalid(expectation));
    }
    Ok(())
}

fn source_metadata(
    source: Option<&SnapshotManifest>,
    requested: Option<&ChunkedIntentSourceMetadata>,
) -> Result<ChunkedIntentSourceMetadata, MachineError> {
    if let Some(manifest) = source {
        let value = manifest
            .extensions
            .get("x-elements/intent-source")
            .ok_or_else(|| invalid("selected intent manifest has no source metadata"))?;
        let metadata = serde_json::from_value::<StoredSourceMetadata>(value.clone())
            .map_err(|error| invalid(format!("decode selected intent metadata: {error}")))?;
        return Ok(ChunkedIntentSourceMetadata {
            project_id: manifest.project_id.clone(),
            source_id: metadata.source_id,
            kind: metadata.kind,
            precedence: metadata.precedence,
            version: metadata.version,
            lifecycle: metadata.lifecycle,
            scope: metadata.scope,
            producer_id: manifest.provenance.producer_id.clone(),
            producer_version: manifest.provenance.producer_version.clone(),
            created_at: manifest.provenance.created_at.clone(),
            input_witnesses: manifest.provenance.input_witnesses.clone(),
            compatibility: manifest.compatibility.clone(),
            quotas: manifest.quotas,
        });
    }
    requested
        .cloned()
        .ok_or_else(|| invalid("bootstrap intent metadata is missing"))
}

fn source_extension(metadata: &ChunkedIntentSourceMetadata) -> BTreeMap<String, serde_json::Value> {
    let value = serde_json::json!({
        "source_id": metadata.source_id,
        "kind": metadata.kind,
        "precedence": metadata.precedence,
        "version": metadata.version,
        "lifecycle": metadata.lifecycle,
        "scope": metadata.scope,
    });
    BTreeMap::from([("x-elements/intent-source".into(), value)])
}

fn validate_expected_revisions(
    entries: &[IntentIndexEntry],
    request: &ChunkedIntentDeltaRequest,
) -> Result<(), MachineError> {
    let mut current = BTreeMap::<&str, &IntentIndexEntry>::new();
    for entry in entries {
        let replace = current.get(entry.stable_id.as_str()).is_none_or(|old| {
            (entry.recorded_at.as_str(), entry.revision_id.as_str())
                > (old.recorded_at.as_str(), old.revision_id.as_str())
        });
        if replace {
            current.insert(entry.stable_id.as_str(), entry);
        }
    }
    let mut seen = BTreeSet::new();
    for delta in &request.deltas {
        if !seen.insert(delta.element.intent_element_id.as_str()) {
            return Err(invalid(
                "chunked intent delta contains duplicate identities",
            ));
        }
        let previous = current
            .get(delta.element.intent_element_id.as_str())
            .copied();
        match request.operation {
            ChunkedIntentMutationOperation::Add | ChunkedIntentMutationOperation::Bootstrap => {
                if previous.is_some() {
                    return Err(conflict("chunked intent add identity is already retained"));
                }
                if delta.expected_revision_id.is_some() || delta.expected_content_witness.is_some()
                {
                    return Err(invalid(
                        "new chunked intent deltas must not carry predecessors",
                    ));
                }
            }
            ChunkedIntentMutationOperation::Replace | ChunkedIntentMutationOperation::Withdraw => {
                let previous = previous.ok_or_else(|| not_found("chunked intent identity"))?;
                if delta.expected_revision_id.as_ref() != Some(&previous.revision_id)
                    || delta.expected_content_witness.as_ref() != previous.content_witness.as_ref()
                {
                    return Err(stale("chunked intent delta predecessor is stale"));
                }
            }
        }
    }
    Ok(())
}

#[allow(clippy::too_many_lines)] // Chunk placement and re-chunking must be reviewed as one operation.
fn prepare_chunks(
    store: &ChunkedIntentStore,
    source: Option<&SnapshotManifest>,
    manifest_id: &V6Identity,
    request: &ChunkedIntentDeltaRequest,
) -> Result<PreparedChunks, MachineError> {
    let Some(source) = source else {
        let items = request
            .deltas
            .iter()
            .map(item_for)
            .collect::<Result<Vec<_>, _>>()?;
        let quotas = request
            .metadata
            .as_ref()
            .map_or_else(SnapshotQuotas::default, |value| value.quotas);
        let chunks = make_chunks(manifest_id, &items, &quotas)?;
        let (chunks, refs) = rekey_chunks(chunks, manifest_id)?;
        let affected = vec![ChunkedIntentAffectedChunk {
            ordinal: 0,
            source_content_witness: zero_witness(),
            proposed_content_witnesses: refs
                .iter()
                .map(|value| value.content_witness.clone())
                .collect(),
        }];
        return Ok(PreparedChunks {
            affected,
            changed: chunks,
            references: refs,
        });
    };
    let quotas = source.quotas;
    let mut targets = BTreeMap::<u64, Vec<ChunkItem>>::new();
    let mut target_for_key = BTreeMap::<String, u64>::new();
    for delta in &request.deltas {
        let (key, item) = item_for(delta)?;
        if target_for_key.insert(key.clone(), 0).is_some() {
            return Err(invalid(
                "chunked intent delta contains duplicate order keys",
            ));
        }
        let ordinal = source
            .chunks
            .iter()
            .find(|reference| key <= reference.last_order_key)
            .map(|reference| reference.ordinal)
            .or_else(|| source.chunks.last().map(|reference| reference.ordinal))
            .ok_or_else(|| invalid("selected intent manifest has no valid chunk range"))?;
        target_for_key.insert(key, ordinal);
        targets.entry(ordinal).or_default().push(item);
    }
    let mut parts = Vec::<Part>::new();
    for reference in &source.chunks {
        if let Some(delta_items) = targets.remove(&reference.ordinal) {
            let original = store.read_manifest_chunk(source, reference)?;
            let original_items = original.items;
            let mut items = original_items.clone();
            let old_keys = items
                .iter()
                .map(|value| value.order_key.as_str())
                .collect::<BTreeSet<_>>();
            if delta_items
                .iter()
                .any(|value| old_keys.contains(value.order_key.as_str()))
            {
                return Err(conflict(
                    "chunked intent delta order key is already retained",
                ));
            }
            items.extend(delta_items);
            items.sort_by(|left, right| left.order_key.cmp(&right.order_key));
            let keyed = items
                .iter()
                .map(|item| (item.order_key.clone(), item.clone()))
                .collect::<Vec<_>>();
            let chunks = make_chunks(manifest_id, &keyed, &quotas)?;
            for chunk in chunks {
                if chunk.items == original_items {
                    parts.push(Part::Reuse(reference.clone()));
                } else {
                    parts.push(Part::Changed(chunk.items));
                }
            }
        } else {
            parts.push(Part::Reuse(reference.clone()));
        }
    }
    if !targets.is_empty() {
        return Err(invalid("chunked intent delta selected an unknown chunk"));
    }
    let (changed, references) = materialize_parts(parts, manifest_id, quotas)?;
    let target_keys = request
        .deltas
        .iter()
        .map(item_for)
        .collect::<Result<Vec<_>, _>>()?
        .into_iter()
        .fold(
            BTreeMap::<u64, BTreeSet<String>>::new(),
            |mut keys, (key, _)| {
                let ordinal = source
                    .chunks
                    .iter()
                    .find(|reference| key <= reference.last_order_key)
                    .map(|reference| reference.ordinal)
                    .or_else(|| source.chunks.last().map(|reference| reference.ordinal))
                    .unwrap_or(0);
                keys.entry(ordinal).or_default().insert(key);
                keys
            },
        );
    let affected = affected_from(source, &references, &changed, &target_keys);
    Ok(PreparedChunks {
        affected,
        changed,
        references,
    })
}

#[derive(Clone, Debug)]
enum Part {
    Reuse(ChunkReference),
    Changed(Vec<ChunkItem>),
}

fn materialize_parts(
    parts: Vec<Part>,
    manifest_id: &V6Identity,
    quotas: SnapshotQuotas,
) -> Result<(Vec<ContentChunk>, Vec<ChunkReference>), MachineError> {
    let mut chunks = Vec::new();
    let mut references = Vec::new();
    for part in parts {
        match part {
            Part::Reuse(reference) => references.push(ChunkReference {
                ordinal: references.len() as u64,
                ..reference
            }),
            Part::Changed(items) => {
                let keyed = items
                    .iter()
                    .map(|item| (item.order_key.clone(), item.clone()))
                    .collect::<Vec<_>>();
                let built = make_chunks(manifest_id, &keyed, &quotas)?;
                for chunk in built {
                    let ordinal = references.len() as u64;
                    let chunk = build_chunk(manifest_id, ordinal, chunk.items)?;
                    references.push(reference_for(ordinal, &chunk));
                    chunks.push(chunk);
                }
            }
        }
    }
    Ok((chunks, references))
}

fn rekey_chunks(
    chunks: Vec<ContentChunk>,
    manifest_id: &V6Identity,
) -> Result<(Vec<ContentChunk>, Vec<ChunkReference>), MachineError> {
    let mut output = Vec::new();
    let mut references = Vec::new();
    for chunk in chunks {
        let ordinal = output.len() as u64;
        let chunk = build_chunk(manifest_id, ordinal, chunk.items)?;
        references.push(reference_for(ordinal, &chunk));
        output.push(chunk);
    }
    Ok((output, references))
}

fn affected_from(
    source: &SnapshotManifest,
    references: &[ChunkReference],
    changed: &[ContentChunk],
    target_keys: &BTreeMap<u64, BTreeSet<String>>,
) -> Vec<ChunkedIntentAffectedChunk> {
    let changed_witnesses = changed
        .iter()
        .map(|value| value.content_witness.clone())
        .collect::<BTreeSet<_>>();
    source
        .chunks
        .iter()
        .filter_map(|old| {
            let target_keys = target_keys.get(&old.ordinal);
            let proposed = references
                .iter()
                .filter(|value| {
                    changed_witnesses.contains(&value.content_witness)
                        && target_keys.is_some_and(|keys| {
                            changed.iter().any(|chunk| {
                                chunk.content_witness == value.content_witness
                                    && chunk
                                        .items
                                        .iter()
                                        .any(|item| keys.contains(&item.order_key))
                            })
                        })
                })
                .map(|value| value.content_witness.clone())
                .collect::<Vec<_>>();
            (!proposed.is_empty()).then(|| ChunkedIntentAffectedChunk {
                ordinal: old.ordinal,
                source_content_witness: old.content_witness.clone(),
                proposed_content_witnesses: proposed,
            })
        })
        .collect()
}

fn manifest_for_delta(
    source: &SnapshotManifest,
    request: &ChunkedIntentDeltaRequest,
    references: Vec<ChunkReference>,
    parent: Option<&SnapshotManifest>,
) -> Result<SnapshotManifest, MachineError> {
    let mut manifest = source.clone();
    manifest.manifest_id = request.manifest_id.clone();
    manifest.snapshot_id = request.snapshot_id.clone();
    manifest.parent_snapshot = parent.map(|value| SnapshotParent {
        snapshot_id: value.snapshot_id.clone(),
        root_witness: value.root_witness.clone(),
    });
    manifest.root_witness = zero_witness();
    manifest.chunks = references;
    manifest.counts = counts(&manifest.chunks);
    manifest.root_witness = compute_snapshot_root_witness(&manifest)
        .map_err(|error| internal(format!("compute delta root: {error}")))?;
    Ok(manifest)
}

fn manifest_for_bootstrap(
    plan: &ChunkedIntentDeltaPlan,
    references: Vec<ChunkReference>,
) -> Result<SnapshotManifest, MachineError> {
    let mut manifest = plan.proposed_manifest.clone();
    manifest.chunks = references;
    manifest.counts = counts(&manifest.chunks);
    manifest.root_witness = zero_witness();
    manifest.root_witness = compute_snapshot_root_witness(&manifest)
        .map_err(|error| internal(format!("compute bootstrap intent root: {error}")))?;
    Ok(manifest)
}

fn request_from_plan(
    plan: &ChunkedIntentDeltaPlan,
) -> Result<ChunkedIntentDeltaRequest, MachineError> {
    let metadata = if plan.source_root_witness.is_none() {
        Some(metadata_from_manifest(&plan.proposed_manifest)?)
    } else {
        None
    };
    Ok(ChunkedIntentDeltaRequest {
        schema_version: CHUNKED_INTENT_DELTA_SCHEMA_VERSION.into(),
        operation: plan.operation,
        manifest_id: plan.proposed_manifest.manifest_id.clone(),
        snapshot_id: plan.proposed_manifest.snapshot_id.clone(),
        metadata,
        deltas: plan.deltas.clone(),
        correspondences: plan.derived_correspondences.clone(),
    })
}

fn metadata_from_manifest(
    manifest: &SnapshotManifest,
) -> Result<ChunkedIntentSourceMetadata, MachineError> {
    let value = manifest
        .extensions
        .get("x-elements/intent-source")
        .ok_or_else(|| invalid("intent manifest has no source metadata"))?;
    let stored = serde_json::from_value::<StoredSourceMetadata>(value.clone())
        .map_err(|error| invalid(format!("decode intent source metadata: {error}")))?;
    Ok(ChunkedIntentSourceMetadata {
        project_id: manifest.project_id.clone(),
        source_id: stored.source_id,
        kind: stored.kind,
        precedence: stored.precedence,
        version: stored.version,
        lifecycle: stored.lifecycle,
        scope: stored.scope,
        producer_id: manifest.provenance.producer_id.clone(),
        producer_version: manifest.provenance.producer_version.clone(),
        created_at: manifest.provenance.created_at.clone(),
        input_witnesses: manifest.provenance.input_witnesses.clone(),
        compatibility: manifest.compatibility.clone(),
        quotas: manifest.quotas,
    })
}

fn item_for(delta: &ChunkedIntentElementDelta) -> Result<(String, ChunkItem), MachineError> {
    let value =
        serde_json::to_value(&delta.element).map_err(|error| internal(error.to_string()))?;
    let order_key = intent_order_key(&delta.element, &value)?;
    Ok((order_key.clone(), ChunkItem { order_key, value }))
}

fn reference_for(ordinal: u64, chunk: &ContentChunk) -> ChunkReference {
    ChunkReference {
        ordinal,
        chunk_id: chunk.chunk_id.clone(),
        content_witness: chunk.content_witness.clone(),
        first_order_key: chunk.first_order_key.clone(),
        last_order_key: chunk.last_order_key.clone(),
        item_count: chunk.item_count,
        relationship_count: chunk.relationship_count,
        root_count: chunk.root_count,
        revision_count: chunk.revision_count,
        byte_count: chunk.byte_count,
    }
}

fn counts(references: &[ChunkReference]) -> SnapshotCounts {
    SnapshotCounts {
        item_count: references.iter().map(|value| value.item_count).sum(),
        relationship_count: references
            .iter()
            .map(|value| value.relationship_count)
            .sum(),
        root_count: references.iter().map(|value| value.root_count).sum(),
        revision_count: references.iter().map(|value| value.revision_count).sum(),
        byte_count: references.iter().map(|value| value.byte_count).sum(),
        chunk_count: references.len() as u64,
    }
}

#[allow(clippy::too_many_lines)]
fn validate_candidate(
    base: &[IntentIndexEntry],
    deltas: &[ChunkedIntentElementDelta],
    correspondences: &[V8PlannedCorrespondence],
    manifest: &SnapshotManifest,
) -> IntentValidationReport {
    let mut findings = Vec::new();
    let mut identities = base
        .iter()
        .map(|value| value.stable_id.to_string())
        .collect::<BTreeSet<_>>();
    let mut revisions = base
        .iter()
        .map(|value| value.revision_id.to_string())
        .collect::<BTreeSet<_>>();
    let mut parents = base
        .iter()
        .filter_map(|value| {
            value
                .parent_id
                .as_ref()
                .map(|parent| (value.stable_id.to_string(), parent.to_string()))
        })
        .collect::<BTreeMap<_, _>>();
    let mut roots = base
        .iter()
        .filter(|value| value.explicit_root)
        .map(|value| value.stable_id.to_string())
        .collect::<BTreeSet<_>>();
    for delta in deltas {
        let element = &delta.element;
        if !revisions.insert(element.revision_id.to_string()) {
            findings.push(finding(
                "identity.duplicate_revision",
                "a revision identity occurs more than once in the proposed snapshot",
                &element.intent_element_id.to_string(),
                manifest,
            ));
        }
        identities.insert(element.intent_element_id.to_string());
        if element.explicit_root && element.parent_id.is_some() {
            findings.push(finding(
                "root.parent_conflict",
                "an explicit root must not declare a parent",
                &element.intent_element_id.to_string(),
                manifest,
            ));
        }
        if let Some(parent) = &element.parent_id {
            parents.insert(element.intent_element_id.to_string(), parent.to_string());
        } else {
            parents.remove(element.intent_element_id.as_str());
        }
        if element.explicit_root {
            roots.insert(element.intent_element_id.to_string());
        }
    }
    for delta in deltas {
        if let Some(parent) = &delta.element.parent_id
            && !identities.contains(parent.as_str())
        {
            findings.push(finding(
                "parent.dangling",
                "an intent element references a parent identity absent from the proposed snapshot",
                &delta.element.intent_element_id.to_string(),
                manifest,
            ));
        }
    }
    for identity in identities.clone() {
        let mut seen = BTreeSet::new();
        let mut current = identity.clone();
        while let Some(parent) = parents.get(&current) {
            if !seen.insert(current.clone()) {
                findings.push(finding(
                    "containment.cycle",
                    "the proposed parent graph contains a containment cycle",
                    &current,
                    manifest,
                ));
                break;
            }
            current = parent.clone();
        }
    }
    if roots.len() > 1 {
        findings.push(IntentValidationFinding {
            code: "root.multiple_explicit".into(),
            severity: IntentValidationSeverity::Warning,
            message: "the proposed snapshot contains multiple explicit roots".into(),
            count: 1,
            examples: Vec::new(),
            affected_snapshot_id: manifest.snapshot_id.to_string(),
            affected_chunks: Vec::new(),
            affected_chunks_total: roots.len() as u64,
            remediation: "review root binding or retain the roots intentionally".into(),
        });
    }
    let mut versions_by_identity = BTreeMap::<String, BTreeSet<_>>::new();
    for entry in base {
        versions_by_identity
            .entry(entry.stable_id.to_string())
            .or_default()
            .insert((entry.revision_id.clone(), entry.content_witness.clone()));
    }
    for delta in deltas {
        versions_by_identity
            .entry(delta.element.intent_element_id.to_string())
            .or_default()
            .insert((
                delta.element.revision_id.clone(),
                delta.element.content_witness.clone(),
            ));
    }
    for correspondence in correspondences {
        if let Some(issue) = elements_schema::validate_v8_planned_correspondence(correspondence)
            .issues
            .first()
        {
            findings.push(finding(
                "correspondence.schema_error",
                &issue.to_string(),
                &correspondence.planned_correspondence_id.to_string(),
                manifest,
            ));
        } else if !identities.contains(correspondence.intent_element_id.as_str()) {
            findings.push(finding(
                "correspondence.dangling_intent",
                "correspondence references an intent identity absent from the proposed snapshot",
                &correspondence.intent_element_id.to_string(),
                manifest,
            ));
        } else if let IntentVersionSelection::Pinned {
            revision_id,
            witness,
            ..
        } = &correspondence.intent_version
        {
            let matches_identity = versions_by_identity
                .get(correspondence.intent_element_id.as_str())
                .is_some_and(|versions| {
                    versions.contains(&(revision_id.clone(), Some(witness.clone())))
                });
            if !matches_identity {
                findings.push(finding("correspondence.pinned_revision_mismatch", "pinned correspondence revision or witness is absent from the proposed snapshot", &correspondence.intent_element_id.to_string(), manifest));
            }
        }
    }
    let total = findings
        .iter()
        .map(|value: &IntentValidationFinding| value.count)
        .sum();
    IntentValidationReport {
        schema_version: crate::chunked_intent_store::CHUNKED_INTENT_VALIDATION_SCHEMA_VERSION
            .into(),
        snapshot_id: manifest.snapshot_id.to_string(),
        root_witness: manifest.root_witness.to_string(),
        scanned_chunks: manifest.chunks.len() as u64,
        scanned_items: manifest.counts.item_count,
        total_findings: total,
        findings,
        findings_truncated: false,
    }
}

fn finding(
    code: &str,
    message: &str,
    identity: &str,
    manifest: &SnapshotManifest,
) -> IntentValidationFinding {
    IntentValidationFinding {
        code: code.into(),
        severity: IntentValidationSeverity::Error,
        message: message.into(),
        count: 1,
        examples: vec![crate::chunked_intent_store::IntentValidationExample {
            identity: identity.into(),
            revision_id: None,
            parent_id: None,
            chunk_ordinals: Vec::new(),
        }],
        affected_snapshot_id: manifest.snapshot_id.to_string(),
        affected_chunks: Vec::new(),
        affected_chunks_total: 0,
        remediation: "repair the delta and publish a valid intent snapshot".into(),
    }
}

fn digest_plan(plan: &ChunkedIntentDeltaPlan) -> Result<ContentWitness, MachineError> {
    let mut value = plan.clone();
    value.plan_digest = zero_witness();
    let bytes = serde_json::to_vec(&value).map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.chunked-intent-delta/plan/1\0");
    digest.update(bytes);
    ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(error.to_string()))
}

fn receipt_for(
    plan: &ChunkedIntentDeltaPlan,
    actor: V6Identity,
    applied_at: V6Identity,
    outcome: ChunkedIntentDeltaOutcome,
) -> Result<ChunkedIntentDeltaReceipt, MachineError> {
    let mut receipt = ChunkedIntentDeltaReceipt {
        schema_version: CHUNKED_INTENT_DELTA_RECEIPT_SCHEMA_VERSION.into(),
        plan_digest: plan.plan_digest.clone(),
        source_root_witness: plan.source_root_witness.clone(),
        proposed_root_witness: plan.proposed_manifest.root_witness.clone(),
        affected_chunks: plan.affected_chunks.clone(),
        actor,
        applied_at,
        outcome,
        record_witness: zero_witness(),
    };
    let bytes = serde_json::to_vec(&receipt).map_err(|error| internal(error.to_string()))?;
    let mut digest = Sha256::new();
    digest.update(b"elements.chunked-intent-delta/receipt/1\0");
    digest.update(bytes);
    receipt.record_witness = ContentWitness::new(format!("sha256:{:x}", digest.finalize()))
        .map_err(|error| internal(error.to_string()))?;
    Ok(receipt)
}

fn append_receipt(
    store: &ChunkedIntentStore,
    receipt: &ChunkedIntentDeltaReceipt,
) -> Result<(), MachineError> {
    let path = store.root().join(RECEIPT_PATH);
    let lock_path = store.root().join(RECEIPT_LOCK_PATH);
    if let Some(parent) = path.parent() {
        fs::create_dir_all(parent)
            .map_err(|error| io_error("create intent transaction ledger", parent, &error))?;
    }
    let _lock = crate::intent_set_transaction_gate::acquire_lock(&lock_path)?;
    let encoded = serde_json::to_vec(receipt).map_err(|error| internal(error.to_string()))?;
    let mut existing = match fs::read(&path) {
        Ok(bytes) => bytes,
        Err(error) if error.kind() == io::ErrorKind::NotFound => Vec::new(),
        Err(error) => return Err(io_error("read intent transaction ledger", &path, &error)),
    };
    if existing
        .split(|byte| *byte == b'\n')
        .any(|line| line == encoded.as_slice())
    {
        return Ok(());
    }
    if !existing.is_empty() && !existing.ends_with(b"\n") {
        existing.push(b'\n');
    }
    existing.extend_from_slice(&encoded);
    existing.push(b'\n');
    crate::merge::write_file(&path, &existing)
}

fn zero_witness() -> ContentWitness {
    ContentWitness::new(format!("sha256:{}", "0".repeat(64))).expect("zero witness")
}
fn invalid(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::InvalidInput, message.into(), false)
}
fn conflict(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Conflict, message.into(), true)
}
fn stale(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::StaleState, message.into(), true)
}
fn not_found(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::NotFound, message.into(), false)
}
fn internal(message: impl Into<String>) -> MachineError {
    MachineError::new(ErrorKind::Internal, message.into(), false)
}
fn io_error(operation: &str, path: &Path, error: &io::Error) -> MachineError {
    MachineError::new(
        ErrorKind::Internal,
        format!("{operation} {}: {error}", path.display()),
        true,
    )
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::chunked_intent_store::{ChunkedIntentStore, IntentSnapshotDraft};
    use elements_schema::{IntentViewSource, V8_INTENT_ELEMENT_SCHEMA_VERSION};
    use tempfile::tempdir;

    fn id(value: &str) -> V6Identity {
        V6Identity::new(value).unwrap()
    }

    fn element(identity: &str, revision: &str, recorded_at: &str) -> V8IntentElement {
        V8IntentElement {
            schema_version: V8_INTENT_ELEMENT_SCHEMA_VERSION.into(),
            record_type: "intent_element".into(),
            intent_element_id: id(identity),
            revision_id: id(revision),
            content_witness: Some(
                ContentWitness::new(format!("sha256:{:x}", Sha256::digest(revision.as_bytes())))
                    .unwrap(),
            ),
            lifecycle: WorkingIntentLifecycle::Working,
            project_id: None,
            parent_id: None,
            explicit_root: false,
            kind: id("kind:service"),
            observed_kind: None,
            name: Some(identity.into()),
            repo_relative_path: None,
            language: None,
            selector: None,
            scope: IntentScope::default(),
            tombstone: false,
            content: serde_json::json!({"identity": identity}),
            recorded_at: recorded_at.into(),
            extensions: BTreeMap::new(),
        }
    }

    fn quotas() -> SnapshotQuotas {
        SnapshotQuotas {
            max_chunk_items: 1,
            ..SnapshotQuotas::default()
        }
    }

    fn initial_store() -> (tempfile::TempDir, ChunkedIntentStore) {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let source = IntentViewSource {
            source_id: id("source:working"),
            kind: IntentViewSourceKind::Working,
            precedence: 0,
            version: None,
            lifecycle: None,
            elements: vec![element("intent:a", "revision:a1", "2026-08-31T00:00:00Z")],
            scope: IntentScope::default(),
        };
        store
            .publish_source(
                &IntentSnapshotDraft {
                    manifest_id: id("manifest:initial"),
                    snapshot_id: id("snapshot:initial"),
                    project_id: ProjectId::new("project:test").unwrap(),
                    source,
                    parent_snapshot: None,
                    producer_id: id("producer:test"),
                    producer_version: id("version:test"),
                    created_at: id("2026-08-31T00:00:00Z"),
                    input_witnesses: BTreeMap::new(),
                    compatibility: SnapshotCompatibility {
                        reader_schema_version: "elements.intent-element/8.0".into(),
                        export_formats: Vec::new(),
                        features: Vec::new(),
                    },
                    quotas: quotas(),
                },
                None,
            )
            .unwrap();
        (root, store)
    }

    fn request(
        operation: ChunkedIntentMutationOperation,
        manifest_id: &str,
        snapshot_id: &str,
        deltas: Vec<ChunkedIntentElementDelta>,
    ) -> ChunkedIntentDeltaRequest {
        ChunkedIntentDeltaRequest {
            schema_version: CHUNKED_INTENT_DELTA_SCHEMA_VERSION.into(),
            operation,
            manifest_id: id(manifest_id),
            snapshot_id: id(snapshot_id),
            metadata: None,
            deltas,
            correspondences: Vec::new(),
        }
    }

    fn pinned_correspondence(
        intent_element_id: &str,
        revision_id: &V6Identity,
        witness: &ContentWitness,
    ) -> V8PlannedCorrespondence {
        serde_json::from_value(serde_json::json!({
            "schema_version": "elements.planned-correspondence/2.0",
            "record_type": "planned_correspondence",
            "planned_correspondence_id": "planned:transaction-test",
            "intent_element_id": intent_element_id,
            "intent_version": {
                "mode": "pinned",
                "revision_id": revision_id,
                "witness": witness,
            },
            "applicability": {"project_id": "project:test"},
            "match": {
                "element_kind": "kind:service",
                "cardinality": "any"
            }
        }))
        .unwrap()
    }

    #[test]
    fn pinned_correspondence_binds_revision_and_witness_to_its_identity() {
        let cases = [
            ("same_batch_matching", false, "intent:other", true),
            ("same_batch_foreign", false, "intent:a", false),
            ("retained_matching", true, "intent:other", true),
            ("retained_foreign", true, "intent:a", false),
        ];
        for (case, retain_foreign, correspondence_identity, expected_valid) in cases {
            let (_root, store) = initial_store();
            let foreign = element("intent:other", "revision:other", "2026-08-31T00:01:00Z");
            if retain_foreign {
                let seed = request(
                    ChunkedIntentMutationOperation::Add,
                    "manifest:seed-other",
                    "snapshot:seed-other",
                    vec![ChunkedIntentElementDelta {
                        element: foreign.clone(),
                        expected_revision_id: None,
                        expected_content_witness: None,
                    }],
                );
                let seed_plan = plan_delta(&store, &seed).unwrap();
                apply_delta(&store, &seed_plan, id("actor:test"), id("time:seed-other")).unwrap();
            }
            let delta_element = if retain_foreign {
                element("intent:new", "revision:new", "2026-08-31T00:02:00Z")
            } else {
                foreign.clone()
            };
            let mut request = request(
                ChunkedIntentMutationOperation::Add,
                &format!("manifest:{case}"),
                &format!("snapshot:{case}"),
                vec![ChunkedIntentElementDelta {
                    element: delta_element,
                    expected_revision_id: None,
                    expected_content_witness: None,
                }],
            );
            request.correspondences.push(pinned_correspondence(
                correspondence_identity,
                &foreign.revision_id,
                foreign.content_witness.as_ref().unwrap(),
            ));
            let result = plan_delta(&store, &request);
            assert_eq!(result.is_ok(), expected_valid, "case {case}");
            if !expected_valid {
                assert_eq!(
                    result.unwrap_err().kind,
                    ErrorKind::InvalidInput,
                    "case {case}"
                );
            }
        }
    }

    #[test]
    fn mutation_operations_enforce_tombstone_semantics() {
        let cases = [
            (ChunkedIntentMutationOperation::Bootstrap, true),
            (ChunkedIntentMutationOperation::Add, true),
            (ChunkedIntentMutationOperation::Replace, true),
            (ChunkedIntentMutationOperation::Withdraw, false),
        ];
        for (operation, tombstone) in cases {
            let mut value = element("intent:test", "revision:test", "2026-08-31T00:01:00Z");
            value.tombstone = tombstone;
            if tombstone {
                value.content = serde_json::Value::Null;
            }
            let request = request(
                operation,
                "manifest:operation-test",
                "snapshot:operation-test",
                vec![ChunkedIntentElementDelta {
                    element: value,
                    expected_revision_id: None,
                    expected_content_witness: None,
                }],
            );
            assert_eq!(
                validate_request(&request).unwrap_err().kind,
                ErrorKind::InvalidInput,
                "operation {operation:?}"
            );
        }
    }

    #[test]
    fn add_replace_and_withdraw_rewrite_only_the_affected_chunk() {
        let (_root, store) = initial_store();
        let first = store.selected_manifest().unwrap().unwrap();
        let original_chunk = first.chunks[0].content_witness.clone();
        let add = request(
            ChunkedIntentMutationOperation::Add,
            "manifest:add",
            "snapshot:add",
            vec![ChunkedIntentElementDelta {
                element: element("intent:z", "revision:z1", "2026-08-31T00:01:00Z"),
                expected_revision_id: None,
                expected_content_witness: None,
            }],
        );
        let add_plan = plan_delta(&store, &add).unwrap();
        assert_eq!(add_plan.deltas.len(), 1);
        assert_eq!(
            add_plan.source_root_witness,
            Some(first.root_witness.clone())
        );
        assert!(add_plan.validation.is_valid());
        apply_delta(&store, &add_plan, id("actor:test"), id("time:add")).unwrap();
        let after_add = store.selected_manifest().unwrap().unwrap();
        assert_eq!(after_add.counts.item_count, 2);
        assert_eq!(after_add.chunks[0].content_witness, original_chunk);

        let entries = store.indexed_entries(&after_add).unwrap();
        let current = entries
            .iter()
            .find(|entry| entry.stable_id == id("intent:z"))
            .unwrap();
        let mut replacement = store.read_entry(&after_add, current).unwrap();
        replacement.revision_id = id("revision:z2");
        replacement.recorded_at = "2026-08-31T00:02:00Z".into();
        replacement.content = serde_json::json!({"identity": "intent:z", "changed": true});
        let replace = request(
            ChunkedIntentMutationOperation::Replace,
            "manifest:replace",
            "snapshot:replace",
            vec![ChunkedIntentElementDelta {
                element: replacement,
                expected_revision_id: Some(current.revision_id.clone()),
                expected_content_witness: current.content_witness.clone(),
            }],
        );
        let replace_plan = plan_delta(&store, &replace).unwrap();
        apply_delta(&store, &replace_plan, id("actor:test"), id("time:replace")).unwrap();
        let replaced = store.selected_manifest().unwrap().unwrap();
        let current = store
            .indexed_entries(&replaced)
            .unwrap()
            .into_iter()
            .filter(|entry| entry.stable_id == id("intent:z"))
            .max_by(|left, right| {
                (left.recorded_at.as_str(), left.revision_id.as_str())
                    .cmp(&(right.recorded_at.as_str(), right.revision_id.as_str()))
            })
            .unwrap();
        let mut tombstone = store.read_entry(&replaced, &current).unwrap();
        tombstone.revision_id = id("revision:z3");
        tombstone.recorded_at = "2026-08-31T00:03:00Z".into();
        tombstone.tombstone = true;
        tombstone.content = serde_json::Value::Null;
        let withdraw = request(
            ChunkedIntentMutationOperation::Withdraw,
            "manifest:withdraw",
            "snapshot:withdraw",
            vec![ChunkedIntentElementDelta {
                element: tombstone,
                expected_revision_id: Some(current.revision_id),
                expected_content_witness: current.content_witness,
            }],
        );
        let withdraw_plan = plan_delta(&store, &withdraw).unwrap();
        apply_delta(
            &store,
            &withdraw_plan,
            id("actor:test"),
            id("time:withdraw"),
        )
        .unwrap();
        let final_manifest = store.selected_manifest().unwrap().unwrap();
        assert_eq!(final_manifest.counts.item_count, 4);
        assert_eq!(
            final_manifest.parent_snapshot.unwrap().snapshot_id,
            id("snapshot:replace")
        );
    }

    #[test]
    fn stale_plans_and_invalid_cross_chunk_deltas_are_atomic() {
        let (_root, store) = initial_store();
        let first = store.selected_manifest().unwrap().unwrap();
        let one = request(
            ChunkedIntentMutationOperation::Add,
            "manifest:one",
            "snapshot:one",
            vec![ChunkedIntentElementDelta {
                element: element("intent:one", "revision:one", "2026-08-31T00:04:00Z"),
                expected_revision_id: None,
                expected_content_witness: None,
            }],
        );
        let two = request(
            ChunkedIntentMutationOperation::Add,
            "manifest:two",
            "snapshot:two",
            vec![ChunkedIntentElementDelta {
                element: element("intent:two", "revision:two", "2026-08-31T00:05:00Z"),
                expected_revision_id: None,
                expected_content_witness: None,
            }],
        );
        let one_plan = plan_delta(&store, &one).unwrap();
        let two_plan = plan_delta(&store, &two).unwrap();
        apply_delta(&store, &one_plan, id("actor:test"), id("time:one")).unwrap();
        assert_eq!(
            apply_delta(&store, &two_plan, id("actor:test"), id("time:two"))
                .unwrap_err()
                .kind,
            ErrorKind::StaleState
        );
        assert_ne!(
            store.selected_manifest().unwrap().unwrap().root_witness,
            two_plan.proposed_manifest.root_witness
        );

        let invalid = request(
            ChunkedIntentMutationOperation::Add,
            "manifest:invalid",
            "snapshot:invalid",
            vec![ChunkedIntentElementDelta {
                element: {
                    let mut value =
                        element("intent:invalid", "revision:invalid", "2026-08-31T00:06:00Z");
                    value.parent_id = Some(id("intent:missing"));
                    value
                },
                expected_revision_id: None,
                expected_content_witness: None,
            }],
        );
        assert_eq!(
            plan_delta(&store, &invalid).unwrap_err().kind,
            ErrorKind::InvalidInput
        );
        assert_eq!(
            store.selected_manifest().unwrap().unwrap().snapshot_id,
            id("snapshot:one")
        );
        assert_eq!(first.snapshot_id, id("snapshot:initial"));
    }

    #[test]
    fn exact_retry_returns_idempotent_success() {
        let (_root, store) = initial_store();
        let request = request(
            ChunkedIntentMutationOperation::Add,
            "manifest:retry",
            "snapshot:retry",
            vec![ChunkedIntentElementDelta {
                element: element("intent:retry", "revision:retry", "2026-08-31T00:07:00Z"),
                expected_revision_id: None,
                expected_content_witness: None,
            }],
        );
        let plan = plan_delta(&store, &request).unwrap();
        let first = apply_delta(&store, &plan, id("actor:test"), id("time:retry")).unwrap();
        let retry = apply_delta(&store, &plan, id("actor:test"), id("time:retry")).unwrap();
        assert_eq!(first.status, "applied");
        assert_eq!(retry.status, "already_applied");
        assert_eq!(
            first.receipt.proposed_root_witness,
            retry.receipt.proposed_root_witness
        );
    }

    #[test]
    fn bootstrap_uses_declared_quotas_and_manifest_metadata() {
        let root = tempdir().unwrap();
        let store = ChunkedIntentStore::open(root.path()).unwrap();
        let mut request = request(
            ChunkedIntentMutationOperation::Bootstrap,
            "manifest:bootstrap",
            "snapshot:bootstrap",
            vec![ChunkedIntentElementDelta {
                element: element(
                    "intent:bootstrap",
                    "revision:bootstrap",
                    "2026-08-31T00:08:00Z",
                ),
                expected_revision_id: None,
                expected_content_witness: None,
            }],
        );
        request.metadata = Some(ChunkedIntentSourceMetadata {
            project_id: ProjectId::new("project:bootstrap").unwrap(),
            source_id: id("source:bootstrap"),
            kind: IntentViewSourceKind::Working,
            precedence: 0,
            version: None,
            lifecycle: None,
            scope: IntentScope::default(),
            producer_id: id("producer:bootstrap"),
            producer_version: id("version:bootstrap"),
            created_at: id("2026-08-31T00:08:00Z"),
            input_witnesses: BTreeMap::new(),
            compatibility: SnapshotCompatibility {
                reader_schema_version: "elements.intent-element/8.0".into(),
                export_formats: Vec::new(),
                features: Vec::new(),
            },
            quotas: quotas(),
        });
        let plan = plan_delta(&store, &request).unwrap();
        assert!(plan.source_root_witness.is_none());
        apply_delta(&store, &plan, id("actor:bootstrap"), id("time:bootstrap")).unwrap();
        let selected = store.selected_manifest().unwrap().unwrap();
        assert_eq!(
            selected.project_id,
            ProjectId::new("project:bootstrap").unwrap()
        );
        assert_eq!(selected.quotas.max_chunk_items, 1);
    }
}
