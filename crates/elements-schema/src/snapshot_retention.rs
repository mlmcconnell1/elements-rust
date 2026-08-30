//! Versioned retention claims for safe, explicit chunk reclamation.
//!
//! Retention claims are inputs to inspection, not deletion instructions.  A
//! caller must name the exact authority or content witnesses it wants to keep;
//! a later destructive operation, if ever added, must be a separate command.

use serde::{Deserialize, Serialize};

use crate::{ContentWitness, SnapshotDatasetKind, V6Identity};

/// Version of the retention-claim and reclamation-report contract.
pub const SNAPSHOT_RETENTION_SCHEMA_VERSION: &str = "elements.snapshot-retention/1.0";

/// Why a snapshot or chunk remains reachable for retention purposes.
#[derive(Clone, Copy, Debug, Deserialize, Eq, Ord, PartialEq, PartialOrd, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum SnapshotRetentionState {
    Selected,
    RetainedHistory,
    Pinned,
    DecisionEvidence,
    MigrationEvidence,
    ActiveReader,
    IncompleteUpload,
    RecoveryWindow,
}

/// One explicit retention claim.  Manifest claims retain every chunk selected
/// by that exact manifest; chunk witnesses are useful for readers, uploads, or
/// evidence that refer to content without selecting a complete manifest.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRetentionClaim {
    pub claim_id: V6Identity,
    pub state: SnapshotRetentionState,
    pub dataset: SnapshotDatasetKind,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub manifest_id: Option<V6Identity>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub root_witness: Option<ContentWitness>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub chunk_witnesses: Vec<ContentWitness>,
    /// An informational provider-owned expiry marker.  The inspector treats
    /// a supplied claim as active; expiry evaluation belongs to its caller so
    /// inspection remains deterministic and does not read the wall clock.
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub expires_at: Option<V6Identity>,
}

impl SnapshotRetentionClaim {
    /// Creates a claim for one exact manifest and its selected chunks.
    #[must_use]
    pub fn manifest(
        claim_id: V6Identity,
        state: SnapshotRetentionState,
        dataset: SnapshotDatasetKind,
        manifest_id: V6Identity,
        root_witness: ContentWitness,
    ) -> Self {
        Self {
            claim_id,
            state,
            dataset,
            manifest_id: Some(manifest_id),
            root_witness: Some(root_witness),
            chunk_witnesses: Vec::new(),
            expires_at: None,
        }
    }

    /// Creates a claim for exact content witnesses without selecting a
    /// complete manifest.
    #[must_use]
    pub fn chunks(
        claim_id: V6Identity,
        state: SnapshotRetentionState,
        dataset: SnapshotDatasetKind,
        chunk_witnesses: Vec<ContentWitness>,
    ) -> Self {
        Self {
            claim_id,
            state,
            dataset,
            manifest_id: None,
            root_witness: None,
            chunk_witnesses,
            expires_at: None,
        }
    }
}

/// Inputs to the read-only reclamation inspector.
#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct SnapshotRetentionPolicy {
    pub schema_version: String,
    pub claims: Vec<SnapshotRetentionClaim>,
    /// Safety default: an unclaimed immutable manifest is still considered
    /// retained history until an operator explicitly opts out.
    pub retain_unclaimed_manifests: bool,
}

impl Default for SnapshotRetentionPolicy {
    fn default() -> Self {
        Self {
            schema_version: SNAPSHOT_RETENTION_SCHEMA_VERSION.into(),
            claims: Vec::new(),
            retain_unclaimed_manifests: true,
        }
    }
}
