//! Versioned architecture record types and validation.

mod annotation;
mod architecture_decision_gate;
mod ccsm;
mod change_ledger;
mod change_provider;
mod chunked_snapshot;
mod intent;
mod intent_scaffold_coverage;
mod intent_set_transaction;
mod reconciliation_bundle;
mod reference;
mod retained_reconciliation_checkpoint;
mod review_packet;
mod snapshot_retention;
mod specification_v6;
mod specification_v7;
mod specification_v72;
mod specification_v8;

pub use annotation::*;
pub use architecture_decision_gate::*;
pub use ccsm::*;
pub use change_ledger::*;
pub use change_provider::*;
pub use chunked_snapshot::*;
pub use intent::*;
pub use intent_scaffold_coverage::*;
pub use intent_set_transaction::*;
pub use reconciliation_bundle::*;
pub use reference::*;
pub use retained_reconciliation_checkpoint::*;
pub use review_packet::*;
pub use snapshot_retention::*;
pub use specification_v6::*;
pub use specification_v7::*;
pub use specification_v8::*;
pub use specification_v72::*;

/// Stable crate identity used by initial workspace dependency checks.
pub const CRATE_NAME: &str = "elements-schema";

/// Maximum encoded Content-Length payload for one viewer-session frame.
///
/// The session protocol and the operation registry both expose this shared
/// value so the advertised transport ceiling cannot drift from enforcement.
pub const MAX_SESSION_FRAME_BYTES: usize = 16 * 1024 * 1024;

/// The current canonical model version emitted by the Rust architecture engine.
pub const CCSM_VERSION: &str = "0.1.0";
