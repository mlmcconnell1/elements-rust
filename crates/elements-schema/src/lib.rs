//! Versioned architecture record types and validation.

mod annotation;
mod ccsm;
mod change_ledger;
mod change_provider;
mod intent;
mod reference;

pub use annotation::*;
pub use ccsm::*;
pub use change_ledger::*;
pub use change_provider::*;
pub use intent::*;
pub use reference::*;

/// Stable crate identity used by initial workspace dependency checks.
pub const CRATE_NAME: &str = "elements-schema";

/// The current canonical model version emitted by the Rust architecture engine.
pub const CCSM_VERSION: &str = "0.1.0";
