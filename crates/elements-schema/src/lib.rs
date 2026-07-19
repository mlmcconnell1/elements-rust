//! Versioned architecture record types and validation.

mod annotation;
mod ccsm;
mod intent;

pub use annotation::*;
pub use ccsm::*;
pub use intent::*;

/// Stable crate identity used by initial workspace dependency checks.
pub const CRATE_NAME: &str = "elements-schema";

/// The current canonical model version emitted by the Rust architecture engine.
pub const CCSM_VERSION: &str = "0.1.0";
