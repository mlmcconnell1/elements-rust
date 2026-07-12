//! Versioned architecture record types and validation.

mod annotation;
mod ccsm;

pub use annotation::*;
pub use ccsm::*;

/// Stable crate identity used by initial workspace dependency checks.
pub const CRATE_NAME: &str = "arch-schema";

/// The current canonical model version emitted by the Rust architecture engine.
pub const CCSM_VERSION: &str = "0.1.0";
