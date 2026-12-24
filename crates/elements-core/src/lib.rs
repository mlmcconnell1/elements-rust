//! Normalized architecture model, loading, indexes, and analysis.

use std::{error::Error, fmt};

pub mod analysis;
pub mod change_ledger;
pub mod correspondence;
pub mod correspondence_v8;
pub mod datasource;
pub mod extraction;
pub mod goextract;
mod graph;
pub mod guardrails_v8;
pub mod intent;
pub mod intent_scaffold_coverage;
pub mod intent_set;
pub mod intent_view;
pub mod jsonl;
pub mod lineage;
mod model;
mod overlay;
pub mod planned_assertions;
pub mod planned_correspondence;
pub mod pyextract;
pub mod reconciliation_v6;
pub mod registry;
pub mod rustextract;
pub mod semantic_graph;
pub mod strands;
pub mod type_uses;
pub mod web;

pub use analysis::*;
pub use correspondence_v8::{
    V8ObservedState, V8ResolutionError, V8ResolutionOptions, resolve_v8_correspondence,
};
pub use graph::{ArchitectureGraph, GraphEdge, RelationKind};
pub use guardrails_v8::{
    V8GuardrailCondition, V8GuardrailContext, V8GuardrailEffect, V8GuardrailPolicyProfile,
    V8GuardrailRule, V8Operation, default_v8_policy_profile, evaluate_v8_guardrail,
    v8_guardrail_policy_profile, v8_guardrail_policy_profiles,
};
pub use intent_scaffold_coverage::evaluate_intent_scaffold_coverage;
pub use lineage::*;
pub use model::{ArchitectureModel, LookupError, ModelBuildError, SemanticLocatorKey};
pub use overlay::{
    AnnotationProvenance, ElementView, OrphanMode, Overlay, OverlayBuildError, ProjectedAnnotation,
    adjacent_annotation_path,
};
pub use semantic_graph::{
    LensDefinition, SemanticGraph, SemanticGraphDiagnostic, SemanticLens, core_lenses,
};
pub use strands::*;

/// Stable categories for failures produced by architecture domain services.
///
/// Human-readable context belongs in [`DomainError::message`]. Callers must
/// branch on this enum rather than parsing that prose.
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum DomainErrorKind {
    InvalidInput,
    NotFound,
    Conflict,
    StaleState,
    Internal,
}

/// A typed domain failure independent of CLI, JSON, or session transports.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct DomainError {
    pub kind: DomainErrorKind,
    pub message: String,
    pub recoverable: bool,
}

impl DomainError {
    #[must_use]
    pub fn new(kind: DomainErrorKind, message: impl Into<String>, recoverable: bool) -> Self {
        Self {
            kind,
            message: message.into(),
            recoverable,
        }
    }
}

impl fmt::Display for DomainError {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.write_str(&self.message)
    }
}

impl Error for DomainError {}

/// Returns the schema crate identity, proving the intended dependency direction.
#[must_use]
pub const fn schema_crate_name() -> &'static str {
    elements_schema::CRATE_NAME
}

#[cfg(test)]
mod tests {
    use super::{DomainError, DomainErrorKind};

    #[test]
    fn display_is_prose_while_kind_remains_typed() {
        let error = DomainError::new(DomainErrorKind::NotFound, "node was not found", true);

        assert_eq!(error.to_string(), "node was not found");
        assert_eq!(error.kind, DomainErrorKind::NotFound);
        assert!(error.recoverable);
    }
}
