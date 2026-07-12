//! Normalized architecture model, loading, indexes, and analysis.

/// Returns the schema crate identity, proving the intended dependency direction.
#[must_use]
pub const fn schema_crate_name() -> &'static str {
    arch_schema::CRATE_NAME
}
