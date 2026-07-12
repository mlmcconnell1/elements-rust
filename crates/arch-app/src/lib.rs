//! Transport-independent application services shared by CLI and session clients.

/// Returns the core's schema dependency identity.
#[must_use]
pub const fn schema_crate_name() -> &'static str {
    arch_core::schema_crate_name()
}
