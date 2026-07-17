use serde::{Deserialize, Serialize};

/// Stable namespaces for semantic tags authored in annotation sidecars.
pub const SEMANTIC_TAG_NAMESPACES: [&str; 4] = ["capability", "role", "boundary", "concern"];

/// Validate a namespaced semantic tag while allowing legacy, unnamespaced
/// deterministic tags such as `test` and `generated`.
///
/// Semantic names are deliberately conservative: lower-case ASCII words may
/// be separated by `-`, `_`, `.`, or `/`. This keeps tags portable across
/// JSONL, shells, and query adapters without prescribing a product taxonomy.
///
/// # Errors
///
/// Returns a stable validation message when a namespaced tag uses an unknown
/// namespace or a non-portable semantic name.
pub fn validate_annotation_tag(tag: &str) -> Result<(), &'static str> {
    let Some((namespace, name)) = tag.split_once(':') else {
        return Ok(());
    };
    if !SEMANTIC_TAG_NAMESPACES.contains(&namespace) {
        return Err("unknown semantic tag namespace");
    }
    if name.is_empty()
        || name.starts_with(['-', '_', '.', '/'])
        || name.ends_with(['-', '_', '.', '/'])
        || !name.bytes().all(|byte| {
            byte.is_ascii_lowercase() || byte.is_ascii_digit() || b"-_./".contains(&byte)
        })
    {
        return Err("semantic tag name must use lower-case ASCII words separated by -, _, ., or /");
    }
    Ok(())
}

/// Sparse semantic sidecar keyed by a canonical element ID.
#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct Annotation {
    pub id: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub responsibilities: Vec<String>,
    #[serde(default, skip_serializing_if = "AnnotationAi::is_empty")]
    pub ai: AnnotationAi,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub owners: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub last_analyzed_at: String,
}

#[derive(Clone, Debug, Default, Deserialize, PartialEq, Serialize)]
#[serde(deny_unknown_fields)]
pub struct AnnotationAi {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub architectural_layer: String,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub entry_point_score: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub risk_score: f64,
    #[serde(default, skip_serializing_if = "is_zero")]
    pub confidence: f64,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub notes: String,
}

impl AnnotationAi {
    fn is_empty(&self) -> bool {
        self.architectural_layer.is_empty()
            && self.entry_point_score == 0.0
            && self.risk_score == 0.0
            && self.confidence == 0.0
            && self.notes.is_empty()
    }
}

#[allow(clippy::trivially_copy_pass_by_ref)] // serde skip predicate signature
fn is_zero(value: &f64) -> bool {
    *value == 0.0
}

#[cfg(test)]
mod tests {
    use super::validate_annotation_tag;

    #[test]
    fn semantic_tag_conventions_are_stable_and_legacy_tags_remain_valid() {
        for tag in [
            "capability:reconciliation",
            "role:public_entrypoint",
            "boundary:session/server",
            "concern:source-freshness",
            "test",
        ] {
            assert_eq!(validate_annotation_tag(tag), Ok(()), "{tag}");
        }
        for tag in ["subsystem:core", "role:", "role:Public", "role:/entrypoint"] {
            assert!(validate_annotation_tag(tag).is_err(), "{tag}");
        }
    }
}
