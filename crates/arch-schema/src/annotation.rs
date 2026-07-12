use serde::{Deserialize, Serialize};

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
