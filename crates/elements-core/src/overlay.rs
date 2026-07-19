use std::{
    collections::BTreeMap,
    error::Error,
    fmt,
    path::{Path, PathBuf},
};

use elements_schema::{Annotation, AnnotationAi, Element, ElementKind};

use crate::ArchitectureModel;

#[derive(Clone, Copy, Debug, Default, Eq, PartialEq)]
pub enum OrphanMode {
    #[default]
    Warn,
    Reject,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub enum OverlayBuildError {
    MissingId {
        index: usize,
    },
    DuplicateId {
        id: String,
        first: usize,
        second: usize,
    },
    Orphans {
        ids: Vec<String>,
    },
}

impl fmt::Display for OverlayBuildError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::MissingId { index } => write!(f, "annotation index {index}: id is required"),
            Self::DuplicateId { id, first, second } => write!(
                f,
                "duplicate annotation id {id:?} at indices {first} and {second}"
            ),
            Self::Orphans { ids } => write!(
                f,
                "strict overlay build: {} orphan annotation(s): {ids:?}",
                ids.len()
            ),
        }
    }
}
impl Error for OverlayBuildError {}

/// Runtime-only semantic projection. It contains no identity or topology fields.
#[derive(Clone, Debug, Default, PartialEq)]
pub struct ProjectedAnnotation {
    pub summary: String,
    pub responsibilities: Vec<String>,
    pub ai: AnnotationAi,
    pub tags: Vec<String>,
    pub owners: Vec<String>,
    pub last_analyzed_at: String,
    pub provenance: AnnotationProvenance,
}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct AnnotationProvenance {
    pub direct_fields: Vec<String>,
    pub inherited_fields: BTreeMap<String, Vec<String>>,
    pub inheritance_paths: BTreeMap<String, Vec<Vec<String>>>,
    pub conflicts: BTreeMap<String, Vec<String>>,
}

#[derive(Clone, Debug)]
pub struct ElementView<'a> {
    pub element: &'a Element,
    pub annotation: ProjectedAnnotation,
}

#[derive(Clone, Debug)]
pub struct Overlay {
    annotations: BTreeMap<String, Annotation>,
    orphan_ids: Vec<String>,
    warnings: Vec<String>,
    projections: BTreeMap<String, ProjectedAnnotation>,
}

impl Overlay {
    /// Joins annotations to canonical element IDs and computes the read-only
    /// structural semantic projection.
    ///
    /// # Errors
    ///
    /// Returns an error for a missing or duplicate annotation ID, or for
    /// orphan annotations when `mode` is [`OrphanMode::Reject`].
    pub fn build(
        model: &ArchitectureModel,
        annotations: impl IntoIterator<Item = Annotation>,
        mode: OrphanMode,
    ) -> Result<Self, OverlayBuildError> {
        let mut seen = BTreeMap::new();
        let mut resolved = BTreeMap::new();
        let mut orphans = Vec::new();
        for (index, annotation) in annotations.into_iter().enumerate() {
            if annotation.id.is_empty() {
                return Err(OverlayBuildError::MissingId { index });
            }
            if let Some(first) = seen.insert(annotation.id.clone(), index) {
                return Err(OverlayBuildError::DuplicateId {
                    id: annotation.id,
                    first,
                    second: index,
                });
            }
            if model.element(&annotation.id).is_some() {
                resolved.insert(annotation.id.clone(), annotation);
            } else {
                orphans.push(annotation.id);
            }
        }
        orphans.sort();
        if mode == OrphanMode::Reject && !orphans.is_empty() {
            return Err(OverlayBuildError::Orphans { ids: orphans });
        }
        let warnings = orphans
            .iter()
            .map(|id| format!("orphan annotation {id:?} has no matching element (skipped)"))
            .collect();
        let mut projections = BTreeMap::new();
        for (id, annotation) in &resolved {
            projections.insert(id.clone(), project(annotation));
        }
        inherit_structural(model, &mut projections);
        Ok(Self {
            annotations: resolved,
            orphan_ids: orphans,
            warnings,
            projections,
        })
    }

    #[must_use]
    pub fn annotation_for(&self, id: &str) -> Option<&Annotation> {
        self.annotations.get(id)
    }
    #[must_use]
    pub fn projection_for(&self, id: &str) -> Option<&ProjectedAnnotation> {
        self.projections.get(id)
    }
    #[must_use]
    pub fn annotated_ids(&self) -> Vec<&str> {
        self.annotations.keys().map(String::as_str).collect()
    }
    #[must_use]
    pub fn orphan_ids(&self) -> &[String] {
        &self.orphan_ids
    }
    #[must_use]
    pub fn warnings(&self) -> &[String] {
        &self.warnings
    }
    #[must_use]
    pub fn view_for<'a>(&self, model: &'a ArchitectureModel, id: &str) -> Option<ElementView<'a>> {
        model.element(id).map(|element| ElementView {
            element,
            annotation: self.projections.get(id).cloned().unwrap_or_default(),
        })
    }
}

#[must_use]
pub fn adjacent_annotation_path(scaffold: &Path) -> PathBuf {
    let name = scaffold
        .file_name()
        .and_then(|v| v.to_str())
        .unwrap_or_default();
    if let Some(prefix) = name.strip_suffix(".scaffold.jsonl") {
        scaffold.with_file_name(format!("{prefix}.annotations.jsonl"))
    } else {
        scaffold.with_file_name("elements.annotations.jsonl")
    }
}

fn project(a: &Annotation) -> ProjectedAnnotation {
    let mut direct = Vec::new();
    if !a.summary.is_empty() {
        direct.push("summary".into());
    }
    if !a.responsibilities.is_empty() {
        direct.push("responsibilities".into());
    }
    if !a.ai.architectural_layer.is_empty() {
        direct.push("architectural_layer".into());
    }
    if !a.tags.is_empty() {
        direct.push("tags".into());
    }
    ProjectedAnnotation {
        summary: a.summary.clone(),
        responsibilities: unique(&[], &a.responsibilities),
        ai: a.ai.clone(),
        tags: unique(&[], &a.tags),
        owners: unique(&[], &a.owners),
        last_analyzed_at: a.last_analyzed_at.clone(),
        provenance: AnnotationProvenance {
            direct_fields: direct,
            ..Default::default()
        },
    }
}

fn inherit_structural(
    model: &ArchitectureModel,
    values: &mut BTreeMap<String, ProjectedAnnotation>,
) {
    let node_count = model.elements().len();
    for _ in 0..node_count {
        let mut changed = false;
        for parent in model.elements().filter(|e| {
            matches!(
                e.kind,
                ElementKind::Package | ElementKind::Module | ElementKind::CrateTarget
            )
        }) {
            let id = &parent.common.id;
            let children: Vec<_> = model
                .children_of_parent(id)
                .into_iter()
                .filter_map(|c| values.get(&c.child).map(|v| (c.child.clone(), v.clone())))
                .collect();
            if children.is_empty() {
                continue;
            }
            let target = values.entry(id.clone()).or_default();
            changed |= inherit_scalar(
                target,
                id,
                "summary",
                &children,
                |v| &v.summary,
                |v, x| v.summary = x,
            );
            changed |= inherit_scalar(
                target,
                id,
                "architectural_layer",
                &children,
                |v| &v.ai.architectural_layer,
                |v, x| v.ai.architectural_layer = x,
            );
            if !target
                .provenance
                .direct_fields
                .iter()
                .any(|v| v == "responsibilities")
            {
                let before = target.responsibilities.len();
                for (child_id, child) in &children {
                    target.responsibilities =
                        unique(&target.responsibilities, &child.responsibilities);
                    let _ = child_id;
                }
                if target.responsibilities.len() > before {
                    for (child_id, child) in &children {
                        if !child.responsibilities.is_empty() {
                            add_provenance(target, "responsibilities", child_id, child, id);
                        }
                    }
                    changed = true;
                }
            }
            if !target
                .provenance
                .direct_fields
                .iter()
                .any(|value| value == "tags")
            {
                let before = target.tags.len();
                for (_, child) in &children {
                    target.tags = unique(&target.tags, &child.tags);
                }
                if target.tags.len() > before {
                    for (child_id, child) in &children {
                        if !child.tags.is_empty() {
                            add_provenance(target, "tags", child_id, child, id);
                        }
                    }
                    changed = true;
                }
            }
        }
        if !changed {
            break;
        }
    }
}

fn inherit_scalar<G, S>(
    target: &mut ProjectedAnnotation,
    parent_id: &str,
    field: &str,
    children: &[(String, ProjectedAnnotation)],
    get: G,
    set: S,
) -> bool
where
    G: Fn(&ProjectedAnnotation) -> &String,
    S: Fn(&mut ProjectedAnnotation, String),
{
    if target.provenance.direct_fields.iter().any(|v| v == field) || !get(target).is_empty() {
        return false;
    }
    let mut vals = Vec::new();
    for (_, child) in children {
        let value = get(child);
        if !value.is_empty() && !vals.contains(value) {
            vals.push(value.clone());
        }
    }
    if vals.len() == 1 {
        set(target, vals[0].clone());
        for (id, child) in children {
            if get(child) == &vals[0] {
                add_provenance(target, field, id, child, parent_id);
            }
        }
        true
    } else {
        if vals.len() > 1 {
            target.provenance.conflicts.insert(field.into(), vals);
        }
        false
    }
}

fn add_provenance(
    target: &mut ProjectedAnnotation,
    field: &str,
    child_id: &str,
    child: &ProjectedAnnotation,
    parent_id: &str,
) {
    let inherited = child.provenance.inherited_fields.get(field);
    let is_direct = child.provenance.direct_fields.iter().any(|v| v == field);
    let sources = if inherited.is_none() || is_direct {
        vec![child_id.to_owned()]
    } else {
        inherited.cloned().unwrap_or_default()
    };
    let mut paths = if inherited.is_none() || is_direct {
        vec![vec![child_id.to_owned()]]
    } else {
        child
            .provenance
            .inheritance_paths
            .get(field)
            .cloned()
            .unwrap_or_default()
    };
    let parent = if parent_id.is_empty() {
        None
    } else {
        Some(parent_id)
    };
    if let Some(parent) = parent {
        for path in &mut paths {
            path.push(parent.to_owned());
        }
    }
    let entry = target
        .provenance
        .inherited_fields
        .entry(field.into())
        .or_default();
    *entry = unique(entry, &sources);
    let entry = target
        .provenance
        .inheritance_paths
        .entry(field.into())
        .or_default();
    for path in paths {
        if !entry.contains(&path) {
            entry.push(path);
        }
    }
}

fn unique(base: &[String], extra: &[String]) -> Vec<String> {
    base.iter().chain(extra).fold(Vec::new(), |mut out, value| {
        if !out.contains(value) {
            out.push(value.clone());
        }
        out
    })
}

#[cfg(test)]
mod tests {
    use elements_schema::{Annotation, AnnotationAi, Record};

    use super::*;

    fn model() -> ArchitectureModel {
        let lines = [
            r#"{"record_type":"element","id":"crate","kind":"crate_target","name":"crate"}"#,
            r#"{"record_type":"element","id":"module","kind":"module","name":"module"}"#,
            r#"{"record_type":"element","id":"a","kind":"file","name":"a"}"#,
            r#"{"record_type":"element","id":"b","kind":"file","name":"b"}"#,
            r#"{"record_type":"containment","id":"c1","parent":"crate","child":"module","is_primary":true}"#,
            r#"{"record_type":"containment","id":"c2","parent":"module","child":"a","is_primary":true}"#,
            r#"{"record_type":"containment","id":"c3","parent":"module","child":"b","is_primary":true}"#,
        ];
        ArchitectureModel::from_records(
            lines
                .into_iter()
                .map(|line| serde_json::from_str::<Record>(line).unwrap()),
        )
        .unwrap()
    }

    fn annotation(id: &str, summary: &str, responsibilities: &[&str], layer: &str) -> Annotation {
        Annotation {
            id: id.into(),
            summary: summary.into(),
            responsibilities: responsibilities.iter().map(|v| (*v).into()).collect(),
            ai: AnnotationAi {
                architectural_layer: layer.into(),
                ..Default::default()
            },
            ..Default::default()
        }
    }

    #[test]
    fn indexes_canonical_ids_and_sorts_orphans() {
        let model = model();
        let overlay = Overlay::build(
            &model,
            [annotation("z", "", &[], ""), annotation("a", "A", &[], "")],
            OrphanMode::Warn,
        )
        .unwrap();
        assert_eq!(overlay.annotated_ids(), ["a"]);
        assert_eq!(overlay.orphan_ids(), ["z"]);
        assert_eq!(
            overlay.warnings(),
            ["orphan annotation \"z\" has no matching element (skipped)"]
        );
        assert!(
            matches!(Overlay::build(&model, [annotation("z", "", &[], "")], OrphanMode::Reject), Err(OverlayBuildError::Orphans { ids }) if ids == ["z"])
        );
    }

    #[test]
    fn rejects_missing_and_duplicate_ids() {
        let model = model();
        assert!(matches!(
            Overlay::build(&model, [Annotation::default()], OrphanMode::Warn),
            Err(OverlayBuildError::MissingId { index: 0 })
        ));
        assert!(matches!(
            Overlay::build(
                &model,
                [
                    annotation("a", "one", &[], ""),
                    annotation("a", "two", &[], "")
                ],
                OrphanMode::Warn
            ),
            Err(OverlayBuildError::DuplicateId {
                first: 0,
                second: 1,
                ..
            })
        ));
    }

    #[test]
    fn direct_values_win_and_unique_lists_do_not_mutate_topology() {
        let model = model();
        let before = model.children_of_parent("module").len();
        let overlay = Overlay::build(
            &model,
            [
                annotation(
                    "module",
                    "direct",
                    &["coordinate", "coordinate"],
                    "application",
                ),
                annotation("a", "one", &["read"], "domain"),
                annotation("b", "two", &["write"], "infrastructure"),
            ],
            OrphanMode::Reject,
        )
        .unwrap();
        let projected = overlay.projection_for("module").unwrap();
        assert_eq!(projected.summary, "direct");
        assert_eq!(projected.ai.architectural_layer, "application");
        assert_eq!(projected.responsibilities, ["coordinate"]);
        assert!(projected.provenance.conflicts.is_empty());
        assert_eq!(model.children_of_parent("module").len(), before);
    }

    #[test]
    fn conflicts_stay_unresolved_and_leaf_paths_reach_ancestors() {
        let model = model();
        let conflict = Overlay::build(
            &model,
            [
                annotation("a", "one", &[], "domain"),
                annotation("b", "two", &[], "infrastructure"),
            ],
            OrphanMode::Reject,
        )
        .unwrap();
        let module = conflict.projection_for("module").unwrap();
        assert!(module.summary.is_empty());
        assert_eq!(module.provenance.conflicts["summary"], ["one", "two"]);

        let inherited = Overlay::build(
            &model,
            [annotation("a", "leaf", &["parse"], "domain")],
            OrphanMode::Reject,
        )
        .unwrap();
        let root = inherited.projection_for("crate").unwrap();
        for field in ["summary", "responsibilities", "architectural_layer"] {
            assert_eq!(root.provenance.inherited_fields[field], ["a"]);
            assert_eq!(
                root.provenance.inheritance_paths[field],
                [vec![
                    "a".to_owned(),
                    "module".to_owned(),
                    "crate".to_owned()
                ]]
            );
        }
    }

    #[test]
    fn tags_are_unique_and_inherit_with_leaf_provenance() {
        let model = model();
        let mut leaf = annotation("a", "", &[], "");
        leaf.tags = vec![
            "capability:reconciliation".into(),
            "role:public_entrypoint".into(),
            "capability:reconciliation".into(),
        ];
        let overlay = Overlay::build(&model, [leaf], OrphanMode::Reject).unwrap();
        let direct = overlay.projection_for("a").unwrap();
        assert_eq!(
            direct.tags,
            ["capability:reconciliation", "role:public_entrypoint"]
        );
        assert!(direct.provenance.direct_fields.contains(&"tags".into()));
        let root = overlay.projection_for("crate").unwrap();
        assert_eq!(root.tags, direct.tags);
        assert_eq!(root.provenance.inherited_fields["tags"], ["a"]);
        assert_eq!(
            root.provenance.inheritance_paths["tags"],
            [vec![
                String::from("a"),
                String::from("module"),
                String::from("crate"),
            ]]
        );
    }

    #[test]
    fn chooses_adjacent_sidecar_path_like_go() {
        assert_eq!(
            adjacent_annotation_path(Path::new(".elements/foo.scaffold.jsonl")),
            PathBuf::from(".elements/foo.annotations.jsonl")
        );
        assert_eq!(
            adjacent_annotation_path(Path::new("fixture.jsonl")),
            PathBuf::from("elements.annotations.jsonl")
        );
    }
}
