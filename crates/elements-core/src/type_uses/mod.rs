//! Source evidence that a named type participates in a declaration or expression.

use elements_schema::ElementKind;
use serde::Serialize;
use tree_sitter::Node;

mod go;
mod python;
mod rust;

pub const DEFAULT_LIMIT: usize = 100;
pub const MAX_LIMIT: usize = 1000;

/// One language's supported registry kinds and source analysis entry point.
pub struct Language {
    pub name: &'static str,
    pub kinds: &'static [ElementKind],
    pub coverage: &'static str,
    pub analyze: fn(&[SourceFile], &[TypeAnchor], &TypeAnchor) -> Evidence,
}

pub const LANGUAGES: &[Language] = &[
    Language {
        name: "rust",
        kinds: &[ElementKind::Type],
        coverage: "Explicit signature and field types and struct literals; no macro expansion or inferred types.",
        analyze: rust::analyze,
    },
    Language {
        name: "go",
        kinds: &[ElementKind::Type, ElementKind::Interface],
        coverage: "Explicit signature and field types and typed composite literals; build selection and inferred types are outside coverage.",
        analyze: go::analyze,
    },
    Language {
        name: "python",
        kinds: &[ElementKind::Class],
        coverage: "Explicit annotations, annotated attributes and statically named class calls; runtime value flow is outside coverage.",
        analyze: python::analyze,
    },
];

/// Witnessed source text and the package context used to interpret its names.
#[derive(Clone, Debug, Default)]
pub struct SourceFile {
    pub path: String,
    pub source: String,
    pub package: String,
    pub module: String,
    /// Cargo target that owns this source in the retained scaffold, when available.
    pub rust_target: Option<RustTarget>,
    /// Rust extern names mapped to the repository directory of a witnessed path dependency.
    pub extern_crates: std::collections::BTreeMap<String, String>,
}

#[derive(Clone, Debug, PartialEq, Eq)]
pub struct RustTarget {
    pub directory: String,
    pub kind: String,
    pub name: String,
}

/// One active scaffold declaration whose locator matches its registry identity.
#[derive(Clone, Debug, Default)]
pub struct TypeAnchor {
    pub id: String,
    pub path: String,
    pub name: String,
    pub qualified_name: String,
    pub package: String,
    pub module: String,
}

/// The syntactic role of a named type at a source location.
#[derive(Clone, Copy, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Role {
    Accepts,
    Returns,
    Stores,
    Constructs,
}

/// A one-based source position and the evidence for or against a unique match.
#[derive(Clone, Debug, PartialEq, Eq, PartialOrd, Ord, Serialize)]
pub struct Site {
    pub path: String,
    pub line: usize,
    pub column: usize,
    pub owner: String,
    pub role: Role,
    pub syntax: String,
    pub written: String,
    pub confirmed: bool,
    pub reason: Option<String>,
}

#[derive(Debug, Default)]
pub struct Evidence {
    pub sites: Vec<Site>,
    pub limits: Vec<String>,
}

/// Iterate named syntax nodes in source order without recursing on source depth.
fn nodes(root: Node<'_>) -> impl Iterator<Item = Node<'_>> {
    let mut cursor = root.walk();
    let mut done = false;
    std::iter::from_fn(move || {
        while !done {
            let current = cursor.node();
            if !cursor.goto_first_child() {
                while !cursor.goto_next_sibling() {
                    if !cursor.goto_parent() {
                        done = true;
                        break;
                    }
                }
            }
            if current.is_named() {
                return Some(current);
            }
        }
        None
    })
}
