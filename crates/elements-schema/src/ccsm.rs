use std::collections::BTreeMap;

use serde::{Deserialize, Serialize};
use serde_json::Value;

macro_rules! string_enum {
    ($name:ident { $($variant:ident => $value:literal),+ $(,)? }) => {
        #[derive(Clone, Copy, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
        pub enum $name {
            $(#[serde(rename = $value)] $variant),+
        }
    };
}

string_enum!(RecordType {
    Model => "model",
    Element => "element",
    Containment => "containment",
    Visibility => "visibility",
    InterfaceSurface => "interface_surface",
    Dependency => "dependency",
    Policy => "policy",
    RoleDefinition => "role_definition",
    RoleAssignment => "role_assignment",
    ProfileDefinition => "profile_definition",
    ProfileApplication => "profile_application",
    LanguageMapping => "language_mapping",
    FactState => "fact_state",
});

string_enum!(Provenance {
    Declared => "declared",
    Extracted => "extracted",
    Inferred => "inferred",
    Derived => "derived",
    Imported => "imported",
});

string_enum!(Origin {
    Handwritten => "handwritten",
    Generated => "generated",
    External => "external",
});

string_enum!(Stability {
    Stable => "stable",
    Evolving => "evolving",
    Experimental => "experimental",
    Deprecated => "deprecated",
});

string_enum!(ElementKind {
    Codebase => "codebase",
    Directory => "directory",
    Package => "package",
    File => "file",
    CrateTarget => "crate_target",
    Module => "module",
    Type => "type",
    Interface => "interface",
    Class => "class",
    Function => "function",
    Const => "const",
    Var => "var",
    Method => "method",
    Field => "field",
});

string_enum!(StructuralLevel {
    Codebase => "codebase",
    Directory => "directory",
    Package => "package",
    File => "file",
    CrateTarget => "crate_target",
    Module => "module",
    Declaration => "declaration",
    Member => "member",
});

string_enum!(ContainmentType {
    Physical => "physical",
    Package => "package",
    File => "file",
    Declaration => "declaration",
    Member => "member",
    CrateTarget => "crate_target",
    Module => "module",
    ModuleFile => "module_file",
});

string_enum!(CargoTargetKind {
    Lib => "lib",
    Bin => "bin",
    Example => "example",
    IntegrationTest => "integration_test",
    Bench => "bench",
    BuildScript => "build_script",
});

string_enum!(DependencyKind {
    Import => "import",
    RuntimeImport => "runtime_import",
    SymbolImport => "symbol_import",
    ReExport => "re_export",
    TypeReference => "type_reference",
    Call => "call",
    Implements => "implements",
    InheritsFrom => "inherits_from",
    GeneratedFrom => "generated_from",
});

/// A stable, answer-bearing discriminator for one dependency record.
///
/// The tag is intentionally neutral: consumers do not need to infer whether a
/// value came from a symbol import, an implemented trait, or a future
/// relationship kind by parsing the canonical record ID.
#[derive(Clone, Debug, Deserialize, Eq, Hash, Ord, PartialEq, PartialOrd, Serialize)]
pub struct RelationshipReference {
    pub tag: String,
    pub value: String,
}

/// Exact dependency evidence disclosed by the evidence projection.
#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct DependencyEvidence {
    pub record_id: String,
    pub source_id: String,
    pub target_id: String,
    pub kind: DependencyKind,
    pub provenance: Option<Provenance>,
    pub confidence: Option<f64>,
    #[serde(skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceTrace>,
}

string_enum!(FactStateValue {
    Unknown => "unknown",
    Allowed => "allowed",
    Required => "required",
    Forbidden => "forbidden",
});

string_enum!(PolicyEnforcement {
    Error => "error",
    Warning => "warning",
    Advisory => "advisory",
});

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Envelope {
    pub record_type: RecordType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct CommonFields {
    pub record_type: RecordType,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub id: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub provenance: Option<Provenance>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub source: Option<SourceTrace>,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SourceTrace {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub file: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub extractor: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub line_start: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub line_end: usize,
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct SemanticLocator {
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub qualified_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub receiver_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo_relative_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Model {
    #[serde(flatten)]
    pub common: CommonFields,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub version: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub description: String,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct FunctionFact {
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub kind: String,
    pub arity: usize,
    #[serde(default, skip_serializing_if = "is_false")]
    pub is_async: bool,
    pub is_public: bool,
}

#[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
pub struct Element {
    #[serde(flatten)]
    pub common: CommonFields,
    pub kind: ElementKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub origin: Option<Origin>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub stability: Option<Stability>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub structural_level: Option<StructuralLevel>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub tags: Vec<String>,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub semantic_locator: Option<SemanticLocator>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub summary: String,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub loc: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub public_symbol_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub child_count: usize,
    #[serde(default, skip_serializing_if = "is_zero_usize")]
    pub dependency_count: usize,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    pub parse_confidence: Option<f64>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub warnings: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub top_level_symbols: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub exports: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub classes: Vec<String>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub functions: Vec<FunctionFact>,
    #[serde(flatten)]
    pub extensions: BTreeMap<String, Value>,
}

macro_rules! relation_record {
    ($name:ident { $($(#[$meta:meta])* $field:ident : $ty:ty),* $(,)? }) => {
        #[derive(Clone, Debug, Deserialize, PartialEq, Serialize)]
        pub struct $name {
            #[serde(flatten)]
            pub common: CommonFields,
            $($(#[$meta])* pub $field: $ty,)*
            #[serde(flatten)]
            pub extensions: BTreeMap<String, Value>,
        }
    };
}

relation_record!(Containment {
    parent: String,
    child: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    containment_type: Option<ContainmentType>,
    #[serde(default, skip_serializing_if = "is_false")]
    is_primary: bool,
});

relation_record!(Visibility {
    target: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    exposed_to: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    mechanism: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    access_level: String,
});

relation_record!(InterfaceSurface {
    provider: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    members: Vec<String>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    exposure_scope: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    stability: Option<Stability>,
});

relation_record!(Dependency {
    source: String,
    target: String,
    kind: DependencyKind,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    direction: String,
    #[serde(default, skip_serializing_if = "is_false")]
    optional: bool,
});

relation_record!(Policy {
    #[serde(default, skip_serializing_if = "BTreeMap::is_empty")]
    scope: BTreeMap<String, Value>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    rule: String,
    #[serde(default, skip_serializing_if = "Option::is_none")]
    enforcement: Option<PolicyEnforcement>,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    applies_to_levels: Vec<String>,
});

relation_record!(RoleDefinition {
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    description: String,
});

relation_record!(RoleAssignment {
    target: String,
    role: String
});

relation_record!(ProfileDefinition {
    name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    description: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    constraints: Vec<String>,
});

relation_record!(ProfileApplication {
    target: String,
    profile: String
});

relation_record!(LanguageMapping {
    language: String,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    rules: Vec<String>,
});

relation_record!(FactState {
    subject: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    dimension: String,
    state: FactStateValue,
});

#[derive(Clone, Debug, PartialEq)]
pub enum Record {
    Model(Model),
    Element(Box<Element>),
    Containment(Containment),
    Visibility(Visibility),
    InterfaceSurface(InterfaceSurface),
    Dependency(Dependency),
    Policy(Policy),
    RoleDefinition(RoleDefinition),
    RoleAssignment(RoleAssignment),
    ProfileDefinition(ProfileDefinition),
    ProfileApplication(ProfileApplication),
    LanguageMapping(LanguageMapping),
    FactState(FactState),
}

impl<'de> Deserialize<'de> for Record {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: serde::Deserializer<'de>,
    {
        use serde::de::Error as _;

        let value = Value::deserialize(deserializer)?;
        let envelope: Envelope = serde_json::from_value(value.clone()).map_err(D::Error::custom)?;
        macro_rules! decode {
            ($variant:ident, $ty:ty) => {
                Self::$variant(serde_json::from_value::<$ty>(value).map_err(D::Error::custom)?)
            };
        }
        Ok(match envelope.record_type {
            RecordType::Model => decode!(Model, Model),
            RecordType::Element => Self::Element(Box::new(
                serde_json::from_value(value).map_err(D::Error::custom)?,
            )),
            RecordType::Containment => decode!(Containment, Containment),
            RecordType::Visibility => decode!(Visibility, Visibility),
            RecordType::InterfaceSurface => decode!(InterfaceSurface, InterfaceSurface),
            RecordType::Dependency => decode!(Dependency, Dependency),
            RecordType::Policy => decode!(Policy, Policy),
            RecordType::RoleDefinition => decode!(RoleDefinition, RoleDefinition),
            RecordType::RoleAssignment => decode!(RoleAssignment, RoleAssignment),
            RecordType::ProfileDefinition => decode!(ProfileDefinition, ProfileDefinition),
            RecordType::ProfileApplication => decode!(ProfileApplication, ProfileApplication),
            RecordType::LanguageMapping => decode!(LanguageMapping, LanguageMapping),
            RecordType::FactState => decode!(FactState, FactState),
        })
    }
}

impl Serialize for Record {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: serde::Serializer,
    {
        match self {
            Self::Model(record) => record.serialize(serializer),
            Self::Element(record) => record.serialize(serializer),
            Self::Containment(record) => record.serialize(serializer),
            Self::Visibility(record) => record.serialize(serializer),
            Self::InterfaceSurface(record) => record.serialize(serializer),
            Self::Dependency(record) => record.serialize(serializer),
            Self::Policy(record) => record.serialize(serializer),
            Self::RoleDefinition(record) => record.serialize(serializer),
            Self::RoleAssignment(record) => record.serialize(serializer),
            Self::ProfileDefinition(record) => record.serialize(serializer),
            Self::ProfileApplication(record) => record.serialize(serializer),
            Self::LanguageMapping(record) => record.serialize(serializer),
            Self::FactState(record) => record.serialize(serializer),
        }
    }
}

impl Record {
    #[must_use]
    pub const fn record_type(&self) -> RecordType {
        match self {
            Self::Model(_) => RecordType::Model,
            Self::Element(_) => RecordType::Element,
            Self::Containment(_) => RecordType::Containment,
            Self::Visibility(_) => RecordType::Visibility,
            Self::InterfaceSurface(_) => RecordType::InterfaceSurface,
            Self::Dependency(_) => RecordType::Dependency,
            Self::Policy(_) => RecordType::Policy,
            Self::RoleDefinition(_) => RecordType::RoleDefinition,
            Self::RoleAssignment(_) => RecordType::RoleAssignment,
            Self::ProfileDefinition(_) => RecordType::ProfileDefinition,
            Self::ProfileApplication(_) => RecordType::ProfileApplication,
            Self::LanguageMapping(_) => RecordType::LanguageMapping,
            Self::FactState(_) => RecordType::FactState,
        }
    }

    /// Validate this record without requiring an index of the other records.
    #[must_use]
    pub fn validate(&self) -> ValidationResult {
        validate_record(self)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum Severity {
    Error,
    Warning,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ValidationIssue {
    pub severity: Severity,
    pub record_type: RecordType,
    pub record_id: String,
    pub field: String,
    pub message: String,
}

impl std::fmt::Display for ValidationIssue {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        let context = if self.record_id.is_empty() {
            format!("{:?}", self.record_type)
        } else {
            format!("{:?} {}", self.record_type, self.record_id)
        };
        if self.field.is_empty() {
            write!(f, "{context}: {}", self.message)
        } else {
            write!(f, "{context}: {}: {}", self.field, self.message)
        }
    }
}

impl std::error::Error for ValidationIssue {}

#[derive(Clone, Debug, Default, Eq, PartialEq)]
pub struct ValidationResult {
    pub issues: Vec<ValidationIssue>,
}

impl ValidationResult {
    #[must_use]
    pub fn has_errors(&self) -> bool {
        self.issues
            .iter()
            .any(|issue| issue.severity == Severity::Error)
    }

    pub fn combine(&mut self, mut other: Self) {
        self.issues.append(&mut other.issues);
    }
}

struct Validator<'a> {
    result: ValidationResult,
    record_type: RecordType,
    id: &'a str,
}

impl Validator<'_> {
    fn error(&mut self, field: &str, message: impl Into<String>) {
        self.result.issues.push(ValidationIssue {
            severity: Severity::Error,
            record_type: self.record_type,
            record_id: self.id.to_owned(),
            field: field.to_owned(),
            message: message.into(),
        });
    }

    fn warning(&mut self, field: &str, message: impl Into<String>) {
        self.result.issues.push(ValidationIssue {
            severity: Severity::Warning,
            record_type: self.record_type,
            record_id: self.id.to_owned(),
            field: field.to_owned(),
            message: message.into(),
        });
    }
}

fn common(common: &CommonFields, expected: RecordType) -> Validator<'_> {
    let mut validator = Validator {
        result: ValidationResult::default(),
        record_type: expected,
        id: &common.id,
    };
    if common.record_type != expected {
        validator.error(
            "record_type",
            format!("expected {expected:?}, got {:?}", common.record_type),
        );
    }
    if common.id.trim().is_empty() {
        validator.error("id", "is required");
    }
    if let Some(confidence) = common.confidence
        && (!(0.0..=1.0).contains(&confidence) || !confidence.is_finite())
    {
        validator.error(
            "confidence",
            format!("must be in [0.0, 1.0], got {confidence}"),
        );
    }
    validator
}

fn required(validator: &mut Validator<'_>, field: &str, value: &str) {
    if value.trim().is_empty() {
        validator.error(field, "is required");
    }
}

#[allow(clippy::too_many_lines)]
fn validate_locator(
    validator: &mut Validator<'_>,
    kind: ElementKind,
    locator: Option<&SemanticLocator>,
) {
    let Some(locator) = locator else {
        validator.error("semantic_locator", "is required");
        return;
    };
    if locator.kind != kind_string(kind) {
        validator.error(
            "semantic_locator.kind",
            format!("must match element kind {:?}", kind_string(kind)),
        );
    }
    match kind {
        ElementKind::Package => {
            required(validator, "semantic_locator.language", &locator.language);
            required(
                validator,
                "semantic_locator.package_path",
                &locator.package_path,
            );
            validate_path(
                validator,
                "semantic_locator.package_path",
                &locator.package_path,
                true,
            );
        }
        ElementKind::Directory | ElementKind::File => {
            required(
                validator,
                "semantic_locator.repo_relative_path",
                &locator.repo_relative_path,
            );
            validate_path(
                validator,
                "semantic_locator.repo_relative_path",
                &locator.repo_relative_path,
                false,
            );
        }
        ElementKind::CrateTarget | ElementKind::Module => {
            if locator.language != "rust" {
                validator.error(
                    "semantic_locator.language",
                    "must be \"rust\" for Rust hierarchy elements",
                );
            }
            required(
                validator,
                "semantic_locator.package_path",
                &locator.package_path,
            );
            required(
                validator,
                "semantic_locator.target_kind",
                &locator.target_kind,
            );
            required(
                validator,
                "semantic_locator.target_name",
                &locator.target_name,
            );
            if kind == ElementKind::Module {
                required(
                    validator,
                    "semantic_locator.module_path",
                    &locator.module_path,
                );
                if !locator.module_path.starts_with("crate")
                    || locator.module_path.split("::").any(str::is_empty)
                {
                    validator.error(
                        "semantic_locator.module_path",
                        "must begin with \"crate\" and contain non-empty segments",
                    );
                }
            } else if !locator.module_path.is_empty() {
                validator.error(
                    "semantic_locator.module_path",
                    "must be empty for crate_target elements",
                );
            }
        }
        ElementKind::Codebase => {}
        _ => {
            required(validator, "semantic_locator.language", &locator.language);
            required(
                validator,
                "semantic_locator.repo_relative_path",
                &locator.repo_relative_path,
            );
            required(
                validator,
                "semantic_locator.qualified_name",
                &locator.qualified_name,
            );
            validate_path(
                validator,
                "semantic_locator.repo_relative_path",
                &locator.repo_relative_path,
                false,
            );
            if matches!(kind, ElementKind::Method | ElementKind::Field) {
                required(
                    validator,
                    "semantic_locator.receiver_type",
                    &locator.receiver_type,
                );
            }
        }
    }
}

fn validate_path(validator: &mut Validator<'_>, field: &str, value: &str, allow_dot: bool) {
    if value.is_empty() {
        return;
    }
    if allow_dot && value == "." {
        return;
    }
    if value.starts_with('/')
        || value.as_bytes().get(1) == Some(&b':')
        || value.contains('\\')
        || value
            .split('/')
            .any(|segment| segment.is_empty() || segment == "." || segment == "..")
    {
        validator.error(field, "must use normalized repo-relative form");
    }
}

const fn kind_string(kind: ElementKind) -> &'static str {
    match kind {
        ElementKind::Codebase => "codebase",
        ElementKind::Directory => "directory",
        ElementKind::Package => "package",
        ElementKind::File => "file",
        ElementKind::CrateTarget => "crate_target",
        ElementKind::Module => "module",
        ElementKind::Type => "type",
        ElementKind::Interface => "interface",
        ElementKind::Class => "class",
        ElementKind::Function => "function",
        ElementKind::Const => "const",
        ElementKind::Var => "var",
        ElementKind::Method => "method",
        ElementKind::Field => "field",
    }
}

#[must_use]
pub fn validate_record(record: &Record) -> ValidationResult {
    macro_rules! simple { ($r:expr, $ty:expr, $($field:ident),* $(,)?) => {{ let mut v = common(&$r.common, $ty); $(required(&mut v, stringify!($field), &$r.$field);)* v.result }} }
    match record {
        Record::Model(r) => {
            let mut v = common(&r.common, RecordType::Model);
            if r.version.is_empty() {
                v.warning(
                    "version",
                    "is absent; model compatibility cannot be verified",
                );
            } else if r.version != crate::CCSM_VERSION {
                v.error(
                    "version",
                    format!(
                        "unsupported CCSM model version {:?}; supported version is {:?}",
                        r.version,
                        crate::CCSM_VERSION
                    ),
                );
            }
            v.result
        }
        Record::Element(r) => {
            let mut v = common(&r.common, RecordType::Element);
            validate_locator(&mut v, r.kind, r.semantic_locator.as_ref());
            if let Some(x) = r.parse_confidence
                && (!(0.0..=1.0).contains(&x) || !x.is_finite())
            {
                v.error(
                    "parse_confidence",
                    format!("must be in [0.0, 1.0], got {x}"),
                );
            }
            v.result
        }
        Record::Containment(r) => {
            let mut v = common(&r.common, RecordType::Containment);
            required(&mut v, "parent", &r.parent);
            required(&mut v, "child", &r.child);
            if !r.parent.is_empty() && r.parent == r.child {
                v.error("parent", "must not equal child");
            }
            if r.containment_type == Some(ContainmentType::ModuleFile) && r.is_primary {
                v.error("is_primary", "must be false for module_file containment");
            }
            v.result
        }
        Record::Visibility(r) => simple!(r, RecordType::Visibility, target),
        Record::InterfaceSurface(r) => simple!(r, RecordType::InterfaceSurface, provider),
        Record::Dependency(r) => simple!(r, RecordType::Dependency, source, target),
        Record::Policy(r) => common(&r.common, RecordType::Policy).result,
        Record::RoleDefinition(r) => simple!(r, RecordType::RoleDefinition, name),
        Record::RoleAssignment(r) => simple!(r, RecordType::RoleAssignment, target, role),
        Record::ProfileDefinition(r) => simple!(r, RecordType::ProfileDefinition, name),
        Record::ProfileApplication(r) => {
            simple!(r, RecordType::ProfileApplication, target, profile)
        }
        Record::LanguageMapping(r) => simple!(r, RecordType::LanguageMapping, language),
        Record::FactState(r) => simple!(r, RecordType::FactState, subject),
    }
}

#[must_use]
pub fn validate_records<'a>(records: impl IntoIterator<Item = &'a Record>) -> ValidationResult {
    let mut result = ValidationResult::default();
    for record in records {
        result.combine(validate_record(record));
    }
    result
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_false(value: &bool) -> bool {
    !*value
}

#[allow(clippy::trivially_copy_pass_by_ref)]
const fn is_zero_usize(value: &usize) -> bool {
    *value == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn enums_use_canonical_strings() {
        assert_eq!(
            serde_json::to_string(&RecordType::InterfaceSurface).unwrap(),
            "\"interface_surface\""
        );
        assert_eq!(
            serde_json::to_string(&ElementKind::CrateTarget).unwrap(),
            "\"crate_target\""
        );
        assert_eq!(
            serde_json::to_string(&ElementKind::Directory).unwrap(),
            "\"directory\""
        );
        assert_eq!(
            serde_json::to_string(&StructuralLevel::Directory).unwrap(),
            "\"directory\""
        );
        assert!(ElementKind::Codebase < ElementKind::Directory);
        assert!(ElementKind::Directory < ElementKind::Package);
        assert!(StructuralLevel::Codebase < StructuralLevel::Directory);
        assert!(StructuralLevel::Directory < StructuralLevel::Package);
        assert_eq!(
            serde_json::to_string(&DependencyKind::TypeReference).unwrap(),
            "\"type_reference\""
        );
    }

    #[test]
    fn directory_locator_validation_and_round_trip_are_closed() {
        let cases = [
            ("src", false),
            ("crates/core/src", false),
            (".", true),
            ("", true),
            ("/src", true),
            ("src/", true),
            ("src//nested", true),
            ("src/./nested", true),
            ("src/../nested", true),
            ("src\\nested", true),
        ];
        for (path, has_errors) in cases {
            let element = Element {
                common: CommonFields {
                    record_type: RecordType::Element,
                    id: "el:directory-src-000000000000".into(),
                    provenance: None,
                    confidence: None,
                    source: None,
                },
                kind: ElementKind::Directory,
                name: "src".into(),
                language: String::new(),
                origin: None,
                stability: None,
                structural_level: Some(StructuralLevel::Directory),
                tags: vec![],
                semantic_locator: Some(SemanticLocator {
                    kind: "directory".into(),
                    repo_relative_path: path.into(),
                    ..SemanticLocator::default()
                }),
                summary: String::new(),
                loc: 0,
                public_symbol_count: 0,
                child_count: 0,
                dependency_count: 0,
                parse_confidence: None,
                warnings: vec![],
                top_level_symbols: vec![],
                exports: vec![],
                classes: vec![],
                functions: vec![],
                extensions: BTreeMap::new(),
            };
            assert_eq!(
                validate_record(&Record::Element(Box::new(element.clone()))).has_errors(),
                has_errors,
                "directory path {path:?}"
            );
            if !has_errors {
                let encoded = serde_json::to_vec(&element).unwrap();
                let decoded: Element = serde_json::from_slice(&encoded).unwrap();
                assert_eq!(decoded, element);
            }
        }
    }

    #[test]
    fn element_preserves_extensions() {
        let json = r#"{"record_type":"element","id":"e1","kind":"file","future":{"x":1}}"#;
        let element: Element = serde_json::from_str(json).unwrap();
        assert_eq!(element.extensions["future"]["x"], 1);
        assert_eq!(serde_json::to_value(element).unwrap()["future"]["x"], 1);
    }

    #[test]
    fn common_optional_fields_are_omitted() {
        let model = Model {
            common: CommonFields {
                record_type: RecordType::Model,
                id: String::new(),
                provenance: None,
                confidence: None,
                source: None,
            },
            name: "demo".into(),
            version: String::new(),
            description: String::new(),
            extensions: BTreeMap::new(),
        };
        assert_eq!(
            serde_json::to_value(model).unwrap(),
            serde_json::json!({"record_type":"model","name":"demo"})
        );
    }

    #[test]
    fn record_dispatches_by_discriminator() {
        let record: Record = serde_json::from_str(
            r#"{"record_type":"dependency","source":"a","target":"b","kind":"import"}"#,
        )
        .unwrap();
        assert_eq!(record.record_type(), RecordType::Dependency);
        assert_eq!(serde_json::to_value(record).unwrap()["target"], "b");
    }

    fn fields(result: &ValidationResult) -> Vec<&str> {
        result
            .issues
            .iter()
            .map(|issue| issue.field.as_str())
            .collect()
    }

    #[test]
    fn validates_every_record_variant_and_aggregates_context() {
        let inputs = [
            r#"{"record_type":"visibility","id":"","target":""}"#,
            r#"{"record_type":"interface_surface","id":"","provider":""}"#,
            r#"{"record_type":"dependency","id":"","source":"","target":"","kind":"import"}"#,
            r#"{"record_type":"policy","id":""}"#,
            r#"{"record_type":"role_definition","id":"","name":""}"#,
            r#"{"record_type":"role_assignment","id":"","target":"","role":""}"#,
            r#"{"record_type":"profile_definition","id":"","name":""}"#,
            r#"{"record_type":"profile_application","id":"","target":"","profile":""}"#,
            r#"{"record_type":"language_mapping","id":"","language":""}"#,
            r#"{"record_type":"fact_state","id":"","subject":"","state":"unknown"}"#,
        ];
        let records: Vec<Record> = inputs
            .iter()
            .map(|json| serde_json::from_str(json).unwrap())
            .collect();
        let result = validate_records(&records);
        assert!(result.has_errors());
        assert!(result.issues.iter().all(|issue| !issue.field.is_empty()));
        assert!(result.issues.iter().any(|issue| issue.record_type == RecordType::Dependency && issue.field == "source"));
        assert!(
            result
                .issues
                .iter()
                .any(|issue| issue.record_type == RecordType::ProfileApplication
                    && issue.field == "profile")
        );
    }

    #[test]
    fn model_version_is_checked_and_absence_warns() {
        let unsupported: Record =
            serde_json::from_str(r#"{"record_type":"model","id":"m","version":"99.0"}"#).unwrap();
        let result = unsupported.validate();
        assert!(result.has_errors());
        assert_eq!(fields(&result), ["version"]);

        let absent: Record = serde_json::from_str(r#"{"record_type":"model","id":"m"}"#).unwrap();
        let result = absent.validate();
        assert!(!result.has_errors());
        assert_eq!(result.issues[0].severity, Severity::Warning);

        let supported: Record = serde_json::from_str(&format!(
            r#"{{"record_type":"model","id":"m","version":"{}"}}"#,
            crate::CCSM_VERSION
        ))
        .unwrap();
        assert!(supported.validate().issues.is_empty());
    }

    #[test]
    fn confidence_and_required_references_are_rejected() {
        let dependency: Record = serde_json::from_str(r#"{"record_type":"dependency","id":"d","confidence":1.25,"source":"","target":"t","kind":"call"}"#).unwrap();
        let result = dependency.validate();
        assert_eq!(fields(&result), ["confidence", "source"]);
        assert!(result.issues[0].to_string().contains("Dependency d"));

        let containment: Record = serde_json::from_str(r#"{"record_type":"containment","id":"c","parent":"x","child":"x","containment_type":"module_file","is_primary":true}"#).unwrap();
        let result = containment.validate();
        assert_eq!(fields(&result), ["parent", "is_primary"]);
    }

    #[test]
    fn validates_element_locator_structure_and_parse_confidence() {
        let element: Record = serde_json::from_str(r#"{
            "record_type":"element","id":"e","kind":"method","parse_confidence":-0.1,
            "semantic_locator":{"kind":"function","language":"go","repo_relative_path":"../bad.go","qualified_name":"pkg.T.M","receiver_type":""}
        }"#).unwrap();
        let result = element.validate();
        assert_eq!(
            fields(&result),
            [
                "semantic_locator.kind",
                "semantic_locator.repo_relative_path",
                "semantic_locator.receiver_type",
                "parse_confidence"
            ]
        );
    }

    #[test]
    fn malformed_or_unknown_enum_values_fail_deserialization() {
        for json in [
            r#"{"id":"x"}"#,
            r#"{"record_type":"future","id":"x"}"#,
            r#"{"record_type":"dependency","id":"d","source":"a","target":"b","kind":"future"}"#,
            r#"{"record_type":"fact_state","id":"f","subject":"x","state":"maybe"}"#,
        ] {
            assert!(
                serde_json::from_str::<Record>(json).is_err(),
                "accepted {json}"
            );
        }
    }
}
