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
    Package => "package",
    File => "file",
    CrateTarget => "crate_target",
    Module => "module",
    Declaration => "declaration",
    Member => "member",
});

string_enum!(ContainmentType {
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
    TypeReference => "type_reference",
    Call => "call",
    Implements => "implements",
    InheritsFrom => "inherits_from",
    GeneratedFrom => "generated_from",
});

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
            serde_json::to_string(&DependencyKind::TypeReference).unwrap(),
            "\"type_reference\""
        );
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
}
