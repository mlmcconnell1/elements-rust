//! In-process contracts and deterministic dispatch for source extractors.

use std::{
    collections::{BTreeMap, BTreeSet},
    error::Error,
    fmt,
    path::{Path, PathBuf},
    sync::Arc,
};

use serde::{Deserialize, Deserializer, Serialize, Serializer};

/// A finite confidence value in the inclusive range `[0, 1]`.
#[derive(Clone, Copy, Debug, PartialEq, PartialOrd)]
pub struct Confidence(f64);

impl Serialize for Confidence {
    fn serialize<S>(&self, serializer: S) -> Result<S::Ok, S::Error>
    where
        S: Serializer,
    {
        serializer.serialize_f64(self.0)
    }
}

impl<'de> Deserialize<'de> for Confidence {
    fn deserialize<D>(deserializer: D) -> Result<Self, D::Error>
    where
        D: Deserializer<'de>,
    {
        let value = f64::deserialize(deserializer)?;
        Self::new(value).map_err(serde::de::Error::custom)
    }
}

impl Confidence {
    pub const CERTAIN: Self = Self(1.0);
    /// Constructs a validated confidence value.
    ///
    /// # Errors
    /// Returns [`ContractError::InvalidConfidence`] for non-finite or
    /// out-of-range values.
    pub fn new(value: f64) -> Result<Self, ContractError> {
        if value.is_finite() && (0.0..=1.0).contains(&value) {
            Ok(Self(value))
        } else {
            Err(ContractError::InvalidConfidence(value))
        }
    }
    #[must_use]
    pub const fn get(self) -> f64 {
        self.0
    }
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct ExtractionWarning {
    pub code: String,
    pub message: String,
    pub path: String,
    pub line: Option<usize>,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ImportKind {
    StandardLibrary,
    Internal,
    External,
    Relative,
    Unresolved,
}

#[derive(Clone, Copy, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum ImportScope {
    Module,
    Local,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ImportFact {
    /// Module named by the import statement. For `from pkg import name`, this
    /// is `pkg`; `raw` remains the backwards-compatible resolution spelling.
    pub module: Option<String>,
    /// Name selected by a Python `from` import, before any local alias.
    pub imported_name: Option<String>,
    /// Resolved module target when the selected name is itself a submodule.
    pub imported_path: Option<String>,
    /// True when an `__init__.py` exposes a name from another module.
    pub is_reexport: bool,
    /// Lexical execution scope of the import. Local imports execute only when
    /// their containing function or class body is evaluated.
    pub scope: ImportScope,
    pub raw: String,
    pub resolved_path: Option<String>,
    pub kind: ImportKind,
    pub confidence: Confidence,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum SymbolKind {
    Function,
    Type,
    Interface,
    Class,
    Method,
    Constant,
    Variable,
    Field,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct SymbolFact {
    pub name: String,
    pub qualified_name: String,
    pub kind: SymbolKind,
    pub exported: bool,
    pub line_start: Option<usize>,
    pub line_end: Option<usize>,
    pub arity: Option<usize>,
    pub is_async: bool,
}

#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub enum RelationKind {
    Implements,
}
#[derive(Clone, Debug, Eq, PartialEq, Serialize, Deserialize)]
pub struct RelationFact {
    pub source: String,
    pub target: String,
    pub kind: RelationKind,
}

/// Syntax-derived facts only. CCSM records and architectural interpretations
/// are created by later application services, not extractors.
#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct FileFacts {
    pub path: String,
    pub language: String,
    pub package_name: Option<String>,
    pub module_name: Option<String>,
    pub imports: Vec<ImportFact>,
    pub symbols: Vec<SymbolFact>,
    pub relations: Vec<RelationFact>,
    pub has_main: bool,
    pub is_test: bool,
    pub is_generated: bool,
    pub lines_of_code: usize,
    pub parse_confidence: Confidence,
}

#[derive(Clone, Debug, PartialEq, Serialize, Deserialize)]
pub struct ExtractionResult {
    pub facts: FileFacts,
    pub warnings: Vec<ExtractionWarning>,
}

#[derive(Clone, Copy, Debug)]
pub struct ExtractionInput<'a> {
    pub repo_root: &'a Path,
    pub relative_path: &'a Path,
    pub content: &'a [u8],
    /// Repository-relative files reached from an effective test context, when
    /// the caller has already computed that repository-wide Rust fact.
    pub test_paths: Option<&'a BTreeSet<PathBuf>>,
}

#[derive(Clone, Debug, PartialEq)]
pub enum ContractError {
    InvalidConfidence(f64),
    InvalidPluginName,
    NoExtensions(String),
    InvalidExtension { plugin: String, extension: String },
    DuplicatePlugin(String),
    NoExtractor(String),
    AmbiguousExtractors { path: String, plugins: Vec<String> },
    InvalidResult { plugin: String, reason: String },
}

impl fmt::Display for ContractError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::InvalidConfidence(v) => {
                write!(f, "confidence must be finite and in [0, 1], got {v}")
            }
            Self::InvalidPluginName => f.write_str("extractor name must not be empty"),
            Self::NoExtensions(p) => write!(f, "extractor {p:?} declares no extensions"),
            Self::InvalidExtension { plugin, extension } => write!(
                f,
                "extractor {plugin:?} declares invalid extension {extension:?}"
            ),
            Self::DuplicatePlugin(p) => write!(f, "extractor {p:?} is already registered"),
            Self::NoExtractor(p) => write!(f, "no extractor accepted {p:?}"),
            Self::AmbiguousExtractors { path, plugins } => write!(
                f,
                "multiple extractors accepted {path:?}: {}",
                plugins.join(", ")
            ),
            Self::InvalidResult { plugin, reason } => {
                write!(f, "extractor {plugin:?} returned invalid facts: {reason}")
            }
        }
    }
}
impl Error for ContractError {}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ExtractorError {
    pub message: String,
}
impl fmt::Display for ExtractorError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.write_str(&self.message)
    }
}
impl Error for ExtractorError {}

pub trait Extractor: Send + Sync {
    fn name(&self) -> &'static str;
    fn extensions(&self) -> &'static [&'static str];
    /// Restricts extension candidates to paths this extractor can own.
    fn accepts_path(&self, _path: &Path) -> bool {
        true
    }
    /// Returns false when content detection cannot justify ownership.
    fn detect(&self, input: ExtractionInput<'_>) -> bool;
    /// Extracts deterministic facts from one accepted input.
    ///
    /// # Errors
    /// Returns an extractor diagnostic when parsing cannot produce a safe
    /// result. Recoverable syntax issues should instead lower confidence and
    /// add warnings.
    fn extract(&self, input: ExtractionInput<'_>) -> Result<ExtractionResult, ExtractorError>;
}

#[derive(Debug)]
pub enum DispatchError {
    Contract(ContractError),
    Extractor {
        plugin: String,
        source: ExtractorError,
    },
}
impl fmt::Display for DispatchError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Contract(e) => e.fmt(f),
            Self::Extractor { plugin, source } => {
                write!(f, "extractor {plugin:?} failed: {source}")
            }
        }
    }
}
impl Error for DispatchError {}

/// A deterministic, in-process registry. Registration happens before shared
/// read access, while extractor objects themselves must be thread-safe.
#[derive(Default)]
pub struct ExtractorRegistry {
    plugins: BTreeMap<String, Arc<dyn Extractor>>,
    extensions: BTreeMap<String, Vec<String>>,
}

impl ExtractorRegistry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    /// Registers one extractor.
    ///
    /// # Errors
    /// Returns a contract error for duplicate names or invalid extension
    /// declarations.
    pub fn register(&mut self, plugin: Arc<dyn Extractor>) -> Result<(), ContractError> {
        let name = plugin.name().trim();
        if name.is_empty() {
            return Err(ContractError::InvalidPluginName);
        }
        if self.plugins.contains_key(name) {
            return Err(ContractError::DuplicatePlugin(name.into()));
        }
        if plugin.extensions().is_empty() {
            return Err(ContractError::NoExtensions(name.into()));
        }
        let mut extensions = Vec::new();
        for raw in plugin.extensions() {
            let extension =
                normalize_extension(raw).ok_or_else(|| ContractError::InvalidExtension {
                    plugin: name.into(),
                    extension: (*raw).into(),
                })?;
            if !extensions.contains(&extension) {
                extensions.push(extension);
            }
        }
        for extension in extensions {
            self.extensions
                .entry(extension)
                .or_default()
                .push(name.into());
        }
        self.plugins.insert(name.into(), plugin);
        Ok(())
    }
    #[must_use]
    pub fn names(&self) -> Vec<&str> {
        self.plugins.keys().map(String::as_str).collect()
    }
    #[must_use]
    pub fn candidates(&self, path: &Path) -> Vec<Arc<dyn Extractor>> {
        let Some(ext) = path
            .extension()
            .and_then(|v| v.to_str())
            .and_then(normalize_extension)
        else {
            return Vec::new();
        };
        self.extensions
            .get(&ext)
            .into_iter()
            .flatten()
            .filter_map(|name| self.plugins.get(name).cloned())
            .filter(|plugin| plugin.accepts_path(path))
            .collect()
    }
    /// Selects exactly one accepting extractor and runs it.
    ///
    /// # Errors
    /// Returns an error when no extractor or multiple extractors accept the
    /// input, extraction fails, or the returned facts violate the contract.
    pub fn dispatch(&self, input: ExtractionInput<'_>) -> Result<ExtractionResult, DispatchError> {
        let accepted: Vec<_> = self
            .candidates(input.relative_path)
            .into_iter()
            .filter(|p| p.detect(input))
            .collect();
        let path = input.relative_path.to_string_lossy().into_owned();
        let [plugin] = accepted.as_slice() else {
            return Err(DispatchError::Contract(if accepted.is_empty() {
                ContractError::NoExtractor(path)
            } else {
                ContractError::AmbiguousExtractors {
                    path,
                    plugins: accepted.iter().map(|p| p.name().into()).collect(),
                }
            }));
        };
        let result = plugin
            .extract(input)
            .map_err(|source| DispatchError::Extractor {
                plugin: plugin.name().into(),
                source,
            })?;
        validate_result(plugin.name(), input.relative_path, &result)
            .map_err(DispatchError::Contract)?;
        Ok(result)
    }
}

fn normalize_extension(raw: &str) -> Option<String> {
    let extension = raw.trim().trim_start_matches('.');
    if extension.is_empty() || extension.contains(['/', '\\']) {
        None
    } else {
        Some(extension.to_ascii_lowercase())
    }
}

fn validate_result(
    plugin: &str,
    path: &Path,
    result: &ExtractionResult,
) -> Result<(), ContractError> {
    let expected = path.to_string_lossy().replace('\\', "/");
    if result.facts.path != expected {
        return Err(ContractError::InvalidResult {
            plugin: plugin.into(),
            reason: format!(
                "path {:?} does not match request {expected:?}",
                result.facts.path
            ),
        });
    }
    if result.facts.language.trim().is_empty() {
        return Err(ContractError::InvalidResult {
            plugin: plugin.into(),
            reason: "language is empty".into(),
        });
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;
    struct Stub {
        name: &'static str,
        exts: &'static [&'static str],
        accepts: bool,
        result_path: &'static str,
    }
    impl Extractor for Stub {
        fn name(&self) -> &'static str {
            self.name
        }
        fn extensions(&self) -> &'static [&'static str] {
            self.exts
        }
        fn detect(&self, _: ExtractionInput<'_>) -> bool {
            self.accepts
        }
        fn extract(&self, _: ExtractionInput<'_>) -> Result<ExtractionResult, ExtractorError> {
            Ok(ExtractionResult {
                facts: FileFacts {
                    path: self.result_path.into(),
                    language: "go".into(),
                    package_name: None,
                    module_name: None,
                    imports: vec![],
                    symbols: vec![],
                    relations: vec![],
                    has_main: false,
                    is_test: false,
                    is_generated: false,
                    lines_of_code: 1,
                    parse_confidence: Confidence::CERTAIN,
                },
                warnings: vec![],
            })
        }
    }
    fn input() -> ExtractionInput<'static> {
        ExtractionInput {
            repo_root: Path::new("/repo"),
            relative_path: Path::new("src/main.go"),
            content: b"package main",
            test_paths: None,
        }
    }
    #[test]
    fn validates_confidence() {
        for v in [-0.1, 1.1, f64::NAN, f64::INFINITY] {
            assert!(Confidence::new(v).is_err());
        }
        assert!((Confidence::new(0.5).unwrap().get() - 0.5).abs() < f64::EPSILON);
    }
    #[test]
    fn dispatches_by_extension_and_detection() {
        let mut r = ExtractorRegistry::new();
        r.register(Arc::new(Stub {
            name: "zeta",
            exts: &[".GO", "go"],
            accepts: false,
            result_path: "src/main.go",
        }))
        .unwrap();
        r.register(Arc::new(Stub {
            name: "alpha",
            exts: &["go"],
            accepts: true,
            result_path: "src/main.go",
        }))
        .unwrap();
        assert_eq!(r.names(), vec!["alpha", "zeta"]);
        assert_eq!(r.candidates(Path::new("MAIN.go")).len(), 2);
        assert!(r.dispatch(input()).is_ok());
    }
    #[test]
    fn rejects_ambiguity() {
        let mut r = ExtractorRegistry::new();
        for name in ["one", "two"] {
            r.register(Arc::new(Stub {
                name,
                exts: &["go"],
                accepts: true,
                result_path: "src/main.go",
            }))
            .unwrap();
        }
        assert!(matches!(
            r.dispatch(input()),
            Err(DispatchError::Contract(
                ContractError::AmbiguousExtractors { .. }
            ))
        ));
    }
    #[test]
    fn validates_registration_and_result() {
        let mut r = ExtractorRegistry::new();
        r.register(Arc::new(Stub {
            name: "go",
            exts: &["go"],
            accepts: true,
            result_path: "wrong.go",
        }))
        .unwrap();
        assert!(matches!(
            r.dispatch(input()),
            Err(DispatchError::Contract(ContractError::InvalidResult { .. }))
        ));
        assert!(matches!(
            r.register(Arc::new(Stub {
                name: "go",
                exts: &["go"],
                accepts: true,
                result_path: "src/main.go"
            })),
            Err(ContractError::DuplicatePlugin(_))
        ));
    }
}
