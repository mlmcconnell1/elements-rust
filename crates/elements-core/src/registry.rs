//! Persistent CCSM element identity registry.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
};

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const REGISTRY_SCHEMA_VERSION: u32 = 1;
const MAX_LINE_SIZE: usize = 4 * 1024 * 1024;
const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";

#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum Kind {
    Codebase,
    Directory,
    Package,
    File,
    CrateTarget,
    Module,
    Type,
    Interface,
    Class,
    Function,
    Const,
    Var,
    Method,
    Field,
}

impl Kind {
    fn declaration(self) -> bool {
        matches!(
            self,
            Self::Type | Self::Interface | Self::Class | Self::Function | Self::Const | Self::Var
        )
    }
    fn member(self) -> bool {
        matches!(self, Self::Method | Self::Field)
    }
    fn name(self) -> &'static str {
        match self {
            Self::Codebase => "codebase",
            Self::Directory => "directory",
            Self::Package => "package",
            Self::File => "file",
            Self::CrateTarget => "crate_target",
            Self::Module => "module",
            Self::Type => "type",
            Self::Interface => "interface",
            Self::Class => "class",
            Self::Function => "function",
            Self::Const => "const",
            Self::Var => "var",
            Self::Method => "method",
            Self::Field => "field",
        }
    }
}

#[derive(Clone, Debug, Default, Deserialize, Eq, PartialEq, Serialize)]
pub struct Locator {
    pub kind: Option<Kind>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub language: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub package_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub repo_relative_path: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub qualified_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub receiver_type: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_kind: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub target_name: String,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub module_path: String,
}

impl Locator {
    #[must_use]
    pub fn semantically_eq(&self, other: &Self) -> bool {
        if self.kind != other.kind {
            return false;
        }
        let optional_eq = |a: &str, b: &str| a.is_empty() || b.is_empty() || a == b;
        match self.kind {
            Some(Kind::Codebase) => true,
            Some(Kind::Directory) => self.repo_relative_path == other.repo_relative_path,
            Some(Kind::Package) => {
                self.language == other.language && self.package_path == other.package_path
            }
            Some(Kind::File) => {
                self.repo_relative_path == other.repo_relative_path
                    && optional_eq(&self.language, &other.language)
            }
            Some(Kind::CrateTarget) => {
                self.language == other.language
                    && self.package_path == other.package_path
                    && self.target_kind == other.target_kind
                    && self.target_name == other.target_name
            }
            Some(Kind::Module) => {
                self.language == other.language
                    && self.package_path == other.package_path
                    && self.target_kind == other.target_kind
                    && self.target_name == other.target_name
                    && self.module_path == other.module_path
            }
            Some(k) if k.declaration() || k.member() => {
                self.repo_relative_path == other.repo_relative_path
                    && self.qualified_name == other.qualified_name
                    && (!k.member() || self.receiver_type == other.receiver_type)
                    && optional_eq(&self.language, &other.language)
                    && optional_eq(&self.package_path, &other.package_path)
            }
            None | Some(_) => false,
        }
    }
}

#[derive(Clone, Debug, Deserialize, Eq, PartialEq, Serialize)]
pub struct Entry {
    pub id: String,
    pub kind: Kind,
    pub current_locator: Locator,
    #[serde(default, skip_serializing_if = "Vec::is_empty")]
    pub alias_locators: Vec<Locator>,
    #[serde(default, skip_serializing_if = "String::is_empty")]
    pub fingerprint: String,
    pub minted_at: DateTime<Utc>,
    pub updated_at: DateTime<Utc>,
}

#[derive(Debug)]
pub enum RegistryError {
    Io(io::Error),
    Json(serde_json::Error),
    Invalid(String),
    Ambiguous(Box<Ambiguity>),
}
impl fmt::Display for RegistryError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Io(e) => write!(f, "registry: read: {e}"),
            Self::Json(e) => write!(f, "registry: decode: {e}"),
            Self::Invalid(e) => write!(f, "registry: {e}"),
            Self::Ambiguous(e) => e.fmt(f),
        }
    }
}
impl std::error::Error for RegistryError {}
impl From<io::Error> for RegistryError {
    fn from(e: io::Error) -> Self {
        Self::Io(e)
    }
}
impl From<serde_json::Error> for RegistryError {
    fn from(e: serde_json::Error) -> Self {
        Self::Json(e)
    }
}

#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchResult {
    Minted,
    Current,
    Alias,
    Fingerprint,
}
#[derive(Clone, Copy, Debug, Eq, PartialEq)]
pub enum MatchStep {
    CurrentLocator,
    AliasLocator,
    Fingerprint,
}
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct Ambiguity {
    pub step: MatchStep,
    pub kind: Kind,
    pub locator: Locator,
    pub fingerprint: String,
    pub candidates: Vec<String>,
}
impl fmt::Display for Ambiguity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(
            f,
            "registry: ambiguous match at step {:?} for kind {:?}: {} candidates: {:?}",
            self.step,
            self.kind,
            self.candidates.len(),
            self.candidates
        )
    }
}

#[derive(Default)]
pub struct Registry {
    entries: BTreeMap<String, Entry>,
    dirty: bool,
}
impl Registry {
    #[must_use]
    pub fn new() -> Self {
        Self::default()
    }
    #[must_use]
    pub fn len(&self) -> usize {
        self.entries.len()
    }
    #[must_use]
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }
    #[must_use]
    pub fn is_dirty(&self) -> bool {
        self.dirty
    }
    /// # Errors
    /// Returns an error for I/O failures, malformed JSONL, unsupported versions, or invalid entries.
    pub fn load(reader: impl Read) -> Result<Self, RegistryError> {
        let mut reg = Self::new();
        let mut header = false;
        for (index, line) in BufReader::new(reader).split(b'\n').enumerate() {
            let line = line?;
            let n = index + 1;
            if line.len() > MAX_LINE_SIZE {
                return Err(RegistryError::Invalid(format!(
                    "line {n}: line exceeds 4 MiB"
                )));
            }
            let s = std::str::from_utf8(&line)
                .map_err(|_| RegistryError::Invalid(format!("line {n}: invalid UTF-8")))?
                .trim();
            if s.is_empty() || s.starts_with('#') || s.starts_with("//") {
                continue;
            }
            if !header {
                #[derive(Deserialize)]
                struct H {
                    registry_schema_version: Option<u32>,
                }
                let h: H = serde_json::from_str(s)
                    .map_err(|e| RegistryError::Invalid(format!("line {n}: decode header: {e}")))?;
                let v = h.registry_schema_version.ok_or_else(|| {
                    RegistryError::Invalid(format!("line {n}: missing registry_schema_version"))
                })?;
                if v != REGISTRY_SCHEMA_VERSION {
                    return Err(RegistryError::Invalid(format!(
                        "unsupported registry_schema_version {v} (this build supports {REGISTRY_SCHEMA_VERSION})"
                    )));
                }
                header = true;
                continue;
            }
            let e: Entry = serde_json::from_str(s)
                .map_err(|x| RegistryError::Invalid(format!("line {n}: decode entry: {x}")))?;
            validate_entry(&e).map_err(|x| RegistryError::Invalid(format!("line {n}: {x}")))?;
            if reg.entries.insert(e.id.clone(), e).is_some() {
                return Err(RegistryError::Invalid(format!("line {n}: duplicate id")));
            }
        }
        if !header {
            return Err(RegistryError::Invalid(
                "missing registry_schema_version header".into(),
            ));
        }
        Ok(reg)
    }
    /// # Errors
    /// Returns an error when serialization or writing fails.
    pub fn save(&self, mut writer: impl Write) -> Result<(), RegistryError> {
        writeln!(
            writer,
            "{{\"registry_schema_version\":{REGISTRY_SCHEMA_VERSION}}}"
        )?;
        for e in self.entries.values() {
            serde_json::to_writer(&mut writer, e)?;
            writeln!(writer)?;
        }
        Ok(())
    }
    /// # Errors
    /// Returns an error for an invalid locator or an ambiguous match.
    pub fn resolve(
        &mut self,
        kind: Kind,
        mut loc: Locator,
        fp: &str,
    ) -> Result<(&Entry, MatchResult), RegistryError> {
        loc.kind = match loc.kind {
            None => Some(kind),
            Some(k) if k == kind => Some(k),
            Some(k) => {
                return Err(RegistryError::Invalid(format!(
                    "locator.kind {k:?} does not match snapshot kind {kind:?}"
                )));
            }
        };
        validate_locator(kind, &loc)?;
        validate_identity_evidence(kind, fp)?;
        self.resolve_filtered(kind, loc, fp, |_| true)
    }
    fn resolve_filtered<F>(
        &mut self,
        kind: Kind,
        loc: Locator,
        fp: &str,
        available: F,
    ) -> Result<(&Entry, MatchResult), RegistryError>
    where
        F: Fn(&str) -> bool,
    {
        let candidates = |step: MatchStep, entries: &BTreeMap<String, Entry>| -> Vec<String> {
            entries
                .iter()
                .filter(|(id, e)| {
                    available(id)
                        && e.kind == kind
                        && match step {
                            MatchStep::CurrentLocator => e.current_locator.semantically_eq(&loc),
                            MatchStep::AliasLocator => {
                                e.alias_locators.iter().any(|a| a.semantically_eq(&loc))
                            }
                            MatchStep::Fingerprint => !fp.is_empty() && e.fingerprint == fp,
                        }
                })
                .map(|(id, _)| id.clone())
                .collect()
        };
        for (step, result) in [
            (MatchStep::CurrentLocator, MatchResult::Current),
            (MatchStep::AliasLocator, MatchResult::Alias),
            (MatchStep::Fingerprint, MatchResult::Fingerprint),
        ] {
            if step == MatchStep::Fingerprint && fp.is_empty() {
                continue;
            }
            let ids = candidates(step, &self.entries);
            if ids.len() > 1 {
                return Err(RegistryError::Ambiguous(Box::new(Ambiguity {
                    step,
                    kind,
                    locator: loc,
                    fingerprint: fp.into(),
                    candidates: ids,
                })));
            }
            if let Some(id) = ids.first() {
                self.update(id, &loc, fp);
                return Ok((self.entries.get(id).expect("entry exists"), result));
            }
        }
        let id = mint_id(kind, &loc);
        let now = Utc::now();
        self.entries.insert(
            id.clone(),
            Entry {
                id: id.clone(),
                kind,
                current_locator: loc,
                alias_locators: vec![],
                fingerprint: fp.into(),
                minted_at: now,
                updated_at: now,
            },
        );
        self.dirty = true;
        Ok((
            self.entries.get(&id).expect("inserted"),
            MatchResult::Minted,
        ))
    }
    fn update(&mut self, id: &str, loc: &Locator, fp: &str) {
        let e = self.entries.get_mut(id).expect("entry exists");
        let mut changed = false;
        if !e.current_locator.semantically_eq(loc) {
            let old = std::mem::replace(&mut e.current_locator, loc.clone());
            e.alias_locators
                .retain(|a| !a.semantically_eq(&old) && !a.semantically_eq(loc));
            e.alias_locators.insert(0, old);
            changed = true;
        }
        if !fp.is_empty() && e.fingerprint != fp {
            e.fingerprint = fp.into();
            changed = true;
        }
        if changed {
            e.updated_at = Utc::now();
            self.dirty = true;
        }
    }
    #[must_use]
    pub fn session(&mut self) -> Session<'_> {
        Session {
            registry: self,
            claimed: BTreeMap::new(),
        }
    }
}

pub struct Session<'a> {
    registry: &'a mut Registry,
    claimed: BTreeMap<String, Locator>,
}
impl Session<'_> {
    /// # Errors
    /// Returns an error for an invalid locator or an ambiguous unclaimed match.
    ///
    /// # Panics
    /// Panics only if the registry violates its internal resolved-entry invariant.
    pub fn resolve(
        &mut self,
        kind: Kind,
        mut loc: Locator,
        fp: &str,
    ) -> Result<(&Entry, MatchResult), RegistryError> {
        loc.kind = match loc.kind {
            None => Some(kind),
            Some(k) if k == kind => Some(k),
            Some(k) => {
                return Err(RegistryError::Invalid(format!(
                    "locator.kind {k:?} does not match snapshot kind {kind:?}"
                )));
            }
        };
        validate_locator(kind, &loc)?;
        validate_identity_evidence(kind, fp)?;
        let claimed = &self.claimed;
        let incoming = &loc;
        let (id, result) = {
            let (e, r) = self
                .registry
                .resolve_filtered(kind, loc.clone(), fp, |id| {
                    claimed.get(id).is_none_or(|l| l.semantically_eq(incoming))
                })?;
            (e.id.clone(), r)
        };
        self.claimed.insert(id.clone(), loc);
        Ok((self.registry.get(&id).expect("resolved"), result))
    }
}

fn validate_entry(e: &Entry) -> Result<(), RegistryError> {
    if !valid_id(&e.id) {
        return Err(RegistryError::Invalid(format!(
            "entry id {:?} is not valid",
            e.id
        )));
    }
    validate_locator(e.kind, &e.current_locator)?;
    validate_identity_evidence(e.kind, &e.fingerprint)?;
    if e.kind == Kind::Directory && !e.alias_locators.is_empty() {
        return Err(RegistryError::Invalid(format!(
            "directory entry {} cannot carry alias locators",
            e.id
        )));
    }
    for (i, a) in e.alias_locators.iter().enumerate() {
        validate_locator(e.kind, a)?;
        if a.semantically_eq(&e.current_locator)
            || e.alias_locators[..i].iter().any(|p| p.semantically_eq(a))
        {
            return Err(RegistryError::Invalid(format!(
                "entry {} has duplicate alias",
                e.id
            )));
        }
    }
    Ok(())
}

fn validate_identity_evidence(kind: Kind, fingerprint: &str) -> Result<(), RegistryError> {
    if kind == Kind::Directory && !fingerprint.is_empty() {
        Err(RegistryError::Invalid(
            "directory identity does not accept fingerprint evidence".into(),
        ))
    } else {
        Ok(())
    }
}
fn validate_locator(kind: Kind, l: &Locator) -> Result<(), RegistryError> {
    if l.kind != Some(kind) {
        return Err(RegistryError::Invalid("locator kind mismatch".into()));
    }
    let req = |ok, msg: &str| {
        if ok {
            Ok(())
        } else {
            Err(RegistryError::Invalid(msg.into()))
        }
    };
    match kind {
        Kind::Codebase => Ok(()),
        Kind::Directory => {
            req(
                !l.repo_relative_path.is_empty(),
                "directory locator requires repo_relative_path",
            )?;
            canonical(&l.repo_relative_path, false)
        }
        Kind::Package => {
            req(
                !l.language.is_empty() && !l.package_path.is_empty(),
                "package locator requires language and package_path",
            )?;
            canonical(&l.package_path, true)
        }
        Kind::File => {
            req(
                !l.repo_relative_path.is_empty(),
                "file locator requires repo_relative_path",
            )?;
            canonical(&l.repo_relative_path, false)
        }
        Kind::CrateTarget => {
            req(
                l.language == "rust"
                    && !l.package_path.is_empty()
                    && !l.target_kind.is_empty()
                    && !l.target_name.is_empty(),
                "crate_target locator is incomplete",
            )?;
            canonical(&l.package_path, true)
        }
        Kind::Module => {
            req(
                l.language == "rust"
                    && !l.package_path.is_empty()
                    && !l.target_kind.is_empty()
                    && !l.target_name.is_empty()
                    && !l.module_path.is_empty(),
                "module locator is incomplete",
            )?;
            canonical(&l.package_path, true)
        }
        k if k.declaration() || k.member() => {
            req(
                !l.language.is_empty()
                    && !l.repo_relative_path.is_empty()
                    && !l.qualified_name.is_empty(),
                "declaration locator is incomplete",
            )?;
            canonical(&l.repo_relative_path, false)?;
            qualified(&l.qualified_name)?;
            if !l.package_path.is_empty() {
                canonical(&l.package_path, true)?;
            }
            if k.member() {
                req(
                    !l.receiver_type.is_empty(),
                    "member locator requires receiver_type",
                )?;
            }
            Ok(())
        }
        _ => unreachable!(),
    }
}
fn canonical(s: &str, allow_dot: bool) -> Result<(), RegistryError> {
    if allow_dot && s == "." {
        return Ok(());
    }
    if s.contains('\\')
        || s.starts_with('/')
        || s.get(1..2) == Some(":")
        || s.split('/').any(|x| x == ".." || x.is_empty() || x == ".")
        || (!allow_dot && s == ".")
    {
        return Err(RegistryError::Invalid(format!(
            "path {s:?} is not canonical repo-relative form"
        )));
    }
    Ok(())
}
fn qualified(s: &str) -> Result<(), RegistryError> {
    if s.trim() != s
        || s.starts_with('.')
        || s.ends_with('.')
        || s.split('.').any(|x| x.is_empty() || x.trim() != x)
    {
        Err(RegistryError::Invalid(
            "qualified_name is not canonical".into(),
        ))
    } else {
        Ok(())
    }
}
fn valid_id(id: &str) -> bool {
    let Some(rest) = id.strip_prefix("el:") else {
        return false;
    };
    let Some((slug, token)) = rest.rsplit_once('-') else {
        return false;
    };
    !slug.is_empty()
        && slug
            .bytes()
            .all(|b| b.is_ascii_lowercase() || b.is_ascii_digit() || b == b'-')
        && !slug.contains("--")
        && token.len() == 12
        && token.bytes().all(|b| CROCKFORD.contains(&b))
}
fn mint_id(kind: Kind, l: &Locator) -> String {
    let hint = match kind {
        Kind::Codebase => "root",
        Kind::Package => l.package_path.rsplit('/').next().unwrap_or("x"),
        Kind::Directory | Kind::File => l.repo_relative_path.rsplit('/').next().unwrap_or("x"),
        Kind::CrateTarget => &l.target_name,
        Kind::Module => &l.module_path,
        _ => l.qualified_name.rsplit('.').next().unwrap_or("x"),
    };
    let mut slug = format!("{}-{}", kind.name(), hint)
        .to_ascii_lowercase()
        .chars()
        .map(|c| if c.is_ascii_alphanumeric() { c } else { '-' })
        .collect::<String>();
    while slug.contains("--") {
        slug = slug.replace("--", "-");
    }
    slug = slug.trim_matches('-').chars().take(48).collect();
    slug = slug.trim_end_matches('-').into();
    let mut bytes = [0u8; 8];
    rand::rng().fill_bytes(&mut bytes);
    let value = u64::from_be_bytes(bytes) & ((1u64 << 60) - 1);
    let token: String = (0..12)
        .rev()
        .map(|i| CROCKFORD[((value >> (i * 5)) & 31) as usize] as char)
        .collect();
    format!("el:{slug}-{token}")
}

#[cfg(test)]
mod tests {
    use super::*;
    fn file(p: &str) -> Locator {
        Locator {
            kind: Some(Kind::File),
            repo_relative_path: p.into(),
            language: "go".into(),
            ..Default::default()
        }
    }
    fn directory(p: &str) -> Locator {
        Locator {
            kind: Some(Kind::Directory),
            repo_relative_path: p.into(),
            ..Default::default()
        }
    }
    #[test]
    fn precedence_and_rotation() {
        let mut r = Registry::new();
        let (id, m) = {
            let (e, m) = r.resolve(Kind::File, file("a.go"), "sha:a").unwrap();
            (e.id.clone(), m)
        };
        assert_eq!(m, MatchResult::Minted);
        let (e, m) = r.resolve(Kind::File, file("b.go"), "sha:a").unwrap();
        assert_eq!(e.id, id);
        assert_eq!(m, MatchResult::Fingerprint);
        assert!(e.alias_locators[0].semantically_eq(&file("a.go")));
        let (e, m) = r.resolve(Kind::File, file("a.go"), "sha:b").unwrap();
        assert_eq!(m, MatchResult::Alias);
        assert_eq!(e.fingerprint, "sha:b");
    }
    #[test]
    fn load_comments_and_round_trip() {
        let src = b"# hi\n{\"registry_schema_version\":1}\n// comment\n";
        let r = Registry::load(&src[..]).unwrap();
        let mut out = vec![];
        r.save(&mut out).unwrap();
        assert_eq!(out, b"{\"registry_schema_version\":1}\n");
    }
    #[test]
    fn ambiguity_sorted_and_does_not_mutate() {
        let now = Utc::now();
        let mut r = Registry::new();
        for id in ["el:file-z-000000000000", "el:file-a-000000000001"] {
            r.entries.insert(
                id.into(),
                Entry {
                    id: id.into(),
                    kind: Kind::File,
                    current_locator: file("same.go"),
                    alias_locators: vec![],
                    fingerprint: String::new(),
                    minted_at: now,
                    updated_at: now,
                },
            );
        }
        let before = r.len();
        let RegistryError::Ambiguous(a) = r.resolve(Kind::File, file("same.go"), "").unwrap_err()
        else {
            panic!()
        };
        assert_eq!(
            a.candidates,
            vec!["el:file-a-000000000001", "el:file-z-000000000000"]
        );
        assert_eq!(r.len(), before);
    }
    #[test]
    fn session_does_not_reuse_claimed_id() {
        let mut r = Registry::new();
        let mut s = r.session();
        let a = s
            .resolve(Kind::File, file("a.go"), "same")
            .unwrap()
            .0
            .id
            .clone();
        let b = s
            .resolve(Kind::File, file("b.go"), "same")
            .unwrap()
            .0
            .id
            .clone();
        assert_ne!(a, b);
    }
    #[test]
    fn ids_are_valid_and_random() {
        let mut r = Registry::new();
        let a = r
            .resolve(Kind::File, file("a.go"), "")
            .unwrap()
            .0
            .id
            .clone();
        let b = r
            .resolve(Kind::File, file("b.go"), "")
            .unwrap()
            .0
            .id
            .clone();
        assert!(valid_id(&a));
        assert!(valid_id(&b));
        assert_ne!(a, b);
    }
    #[test]
    fn rejects_bad_paths_and_oversize_lines() {
        assert!(
            Registry::new()
                .resolve(Kind::File, file("../a.go"), "")
                .is_err()
        );
        let huge = vec![b'x'; MAX_LINE_SIZE + 1];
        assert!(Registry::load(&huge[..]).is_err());
    }

    #[test]
    fn root_package_path_is_canonical() {
        let mut registry = Registry::new();
        let locator = Locator {
            kind: Some(Kind::Package),
            language: "go".into(),
            package_path: ".".into(),
            ..Default::default()
        };
        assert!(registry.resolve(Kind::Package, locator, "").is_ok());
    }

    #[test]
    fn directory_identity_uses_only_the_exact_normalized_locator() {
        let mut registry = Registry::new();
        let (first_id, first_result) = {
            let (entry, result) = registry
                .resolve(Kind::Directory, directory("src"), "")
                .unwrap();
            (entry.id.clone(), result)
        };
        assert_eq!(first_result, MatchResult::Minted);
        let (retry, retry_result) = registry
            .resolve(Kind::Directory, directory("src"), "")
            .unwrap();
        assert_eq!(retry.id, first_id);
        assert_eq!(retry_result, MatchResult::Current);

        let (moved_id, moved_result) = {
            let (entry, result) = registry
                .resolve(Kind::Directory, directory("moved/src"), "")
                .unwrap();
            (entry.id.clone(), result)
        };
        assert_ne!(moved_id, first_id);
        assert_eq!(moved_result, MatchResult::Minted);
        assert!(registry.get(&first_id).unwrap().alias_locators.is_empty());
        assert!(registry.get(&moved_id).unwrap().alias_locators.is_empty());
        assert!(
            registry
                .resolve(
                    Kind::Directory,
                    directory("renamed"),
                    "sha256:directory-bytes-or-descendants"
                )
                .is_err(),
            "directory fingerprints must never infer rename continuity"
        );

        let mut bytes = Vec::new();
        registry.save(&mut bytes).unwrap();
        let restored = Registry::load(bytes.as_slice()).unwrap();
        assert_eq!(restored.get(&first_id).unwrap().kind, Kind::Directory);
        assert_eq!(
            restored.get(&first_id).unwrap().current_locator,
            directory("src")
        );
    }

    #[test]
    fn directory_locator_rejects_noncanonical_or_root_paths() {
        for path in [
            "",
            ".",
            "../src",
            "src/../nested",
            "src//nested",
            "src\\nested",
        ] {
            assert!(
                Registry::new()
                    .resolve(Kind::Directory, directory(path), "")
                    .is_err(),
                "directory path {path:?}"
            );
        }
    }
}
