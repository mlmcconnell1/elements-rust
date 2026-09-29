//! Persistent CCSM element identity registry.

use std::{
    collections::BTreeMap,
    fmt,
    io::{self, BufRead, BufReader, Read, Write},
    sync::OnceLock,
};

use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};

pub const REGISTRY_SCHEMA_VERSION: u32 = 1;
const MAX_LINE_SIZE: usize = 4 * 1024 * 1024;
const CROCKFORD: &[u8; 32] = b"0123456789abcdefghjkmnpqrstvwxyz";
/// Maximum number of full IDs exposed by an abbreviation ambiguity.
pub const MAX_ABBREVIATION_CANDIDATES: usize = 16;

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

/// A deterministic short selector could not identify one registered ID.
#[derive(Clone, Debug, Eq, PartialEq)]
pub struct AbbreviationAmbiguity {
    /// The selector supplied by the caller, including its `el:` namespace.
    pub query: String,
    /// The shortest token prefix that would identify one candidate, when one
    /// exists. `None` means that the registry contains duplicate token values.
    pub minimum_prefix_length: Option<usize>,
    /// Number of characters the caller must add to the supplied prefix.
    pub minimum_additional_characters: Option<usize>,
    /// Stable, bounded full-ID candidates.
    pub candidates: Vec<String>,
    /// Number of matching candidates before the output bound was applied.
    pub candidate_count: usize,
}

impl fmt::Display for AbbreviationAmbiguity {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self.minimum_additional_characters {
            Some(additional) => write!(
                f,
                "element ID abbreviation {:?} is ambiguous; add at least {additional} character(s)",
                self.query
            ),
            None => write!(
                f,
                "element ID abbreviation {:?} is ambiguous; matching IDs have no unique token prefix",
                self.query
            ),
        }
    }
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

/// The identity evidence available to a read-only current-source overlay.
///
/// Unlike [`MatchResult`], this vocabulary makes the authority boundary
/// explicit: only locator matches already retained by the registry are
/// authoritative, while fingerprint matches and observations absent from the
/// registry remain provisional.
#[derive(Clone, Copy, Debug, Deserialize, Eq, PartialEq, Serialize)]
#[serde(rename_all = "snake_case")]
pub enum ReadOnlyIdentityState {
    RegisteredCurrent,
    RegisteredAlias,
    TentativeFingerprint,
    Unregistered,
}

#[derive(Clone, Debug, Eq, PartialEq)]
pub struct ReadOnlyIdentityMatch {
    pub state: ReadOnlyIdentityState,
    pub id: Option<String>,
}

impl ReadOnlyIdentityMatch {
    #[must_use]
    pub fn authoritative_id(&self) -> Option<&str> {
        match self.state {
            ReadOnlyIdentityState::RegisteredCurrent | ReadOnlyIdentityState::RegisteredAlias => {
                self.id.as_deref()
            }
            ReadOnlyIdentityState::TentativeFingerprint | ReadOnlyIdentityState::Unregistered => {
                None
            }
        }
    }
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

#[derive(Clone, Debug, Default)]
pub struct Registry {
    entries: BTreeMap<String, Entry>,
    dirty: bool,
    abbreviation_lengths: OnceLock<BTreeMap<String, Option<usize>>>,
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
    pub fn entries(&self) -> impl Iterator<Item = &Entry> {
        self.entries.values()
    }
    #[must_use]
    pub fn get(&self, id: &str) -> Option<&Entry> {
        self.entries.get(id)
    }
    /// Return the shortest stable `el:<token-prefix>` selector for a registered ID.
    ///
    /// The prefix is calculated from every entry in this registry, so it remains
    /// stable across processes and reloads. A full ID is never replaced by this
    /// presentation value in canonical output.
    #[must_use]
    pub fn abbreviation_for(&self, id: &str) -> Option<String> {
        self.entries.get(id)?;
        let token = id_token(id)?;
        let minimum = self.minimum_unique_prefix_length(token)?;
        Some(format!("el:{}", &token[..minimum]))
    }

    /// Resolve a full registered ID or a deterministic short ID selector.
    ///
    /// `Ok(None)` means that the query is not a registered ID abbreviation;
    /// callers can then apply their ordinary path/locator lookup. Ambiguous
    /// prefixes return bounded, typed candidate information.
    ///
    /// # Errors
    ///
    /// Returns [`AbbreviationAmbiguity`] when more than one registered ID
    /// matches the supplied prefix.
    pub fn resolve_abbreviation(
        &self,
        query: &str,
    ) -> Result<Option<String>, AbbreviationAmbiguity> {
        if self.entries.contains_key(query) {
            return Ok(Some(query.into()));
        }
        let Some(prefix) = abbreviation_prefix(query) else {
            return Ok(None);
        };
        let matches = self
            .entries
            .keys()
            .filter(|id| id_token(id).is_some_and(|token| token.starts_with(prefix)))
            .cloned()
            .collect::<Vec<_>>();
        match matches.as_slice() {
            [] => Ok(None),
            [id] => Ok(Some(id.clone())),
            _ => {
                let common_prefix_length =
                    matches
                        .iter()
                        .filter_map(|id| id_token(id))
                        .fold(12, |length, token| {
                            length.min(
                                token
                                    .chars()
                                    .zip(
                                        matches
                                            .first()
                                            .and_then(|id| id_token(id))
                                            .unwrap_or_default()
                                            .chars(),
                                    )
                                    .take_while(|(left, right)| left == right)
                                    .count(),
                            )
                        });
                let minimum_prefix_length = (common_prefix_length < 12)
                    .then_some((common_prefix_length + 1).max(prefix.len()));
                let minimum_additional_characters =
                    minimum_prefix_length.map(|length| length.saturating_sub(prefix.len()));
                let candidate_count = matches.len();
                let candidates = matches
                    .into_iter()
                    .take(MAX_ABBREVIATION_CANDIDATES)
                    .collect();
                Err(AbbreviationAmbiguity {
                    query: query.into(),
                    minimum_prefix_length,
                    minimum_additional_characters,
                    candidates,
                    candidate_count,
                })
            }
        }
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

    /// Match one current observation without minting or updating registry
    /// identity. Fingerprint matches are deliberately returned as tentative;
    /// callers must not use them to rewrite aliases, locators, or topology.
    ///
    /// # Errors
    /// Returns an error for an invalid locator or an ambiguous match.
    pub fn resolve_read_only(
        &self,
        kind: Kind,
        mut loc: Locator,
        fp: &str,
    ) -> Result<ReadOnlyIdentityMatch, RegistryError> {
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
        self.resolve_read_only_filtered(kind, loc, fp, |_| true)
    }

    /// Start a read-only session that prevents one current observation from
    /// claiming the same registered identity as a different observation.
    #[must_use]
    pub fn read_only_session(&self) -> ReadOnlySession<'_> {
        ReadOnlySession {
            registry: self,
            claimed: BTreeMap::new(),
        }
    }

    fn resolve_read_only_filtered<F>(
        &self,
        kind: Kind,
        loc: Locator,
        fp: &str,
        available: F,
    ) -> Result<ReadOnlyIdentityMatch, RegistryError>
    where
        F: Fn(&str) -> bool,
    {
        let candidates = |step: MatchStep| -> Vec<String> {
            self.entries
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
        for (step, state) in [
            (
                MatchStep::CurrentLocator,
                ReadOnlyIdentityState::RegisteredCurrent,
            ),
            (
                MatchStep::AliasLocator,
                ReadOnlyIdentityState::RegisteredAlias,
            ),
            (
                MatchStep::Fingerprint,
                ReadOnlyIdentityState::TentativeFingerprint,
            ),
        ] {
            if step == MatchStep::Fingerprint && fp.is_empty() {
                continue;
            }
            let ids = candidates(step);
            if ids.len() > 1 {
                return Err(RegistryError::Ambiguous(Box::new(Ambiguity {
                    step,
                    kind,
                    locator: loc,
                    fingerprint: fp.into(),
                    candidates: ids,
                })));
            }
            if let Some(id) = ids.into_iter().next() {
                return Ok(ReadOnlyIdentityMatch {
                    state,
                    id: Some(id),
                });
            }
        }
        Ok(ReadOnlyIdentityMatch {
            state: ReadOnlyIdentityState::Unregistered,
            id: None,
        })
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
        self.abbreviation_lengths.take();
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

/// Read-only counterpart to [`Session`]. It records claims only in memory and
/// never changes the registry or its dirty state.
pub struct ReadOnlySession<'a> {
    registry: &'a Registry,
    claimed: BTreeMap<String, Locator>,
}

impl ReadOnlySession<'_> {
    /// # Errors
    /// Returns an error for an invalid locator or an ambiguous match.
    pub fn resolve(
        &mut self,
        kind: Kind,
        mut loc: Locator,
        fp: &str,
    ) -> Result<ReadOnlyIdentityMatch, RegistryError> {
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
        let result = self
            .registry
            .resolve_read_only_filtered(kind, loc.clone(), fp, |id| {
                claimed
                    .get(id)
                    .is_none_or(|previous| previous.semantically_eq(incoming))
            })?;
        if let Some(id) = &result.id {
            self.claimed.insert(id.clone(), loc);
        }
        Ok(result)
    }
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

fn id_token(id: &str) -> Option<&str> {
    let token = id.strip_prefix("el:")?.rsplit_once('-')?.1;
    (token.len() == 12 && token.bytes().all(|b| CROCKFORD.contains(&b))).then_some(token)
}

fn abbreviation_prefix(query: &str) -> Option<&str> {
    let prefix = query.strip_prefix("el:")?;
    ((1..=12).contains(&prefix.len()) && prefix.bytes().all(|b| CROCKFORD.contains(&b)))
        .then_some(prefix)
}

impl Registry {
    fn minimum_unique_prefix_length(&self, token: &str) -> Option<usize> {
        let lengths = self.abbreviation_lengths.get_or_init(|| {
            let mut tokens = self
                .entries
                .keys()
                .filter_map(|id| id_token(id))
                .collect::<Vec<_>>();
            tokens.sort_unstable();
            tokens
                .iter()
                .enumerate()
                .map(|(index, token)| {
                    // The longest shared prefix is with a lexicographic neighbor.
                    // Preserve duplicate tokens: neither has a unique abbreviation.
                    let shared = [index.checked_sub(1), index.checked_add(1)]
                        .into_iter()
                        .flatten()
                        .filter_map(|neighbor| tokens.get(neighbor))
                        .map(|neighbor| {
                            token
                                .bytes()
                                .zip(neighbor.bytes())
                                .take_while(|(a, b)| a == b)
                                .count()
                        })
                        .max()
                        .unwrap_or(0);
                    let minimum = shared + 1;
                    (
                        (*token).to_owned(),
                        (minimum <= token.len()).then_some(minimum),
                    )
                })
                .collect()
        });
        lengths.get(token).copied().flatten()
    }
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
    fn read_only_matching_never_mints_or_rotates_identity() {
        let mut registry = Registry::new();
        let id = registry
            .resolve(Kind::File, file("old.go"), "sha:file")
            .unwrap()
            .0
            .id
            .clone();
        let before = {
            let mut bytes = Vec::new();
            registry.save(&mut bytes).unwrap();
            bytes
        };

        let current = registry
            .resolve_read_only(Kind::File, file("old.go"), "sha:changed")
            .unwrap();
        assert_eq!(current.state, ReadOnlyIdentityState::RegisteredCurrent);
        assert_eq!(current.id.as_deref(), Some(id.as_str()));

        let tentative = registry
            .resolve_read_only(Kind::File, file("new.go"), "sha:file")
            .unwrap();
        assert_eq!(tentative.state, ReadOnlyIdentityState::TentativeFingerprint);
        assert_eq!(tentative.authoritative_id(), None);

        let unregistered = registry
            .resolve_read_only(Kind::File, file("other.go"), "")
            .unwrap();
        assert_eq!(unregistered.state, ReadOnlyIdentityState::Unregistered);
        assert_eq!(unregistered.id, None);

        let mut after = Vec::new();
        registry.save(&mut after).unwrap();
        assert_eq!(before, after);
        assert!(!Registry::load(&after[..]).unwrap().is_dirty());
    }

    #[test]
    fn read_only_session_does_not_claim_one_fingerprint_twice() {
        let mut registry = Registry::new();
        let id = registry
            .resolve(Kind::File, file("old.go"), "sha:file")
            .unwrap()
            .0
            .id
            .clone();
        let mut session = registry.read_only_session();
        let first = session
            .resolve(Kind::File, file("new.go"), "sha:file")
            .unwrap();
        let second = session
            .resolve(Kind::File, file("another.go"), "sha:file")
            .unwrap();
        assert_eq!(first.state, ReadOnlyIdentityState::TentativeFingerprint);
        assert_eq!(first.id.as_deref(), Some(id.as_str()));
        assert_eq!(second.state, ReadOnlyIdentityState::Unregistered);
        assert_eq!(second.id, None);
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

    #[test]
    fn abbreviation_index_preserves_shortest_prefixes_and_duplicate_tokens() {
        let mut registry = Registry::new();
        for (index, token) in [
            "abcdef000000",
            "abcdef111111",
            "abc000000000",
            "z00000000000",
            "z00000000000",
        ]
        .into_iter()
        .enumerate()
        {
            let id = format!("el:file-{index}-{token}");
            registry.entries.insert(
                id.clone(),
                Entry {
                    id,
                    kind: Kind::File,
                    current_locator: file(&format!("file{index}.go")),
                    alias_locators: vec![],
                    fingerprint: String::new(),
                    minted_at: Utc::now(),
                    updated_at: Utc::now(),
                },
            );
        }
        for entry in registry.entries() {
            let token = id_token(&entry.id).unwrap();
            let shortest = (1..=token.len()).find(|length| {
                registry
                    .entries()
                    .filter(|candidate| {
                        id_token(&candidate.id)
                            .unwrap()
                            .starts_with(&token[..*length])
                    })
                    .count()
                    == 1
            });
            assert_eq!(
                registry.abbreviation_for(&entry.id),
                shortest.map(|length| format!("el:{}", &token[..length]))
            );
        }
    }

    #[test]
    fn abbreviations_include_newly_minted_identities_after_cached_reads() {
        let mut registry = Registry::new();
        let first = registry
            .resolve(Kind::File, file("first.go"), "first")
            .unwrap()
            .0
            .id
            .clone();
        assert!(registry.abbreviation_for(&first).is_some());
        let second = registry
            .resolve(Kind::File, file("second.go"), "second")
            .unwrap()
            .0
            .id
            .clone();
        let second_abbreviation = registry.abbreviation_for(&second).unwrap();
        assert_eq!(
            registry.resolve_abbreviation(&second_abbreviation).unwrap(),
            Some(second)
        );
        let mut bytes = Vec::new();
        registry.save(&mut bytes).unwrap();
        let reloaded = Registry::load(bytes.as_slice()).unwrap();
        assert_eq!(
            registry.abbreviation_for(&first),
            reloaded.abbreviation_for(&first)
        );
    }

    #[test]
    fn abbreviations_are_shortest_stable_token_prefixes_and_reload_safe() {
        let mut registry = Registry::new();
        let (first, _) = registry
            .resolve(Kind::File, file("first.go"), "sha:first")
            .unwrap();
        let id = first.id.clone();
        let abbreviation = registry.abbreviation_for(&id).unwrap();
        assert_eq!(abbreviation.len(), 4, "el: plus one token character");
        assert_eq!(
            registry.resolve_abbreviation(&abbreviation).unwrap(),
            Some(id.clone())
        );
        assert_eq!(
            registry.resolve_abbreviation(&id).unwrap(),
            Some(id.clone())
        );

        let mut bytes = Vec::new();
        registry.save(&mut bytes).unwrap();
        let restored = Registry::load(bytes.as_slice()).unwrap();
        assert_eq!(restored.abbreviation_for(&id), Some(abbreviation.clone()));
        assert_eq!(
            restored.resolve_abbreviation(&abbreviation).unwrap(),
            Some(id)
        );
        assert!(
            restored
                .abbreviation_for("el:file-missing-000000000000")
                .is_none()
        );
        assert!(
            restored
                .resolve_abbreviation("el:missing")
                .unwrap()
                .is_none()
        );
    }

    #[test]
    fn abbreviation_collisions_report_bounded_candidates_and_disambiguation() {
        let now = Utc::now();
        let mut registry = Registry::new();
        for (id, path) in [
            ("el:file-a-abcdef000000", "a.go"),
            ("el:file-b-abcdef111111", "b.go"),
        ] {
            registry.entries.insert(
                id.into(),
                Entry {
                    id: id.into(),
                    kind: Kind::File,
                    current_locator: file(path),
                    alias_locators: vec![file(&format!("old-{path}"))],
                    fingerprint: String::new(),
                    minted_at: now,
                    updated_at: now,
                },
            );
        }
        let error = registry.resolve_abbreviation("el:abcdef").unwrap_err();
        assert_eq!(error.minimum_prefix_length, Some(7));
        assert_eq!(error.minimum_additional_characters, Some(1));
        assert_eq!(error.candidate_count, 2);
        assert_eq!(
            error.candidates,
            ["el:file-a-abcdef000000", "el:file-b-abcdef111111"]
        );
        assert_eq!(
            registry.resolve_abbreviation("el:abcdef0").unwrap(),
            Some("el:file-a-abcdef000000".into())
        );
        assert_eq!(
            registry.abbreviation_for("el:file-a-abcdef000000"),
            Some("el:abcdef0".into())
        );
    }
}
